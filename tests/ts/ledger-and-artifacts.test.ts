import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { buildAtomFeedXml } from "../../src/artifacts/atom.ts";
import {
  CACHE_CONTROL_FAST,
  CACHE_CONTROL_SLOW,
  buildCatalogJson,
  buildIncidentsJson,
  buildStatusJson,
} from "../../src/artifacts/json.ts";
import { buildBadgeSvg } from "../../src/artifacts/svg.ts";
import { CATALOG, SERVICES, SERVICES_BY_SLUG, STATUS_COLORS, STATUS_LABELS } from "../../src/catalog.ts";
import {
  D1_BATCH_MAX_STATEMENTS,
  QUOTA_LIMITS,
  RETENTION_DELETE_LIMIT,
  adjustQuotaDelta,
  loadAllServiceStates,
  loadArtifactDigests,
  persistShardResults,
  pruneRetentionTick,
  refreshDailyRollups,
  reserveQuota,
  toHourBucketMs,
  toUtcDay,
  upsertArtifactDigests,
  upsertNetworkIspStates,
} from "../../src/d1-ledger.ts";
import worker, { computeR2Key, runPollTick } from "../../src/index.ts";
import { CANADIAN_NETWORKS } from "../../src/network-registry.ts";
import { publishArtifactsDelta } from "../../src/r2-publisher.ts";
import type {
  ArtifactDigestRow,
  BreachRow,
  D1LikeDatabase,
  D1LikePreparedStatement,
  D1Result,
  DailyRollupRow,
  Env,
  FeedSyncStateRow,
  FetchLike,
  HourlyRollupRow,
  IncidentRow,
  PollResult,
  QuotaLedgerRow,
  R2LikeBucket,
  R2PutOptions,
  ServiceStateRow,
  StateTransitionRow,
} from "../../src/types.ts";

const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

function statusRank(status: string): number {
  switch (status) {
    case "major_outage":
      return 6;
    case "partial_outage":
      return 5;
    case "degraded":
      return 4;
    case "maintenance":
      return 3;
    case "unknown":
      return 2;
    case "operational":
      return 1;
    default:
      return 0;
  }
}

function rankToStatus(rank: number): HourlyRollupRow["worst_status"] {
  switch (rank) {
    case 6:
      return "major_outage";
    case 5:
      return "partial_outage";
    case 4:
      return "degraded";
    case 3:
      return "maintenance";
    case 2:
      return "unknown";
    case 1:
      return "operational";
    default:
      return "unknown";
  }
}

/**
 * Faithful in-memory D1 mock enforcing SQLite CHECK bounds, silent 0-row
 * ON CONFLICT ... DO UPDATE ... WHERE rejection, LIMIT 250 retention deletes,
 * and accurate meta.rows_read / meta.rows_written / meta.changes reporting.
 */
class MockD1Database implements D1LikeDatabase {
  readonly serviceState = new Map<string, ServiceStateRow>();
  readonly incidents = new Map<string, IncidentRow>();
  readonly transitions: StateTransitionRow[] = [];
  readonly hourlyRollups = new Map<string, HourlyRollupRow>();
  readonly dailyRollups = new Map<string, DailyRollupRow>();
  readonly artifactDigests = new Map<string, ArtifactDigestRow>();
  readonly quotaLedger = new Map<string, QuotaLedgerRow>();
  readonly breaches = new Map<string, BreachRow>();
  readonly feedSyncState = new Map<string, FeedSyncStateRow>();
  readonly networkMeta = new Map<string, { meta_key: string; payload_json: string; updated_at_ms: number }>();
  readonly networkIsps = new Map<number, Record<string, unknown>>();
  readonly pollCache = new Map<string, { cache_key: string; payload_json: string; updated_at_ms: number }>();
  readonly batchSizes: number[] = [];
  private nextTransitionId = 1;

  prepare(query: string): D1LikePreparedStatement {
    let bound: unknown[] = [];
    const self = this;
    const stmt: D1LikePreparedStatement = {
      bind(...values: unknown[]) {
        bound = values;
        return stmt;
      },
      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        const res = await self.execute(query, bound);
        const row = res.results[0] as Record<string, unknown> | undefined;
        if (!row) {
          return null;
        }
        return (colName !== undefined ? row[colName] : row) as T;
      },
      async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        return (await self.execute(query, bound)) as D1Result<T>;
      },
      async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        return (await self.execute(query, bound)) as D1Result<T>;
      },
    };
    return stmt;
  }

  async batch<T = Record<string, unknown>>(
    statements: D1LikePreparedStatement[],
  ): Promise<D1Result<T>[]> {
    this.batchSizes.push(statements.length);
    const out: D1Result<T>[] = [];
    for (const stmt of statements) {
      out.push(await stmt.run<T>());
    }
    return out;
  }

  private async execute(query: string, params: unknown[]): Promise<D1Result<Record<string, unknown>>> {
    const sql = query.replace(/\s+/g, " ").trim();

    if (sql.startsWith("INSERT INTO quota_ledger")) {
      const [utcDay, estReads, estWrites, estR2A, nowMs] = params as [
        string,
        number,
        number,
        number,
        number,
      ];
      const existing = this.quotaLedger.get(utcDay);
      if (!existing) {
        if (
          estReads < 0 ||
          estReads > QUOTA_LIMITS.D1_READS ||
          estWrites < 0 ||
          estWrites > QUOTA_LIMITS.D1_WRITES ||
          estR2A < 0 ||
          estR2A > QUOTA_LIMITS.R2_CLASS_A
        ) {
          throw new Error("CHECK constraint failed: quota_ledger");
        }
        this.quotaLedger.set(utcDay, {
          utc_day: utcDay,
          d1_reads: estReads,
          d1_writes: estWrites,
          r2_class_a: estR2A,
          cron_runs: 1,
          ai_calls: 0,
          updated_at_ms: nowMs,
        });
        return {
          results: [],
          success: true,
          meta: { rows_read: 0, rows_written: 1, changes: 1 },
        };
      }
      if (
        existing.d1_reads + estReads <= QUOTA_LIMITS.D1_READS &&
        existing.d1_writes + estWrites <= QUOTA_LIMITS.D1_WRITES &&
        existing.r2_class_a + estR2A <= QUOTA_LIMITS.R2_CLASS_A
      ) {
        existing.d1_reads += estReads;
        existing.d1_writes += estWrites;
        existing.r2_class_a += estR2A;
        existing.cron_runs += 1;
        existing.updated_at_ms = nowMs;
        return {
          results: [],
          success: true,
          meta: { rows_read: 1, rows_written: 1, changes: 1 },
        };
      }
      // Silent 0-row skip matching SQLite ON CONFLICT ... DO UPDATE ... WHERE.
      return {
        results: [],
        success: true,
        meta: { rows_read: 1, rows_written: 0, changes: 0 },
      };
    }

    if (sql.startsWith("UPDATE quota_ledger")) {
      if (sql.includes("ai_calls = ai_calls +")) {
        const [utcDay, count, nowMs] = params as [string, number, number];
        const existing = this.quotaLedger.get(utcDay);
        if (existing && existing.ai_calls + count <= QUOTA_LIMITS.AI_CALLS) {
          existing.ai_calls += count;
          existing.updated_at_ms = nowMs;
          return { results: [], success: true, meta: { rows_read: 1, rows_written: 1, changes: 1 } };
        }
        return { results: [], success: true, meta: { rows_read: 1, rows_written: 0, changes: 0 } };
      }
      const [utcDay, dReads, dWrites, dR2A, nowMs] = params as [
        string,
        number,
        number,
        number,
        number,
      ];
      const existing = this.quotaLedger.get(utcDay);
      if (!existing) {
        return { results: [], success: true, meta: { rows_read: 1, rows_written: 0, changes: 0 } };
      }
      existing.d1_reads = Math.min(QUOTA_LIMITS.D1_READS, Math.max(0, existing.d1_reads + dReads));
      existing.d1_writes = Math.min(QUOTA_LIMITS.D1_WRITES, Math.max(0, existing.d1_writes + dWrites));
      existing.r2_class_a = Math.min(QUOTA_LIMITS.R2_CLASS_A, Math.max(0, existing.r2_class_a + dR2A));
      existing.updated_at_ms = nowMs;
      return { results: [], success: true, meta: { rows_read: 1, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("INSERT OR IGNORE INTO service_state")) {
      const [slug, shard] = params as [string, number];
      if (!this.serviceState.has(slug)) {
        this.serviceState.set(slug, {
          slug,
          shard,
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
        return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
      }
      return { results: [], success: true, meta: { rows_read: 1, rows_written: 0, changes: 0 } };
    }

    if (sql.startsWith("INSERT INTO service_state")) {
      const [
        slug,
        shard,
        status,
        statusDetail,
        regionSummaryJson,
        etag,
        lastModified,
        contentSha256,
        lastCheckedAtMs,
        lastChangedAtMs,
        consecutiveFailures,
        backoffUntilMs,
        lastLatencyMs,
        lastHttpStatus,
        latEwmaMu,
        latEwmaVar,
        latEwmaFast,
        latSamples,
        latAnomalyStreak,
        latRelearnStreak,
        latLastColo,
        probePhase,
        failureClass,
        consecutiveSuccesses,
        firstFailureAtMs,
        recoveryStartedAtMs,
        probeAttempts,
        checksJson,
        dnsCheckJson,
        heldTicks,
        hrBucketMs,
        hrTotal,
        hrOp,
        hrDeg,
        hrOut,
        hrMaint,
        hrUnk,
        hrWorst,
        hrLatSum,
        hrLatCnt,
        hrLatMax,
        hrFlaps,
      ] = params as [
        string,
        number,
        ServiceStateRow["status"],
        string,
        string,
        string | null,
        string | null,
        string | null,
        number,
        number,
        number,
        number,
        number | null,
        number | null,
        number | null | undefined,
        number | null | undefined,
        number | null | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        string | null | undefined,
        ServiceStateRow["probe_phase"],
        ServiceStateRow["failure_class"],
        number | undefined,
        number | null | undefined,
        number | null | undefined,
        number | undefined,
        string | undefined,
        string | null | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        number | undefined,
        ServiceStateRow["status"] | undefined,
        number | undefined,
        number | undefined,
        number | null | undefined,
        number | undefined,
      ];
      this.serviceState.set(slug, {
        slug,
        shard,
        status,
        status_detail: statusDetail,
        region_summary_json: regionSummaryJson,
        etag,
        last_modified: lastModified,
        content_sha256: contentSha256,
        last_checked_at_ms: lastCheckedAtMs,
        last_changed_at_ms: lastChangedAtMs,
        consecutive_failures: consecutiveFailures,
        backoff_until_ms: backoffUntilMs,
        last_latency_ms: lastLatencyMs ?? null,
        last_http_status: lastHttpStatus ?? null,
        lat_ewma_mu: latEwmaMu ?? null,
        lat_ewma_var: latEwmaVar ?? null,
        lat_ewma_fast: latEwmaFast ?? null,
        lat_samples: latSamples ?? 0,
        lat_anomaly_streak: latAnomalyStreak ?? 0,
        lat_relearn_streak: latRelearnStreak ?? 0,
        lat_last_colo: latLastColo ?? null,
        probe_phase: probePhase ?? "ok",
        failure_class: failureClass ?? "none",
        consecutive_successes: consecutiveSuccesses ?? 0,
        first_failure_at_ms: firstFailureAtMs ?? null,
        recovery_started_at_ms: recoveryStartedAtMs ?? null,
        probe_attempts: probeAttempts ?? 1,
        checks_json: checksJson ?? "[]",
        dns_check_json: dnsCheckJson ?? null,
        held_ticks: heldTicks ?? 0,
        hr_bucket_ms: hrBucketMs ?? 0,
        hr_total: hrTotal ?? 0,
        hr_op: hrOp ?? 0,
        hr_deg: hrDeg ?? 0,
        hr_out: hrOut ?? 0,
        hr_maint: hrMaint ?? 0,
        hr_unk: hrUnk ?? 0,
        hr_worst: hrWorst ?? "unknown",
        hr_lat_sum: hrLatSum ?? 0,
        hr_lat_cnt: hrLatCnt ?? 0,
        hr_lat_max: hrLatMax ?? null,
        hr_flaps: hrFlaps ?? 0,
      });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("INSERT INTO state_transitions")) {
      const [
        slug,
        fromStatus,
        toStatus,
        observedAtMs,
        incidentId,
        failureClass,
        probePhase,
        colo,
        confidenceScore,
      ] = params as [
        string,
        StateTransitionRow["from_status"],
        StateTransitionRow["to_status"],
        number,
        string | null,
        StateTransitionRow["failure_class"],
        StateTransitionRow["probe_phase"],
        string | null | undefined,
        number | null | undefined,
      ];
      this.transitions.push({
        id: this.nextTransitionId,
        slug,
        from_status: fromStatus,
        to_status: toStatus,
        observed_at_ms: observedAtMs,
        incident_id: incidentId,
        failure_class: failureClass ?? null,
        probe_phase: probePhase ?? null,
        colo: colo ?? null,
        confidence_score: confidenceScore ?? null,
      });
      this.nextTransitionId += 1;
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("INSERT INTO incidents")) {
      const [
        incidentId,
        slug,
        vendorIncidentId,
        title,
        summary,
        impact,
        status,
        vendorUrl,
        regionsJson,
        startedAtMs,
        updatedAtMs,
        resolvedAtMs,
        sourceOpt,
        confidenceLevel,
        suspectedCause,
        corroborationJson,
      ] = params as [
        string,
        string,
        string,
        string,
        string,
        IncidentRow["impact"],
        string,
        string,
        string,
        number,
        number,
        number | null,
        IncidentRow["source"] | undefined,
        IncidentRow["confidence_level"],
        string | null | undefined,
        string | null | undefined,
      ];
      const source: IncidentRow["source"] = sourceOpt === "vendor_advisory" || sql.includes("'vendor_advisory'") ? "vendor_advisory" : "platform_probe";
      const existing = this.incidents.get(incidentId);
      if (!existing) {
        this.incidents.set(incidentId, {
          incident_id: incidentId,
          slug,
          vendor_incident_id: vendorIncidentId,
          title,
          summary,
          impact,
          status,
          vendor_url: vendorUrl,
          regions_json: regionsJson,
          started_at_ms: startedAtMs,
          updated_at_ms: updatedAtMs,
          resolved_at_ms: resolvedAtMs,
          source,
          ai_analysis_json: null,
          ai_analyzed_at_ms: null,
          confidence_level: confidenceLevel ?? null,
          suspected_cause: suspectedCause ?? null,
          corroboration_json: corroborationJson ?? null,
        });
      } else {
        existing.title = title;
        existing.summary = summary;
        existing.impact = impact;
        existing.status = status;
        existing.vendor_url = vendorUrl;
        existing.regions_json = regionsJson;
        existing.started_at_ms = Math.min(existing.started_at_ms, startedAtMs);
        existing.updated_at_ms = Math.max(existing.updated_at_ms, updatedAtMs);
        existing.resolved_at_ms = resolvedAtMs;
        existing.source = source;
        if (confidenceLevel !== undefined && confidenceLevel !== null) {
          existing.confidence_level = confidenceLevel;
        }
        if (suspectedCause !== undefined && suspectedCause !== null) {
          existing.suspected_cause = suspectedCause;
        }
        if (corroborationJson !== undefined && corroborationJson !== null) {
          existing.corroboration_json = corroborationJson;
        }
      }
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("UPDATE incidents")) {
      if (sql.includes("ai_analysis_json =")) {
        const [incId, aiJson, nowMs] = params as [string, string, number];
        const row = this.incidents.get(incId);
        if (row) {
          row.ai_analysis_json = aiJson;
          row.ai_analyzed_at_ms = nowMs;
          return { results: [], success: true, meta: { rows_read: 1, rows_written: 1, changes: 1 } };
        }
        return { results: [], success: true, meta: { rows_read: 1, rows_written: 0, changes: 0 } };
      }
      const resolvedAtMs = params[0] as number;
      const slug = params[1] as string;
      const requiredSource = sql.includes("source = 'vendor_advisory'")
        ? "vendor_advisory"
        : sql.includes("source = 'platform_probe'")
          ? "platform_probe"
          : null;
      let cursor = 2;
      let olderThanMs: number | null = null;
      if (sql.includes("updated_at_ms < ?")) {
        olderThanMs = params[cursor] as number;
        cursor += 1;
      }
      const excludedIds = new Set<string>();
      if (sql.includes("incident_id NOT IN (")) {
        for (let i = cursor; i < params.length; i += 1) {
          excludedIds.add(params[i] as string);
        }
      }
      let readCount = 0;
      let changedCount = 0;
      for (const row of this.incidents.values()) {
        if (row.resolved_at_ms !== null || row.slug !== slug) {
          continue;
        }
        if (requiredSource !== null && row.source !== requiredSource) {
          continue;
        }
        readCount += 1;
        if (olderThanMs !== null && !(row.updated_at_ms < olderThanMs)) {
          continue;
        }
        if (excludedIds.has(row.incident_id)) {
          continue;
        }
        row.resolved_at_ms = resolvedAtMs;
        row.updated_at_ms = Math.max(row.updated_at_ms, resolvedAtMs);
        row.status = "resolved";
        changedCount += 1;
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: readCount, rows_written: changedCount, changes: changedCount },
      };
    }

    if (sql.startsWith("INSERT INTO hourly_rollups")) {
      const [
        slug,
        hourBucketMs,
        total,
        op,
        deg,
        out,
        maint,
        unk,
        worstStatus,
        avgLat,
        maxLat,
        flaps,
        latSum,
        latCnt,
      ] = params as [
        string,
        number,
        number,
        number,
        number,
        number,
        number,
        number,
        HourlyRollupRow["worst_status"],
        number | null,
        number | null,
        number,
        number,
        number,
      ];
      const key = `${slug}::${hourBucketMs}`;
      const existing = this.hourlyRollups.get(key);
      if (!existing) {
        this.hourlyRollups.set(key, {
          slug,
          hour_bucket_ms: hourBucketMs,
          checks_total: total,
          checks_operational: op,
          checks_degraded: deg,
          checks_outage: out,
          checks_maintenance: maint,
          checks_unknown: unk,
          worst_status: worstStatus,
          avg_latency_ms: avgLat ?? null,
          max_latency_ms: maxLat ?? null,
          checks_flap: flaps ?? 0,
          latency_sum_ms: latSum ?? 0,
          latency_count: latCnt ?? 0,
        });
      } else {
        existing.checks_total += total;
        existing.checks_operational += op;
        existing.checks_degraded += deg;
        existing.checks_outage += out;
        existing.checks_maintenance += maint;
        existing.checks_unknown += unk;
        if (statusRank(worstStatus) > statusRank(existing.worst_status)) {
          existing.worst_status = worstStatus;
        }
        const nextSum = (existing.latency_sum_ms ?? 0) + (latSum ?? 0);
        const nextCnt = (existing.latency_count ?? 0) + (latCnt ?? 0);
        existing.latency_sum_ms = nextSum;
        existing.latency_count = nextCnt;
        existing.avg_latency_ms = nextCnt > 0 ? Math.round(nextSum / nextCnt) : (avgLat ?? existing.avg_latency_ms ?? null);
        existing.max_latency_ms =
          existing.max_latency_ms === null || existing.max_latency_ms === undefined
            ? (maxLat ?? null)
            : maxLat === null || maxLat === undefined
              ? existing.max_latency_ms
              : Math.max(existing.max_latency_ms, maxLat);
        existing.checks_flap = (existing.checks_flap ?? 0) + (flaps ?? 0);
      }
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("INSERT INTO daily_rollups")) {
      const [utcDay, dayStartMs, dayEndMs] = params as [string, number, number];
      const agg = new Map<string, DailyRollupRow & { _latSum: number; _latCnt: number }>();
      let readCount = 0;
      const accumulate = (
        slug: string,
        total: number,
        op: number,
        deg: number,
        out: number,
        maint: number,
        unk: number,
        worst: DailyRollupRow["worst_status"],
        latSum: number,
        latCnt: number,
        latMax: number | null,
        flaps: number,
      ) => {
        const prev = agg.get(slug);
        if (!prev) {
          agg.set(slug, {
            slug,
            utc_day: utcDay,
            checks_total: total,
            checks_operational: op,
            checks_degraded: deg,
            checks_outage: out,
            checks_maintenance: maint,
            checks_unknown: unk,
            worst_status: worst,
            avg_latency_ms: latCnt > 0 ? Math.round(latSum / latCnt) : null,
            max_latency_ms: latMax,
            checks_flap: flaps,
            _latSum: latSum,
            _latCnt: latCnt,
          });
        } else {
          prev.checks_total += total;
          prev.checks_operational += op;
          prev.checks_degraded += deg;
          prev.checks_outage += out;
          prev.checks_maintenance += maint;
          prev.checks_unknown += unk;
          prev.worst_status = rankToStatus(Math.max(statusRank(prev.worst_status), statusRank(worst)));
          prev._latSum += latSum;
          prev._latCnt += latCnt;
          prev.avg_latency_ms = prev._latCnt > 0 ? Math.round(prev._latSum / prev._latCnt) : null;
          prev.max_latency_ms =
            prev.max_latency_ms === null || prev.max_latency_ms === undefined
              ? latMax
              : latMax === null
                ? prev.max_latency_ms
                : Math.max(prev.max_latency_ms, latMax);
          prev.checks_flap = (prev.checks_flap ?? 0) + flaps;
        }
      };

      for (const row of this.hourlyRollups.values()) {
        if (row.hour_bucket_ms >= dayStartMs && row.hour_bucket_ms < dayEndMs) {
          readCount += 1;
          const latCnt = row.latency_count ?? (row.avg_latency_ms !== null && row.avg_latency_ms !== undefined ? row.checks_total : 0);
          const latSum = row.latency_sum_ms ?? (row.avg_latency_ms !== null && row.avg_latency_ms !== undefined ? row.avg_latency_ms * row.checks_total : 0);
          accumulate(
            row.slug,
            row.checks_total,
            row.checks_operational,
            row.checks_degraded,
            row.checks_outage,
            row.checks_maintenance,
            row.checks_unknown,
            row.worst_status,
            latSum,
            latCnt,
            row.max_latency_ms ?? null,
            row.checks_flap ?? 0,
          );
        }
      }
      for (const s of this.serviceState.values()) {
        const hb = s.hr_bucket_ms ?? 0;
        const ht = s.hr_total ?? 0;
        if (hb >= dayStartMs && hb < dayEndMs && ht > 0) {
          readCount += 1;
          accumulate(
            s.slug,
            ht,
            s.hr_op ?? 0,
            s.hr_deg ?? 0,
            s.hr_out ?? 0,
            s.hr_maint ?? 0,
            s.hr_unk ?? 0,
            s.hr_worst ?? s.status,
            s.hr_lat_sum ?? 0,
            s.hr_lat_cnt ?? 0,
            s.hr_lat_max ?? null,
            s.hr_flaps ?? 0,
          );
        }
      }
      let written = 0;
      for (const row of agg.values()) {
        const clean: DailyRollupRow = {
          slug: row.slug,
          utc_day: row.utc_day,
          checks_total: row.checks_total,
          checks_operational: row.checks_operational,
          checks_degraded: row.checks_degraded,
          checks_outage: row.checks_outage,
          checks_maintenance: row.checks_maintenance,
          checks_unknown: row.checks_unknown,
          worst_status: row.worst_status,
          avg_latency_ms: row.avg_latency_ms ?? null,
          max_latency_ms: row.max_latency_ms ?? null,
          checks_flap: row.checks_flap ?? 0,
        };
        const key = `${row.slug}::${utcDay}`;
        const prev = this.dailyRollups.get(key);
        if (!prev || JSON.stringify(prev) !== JSON.stringify(clean)) {
          this.dailyRollups.set(key, clean);
          written += 1;
        }
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: readCount, rows_written: written, changes: written },
      };
    }

    if (sql.startsWith("INSERT INTO artifact_digests")) {
      const [artifactKey, contentSha256, cacheControl, contentType, byteLength, publishedAtMs] =
        params as [string, string, string, string, number, number];
      this.artifactDigests.set(artifactKey, {
        artifact_key: artifactKey,
        content_sha256: contentSha256,
        cache_control: cacheControl,
        content_type: contentType,
        byte_length: byteLength,
        published_at_ms: publishedAtMs,
      });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("DELETE FROM hourly_rollups")) {
      const cutoff = params[0] as number;
      const toDelete: string[] = [];
      for (const [k, row] of this.hourlyRollups.entries()) {
        if (row.hour_bucket_ms < cutoff) {
          toDelete.push(k);
          if (toDelete.length >= RETENTION_DELETE_LIMIT) {
            break;
          }
        }
      }
      for (const k of toDelete) {
        this.hourlyRollups.delete(k);
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: toDelete.length, rows_written: toDelete.length, changes: toDelete.length },
      };
    }

    if (sql.startsWith("DELETE FROM daily_rollups")) {
      const cutoff = params[0] as string;
      const toDelete: string[] = [];
      for (const [k, row] of this.dailyRollups.entries()) {
        if (row.utc_day < cutoff) {
          toDelete.push(k);
          if (toDelete.length >= RETENTION_DELETE_LIMIT) {
            break;
          }
        }
      }
      for (const k of toDelete) {
        this.dailyRollups.delete(k);
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: toDelete.length, rows_written: toDelete.length, changes: toDelete.length },
      };
    }

    if (sql.startsWith("DELETE FROM incidents")) {
      const cutoff = params[0] as number;
      const toDelete: string[] = [];
      for (const [k, row] of this.incidents.entries()) {
        if (row.resolved_at_ms !== null && row.resolved_at_ms < cutoff) {
          toDelete.push(k);
          if (toDelete.length >= RETENTION_DELETE_LIMIT) {
            break;
          }
        }
      }
      for (const k of toDelete) {
        this.incidents.delete(k);
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: toDelete.length, rows_written: toDelete.length, changes: toDelete.length },
      };
    }

    if (sql.startsWith("DELETE FROM state_transitions")) {
      const cutoff = params[0] as number;
      let removed = 0;
      for (let i = this.transitions.length - 1; i >= 0 && removed < RETENTION_DELETE_LIMIT; i -= 1) {
        if (this.transitions[i].observed_at_ms < cutoff) {
          this.transitions.splice(i, 1);
          removed += 1;
        }
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: removed, rows_written: removed, changes: removed },
      };
    }

    if (sql.startsWith("DELETE FROM quota_ledger")) {
      const cutoff = params[0] as string;
      const toDelete: string[] = [];
      for (const [k, row] of this.quotaLedger.entries()) {
        if (row.utc_day < cutoff) {
          toDelete.push(k);
          if (toDelete.length >= RETENTION_DELETE_LIMIT) {
            break;
          }
        }
      }
      for (const k of toDelete) {
        this.quotaLedger.delete(k);
      }
      return {
        results: [],
        success: true,
        meta: { rows_read: toDelete.length, rows_written: toDelete.length, changes: toDelete.length },
      };
    }

    if (sql.includes("FROM service_state")) {
      const rows = [...this.serviceState.values()].sort((a, b) => a.slug.localeCompare(b.slug));
      return {
        results: rows as unknown as Record<string, unknown>[],
        success: true,
        meta: { rows_read: rows.length, rows_written: 0 },
      };
    }

    if (sql.includes("FROM incidents")) {
      if (sql.includes("WHERE resolved_at_ms IS NULL")) {
        const limit = params[0] as number;
        const rows = [...this.incidents.values()]
          .filter((row) => row.resolved_at_ms === null)
          .sort((a, b) => b.updated_at_ms - a.updated_at_ms)
          .slice(0, limit);
        return {
          results: rows as unknown as Record<string, unknown>[],
          success: true,
          meta: { rows_read: rows.length, rows_written: 0 },
        };
      }
      if (sql.includes("WHERE updated_at_ms >=")) {
        const [sinceMs, limit] = params as [number, number];
        const rows = [...this.incidents.values()]
          .filter((row) => row.updated_at_ms >= sinceMs)
          .sort((a, b) => b.updated_at_ms - a.updated_at_ms)
          .slice(0, limit);
        return {
          results: rows as unknown as Record<string, unknown>[],
          success: true,
          meta: { rows_read: rows.length, rows_written: 0 },
        };
      }
      const [sinceMs, limit] = params as [number, number];
      const rows = [...this.incidents.values()]
        .filter((row) => row.resolved_at_ms === null || row.updated_at_ms >= sinceMs)
        .sort((a, b) => b.updated_at_ms - a.updated_at_ms)
        .slice(0, limit);
      return {
        results: rows as unknown as Record<string, unknown>[],
        success: true,
        meta: { rows_read: rows.length, rows_written: 0 },
      };
    }

    if (sql.includes("FROM hourly_rollups")) {
      if (sql.includes("WHERE hour_bucket_ms = ?")) {
        const bucketMs = params[0] as number;
        const rows = [...this.hourlyRollups.values()].filter(
          (row) => row.hour_bucket_ms === bucketMs,
        );
        return {
          results: rows as unknown as Record<string, unknown>[],
          success: true,
          meta: { rows_read: rows.length, rows_written: 0 },
        };
      }
      const sinceMs = params[0] as number;
      const rows = [...this.hourlyRollups.values()]
        .filter((row) => row.hour_bucket_ms >= sinceMs)
        .sort((a, b) => a.hour_bucket_ms - b.hour_bucket_ms);
      return {
        results: rows as unknown as Record<string, unknown>[],
        success: true,
        meta: { rows_read: rows.length, rows_written: 0 },
      };
    }

    if (sql.includes("FROM poll_cache")) {
      const key = params[0] as string;
      const row = this.pollCache.get(key);
      return {
        results: row ? [row as unknown as Record<string, unknown>] : [],
        success: true,
        meta: { rows_read: 1, rows_written: 0 },
      };
    }

    if (sql.startsWith("INSERT INTO poll_cache")) {
      const [cacheKey, payloadJson, updatedAtMs] = params as [string, string, number];
      const prev = this.pollCache.get(cacheKey);
      if (prev && prev.payload_json === payloadJson) {
        return { results: [], success: true, meta: { rows_read: 1, rows_written: 0, changes: 0 } };
      }
      this.pollCache.set(cacheKey, {
        cache_key: cacheKey,
        payload_json: payloadJson,
        updated_at_ms: updatedAtMs,
      });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("DELETE FROM breaches")) {
      const cutoff = params[0] as number;
      const toDelete: string[] = [];
      for (const [k, row] of this.breaches.entries()) {
        if (row.source !== "hibp" && row.source !== "xposedornot" && row.reported_at_ms < cutoff) {
          toDelete.push(k);
          if (toDelete.length >= RETENTION_DELETE_LIMIT) break;
        }
      }
      for (const k of toDelete) this.breaches.delete(k);
      return {
        results: [],
        success: true,
        meta: { rows_read: toDelete.length, rows_written: toDelete.length, changes: toDelete.length },
      };
    }

    if (sql.includes("FROM daily_rollups")) {
      const sinceUtcDay = params[0] as string;
      const rows = [...this.dailyRollups.values()]
        .filter((row) => row.utc_day >= sinceUtcDay)
        .sort((a, b) => a.utc_day.localeCompare(b.utc_day));
      return {
        results: rows as unknown as Record<string, unknown>[],
        success: true,
        meta: { rows_read: rows.length, rows_written: 0 },
      };
    }

    if (sql.startsWith("INSERT INTO feed_sync_state")) {
      const [feedKey, etag, lastModified, contentSha256, lastSyncedAtMs, lastStatus] = params as [
        string,
        string | null,
        string | null,
        string | null,
        number,
        number | null,
      ];
      this.feedSyncState.set(feedKey, {
        feed_key: feedKey,
        etag,
        last_modified: lastModified,
        content_sha256: contentSha256,
        last_synced_at_ms: lastSyncedAtMs,
        last_status: lastStatus,
      });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("INSERT INTO breaches")) {
      const [
        breachId, source, entityName, domain, title, summary,
        breachDate, reportedAtMs, pwnCount, dataClassesJson,
        sector, severity, verification, isCanadian, referenceUrl, attribution, aiSummary, updatedAtMs,
      ] = params as [
        string, BreachRow["source"], string, string | null, string, string,
        string | null, number, number | null, string,
        string, BreachRow["severity"], BreachRow["verification"], number, string, string, string | null, number,
      ];
      this.breaches.set(breachId, {
        breach_id: breachId,
        source,
        entity_name: entityName,
        domain,
        title,
        summary,
        breach_date: breachDate,
        reported_at_ms: reportedAtMs,
        pwn_count: pwnCount,
        data_classes_json: dataClassesJson,
        sector,
        severity,
        verification,
        is_canadian: isCanadian,
        reference_url: referenceUrl,
        attribution,
        ai_summary: aiSummary,
        updated_at_ms: updatedAtMs,
      });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.startsWith("UPDATE breaches")) {
      const [breachId, aiSummary, updatedAtMs] = params as [string, string, number];
      const row = this.breaches.get(breachId);
      if (row) {
        row.ai_summary = aiSummary;
        row.updated_at_ms = updatedAtMs;
      }
      return { results: [], success: true, meta: { rows_read: 1, rows_written: row ? 1 : 0, changes: row ? 1 : 0 } };
    }

    if (sql.includes("FROM feed_sync_state")) {
      const rows = [...this.feedSyncState.values()];
      return { results: rows as unknown as Record<string, unknown>[], success: true, meta: { rows_read: rows.length, rows_written: 0 } };
    }

    if (sql.includes("FROM breaches")) {
      if (sql.includes("WHERE source = 'ransomlook_leaks'")) {
        const rows = [...this.breaches.values()].filter(
          (b: any) =>
            b.source === "ransomlook_leaks" &&
            (b.pwn_count !== null && b.pwn_count !== undefined ||
              (typeof b.data_classes_json === "string" && b.data_classes_json !== "[]")),
        );
        return {
          results: rows.map((b: any) => ({ breach_id: b.breach_id })) as Record<string, unknown>[],
          success: true,
          meta: { rows_read: rows.length, rows_written: 0 },
        };
      }
      const limit = (params[0] as number) ?? 100;
      const rows = [...this.breaches.values()].sort((a, b) => b.reported_at_ms - a.reported_at_ms).slice(0, limit);
      return { results: rows as unknown as Record<string, unknown>[], success: true, meta: { rows_read: rows.length, rows_written: 0 } };
    }

    if (sql.includes("FROM artifact_digests")) {
      const rows = [...this.artifactDigests.values()];
      return {
        results: rows as unknown as Record<string, unknown>[],
        success: true,
        meta: { rows_read: rows.length, rows_written: 0 },
      };
    }

    if (sql.startsWith("DELETE FROM network_events")) {
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 0, changes: 0 } };
    }

    if (sql.includes("FROM quota_ledger")) {
      const utcDay = params[0] as string;
      const row = this.quotaLedger.get(utcDay);
      return {
        results: row ? [row as unknown as Record<string, unknown>] : [],
        success: true,
        meta: { rows_read: row ? 1 : 0, rows_written: 0 },
      };
    }

    if (sql.includes("FROM network_meta")) {
      if (sql.includes("WHERE meta_key = ?")) {
        const key = params[0] as string;
        const row = this.networkMeta.get(key);
        return {
          results: row ? [row as unknown as Record<string, unknown>] : [],
          success: true,
          meta: { rows_read: row ? 1 : 0, rows_written: 0 },
        };
      }
      const rows = [...this.networkMeta.values()];
      return { results: rows as unknown as Record<string, unknown>[], success: true, meta: { rows_read: rows.length, rows_written: 0 } };
    }

    if (sql.startsWith("INSERT INTO network_meta")) {
      const [metaKey, payloadJson, updatedAtMs] = params as [string, string, number];
      const prev = this.networkMeta.get(metaKey);
      if (prev && prev.payload_json === payloadJson) {
        return { results: [], success: true, meta: { rows_read: 1, rows_written: 0, changes: 0 } };
      }
      this.networkMeta.set(metaKey, { meta_key: metaKey, payload_json: payloadJson, updated_at_ms: updatedAtMs });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.includes("FROM network_isp_state")) {
      const rows = [...this.networkIsps.values()].sort((a, b) => Number(a.asn) - Number(b.asn));
      return { results: rows, success: true, meta: { rows_read: rows.length, rows_written: 0 } };
    }

    if (sql.startsWith("INSERT INTO network_isp_state")) {
      const asn = Number(params[0]);
      this.networkIsps.set(asn, {
        asn,
        slug: params[1],
        name: params[2],
        tier: params[3],
        region: params[4],
        announced: params[5],
        holder: params[6],
        v4_prefixes_ris: params[7],
        v6_prefixes_ris: params[8],
        v4_ips: params[9],
        v6_48s: params[10],
        ris_peers_v4_seeing: params[11],
        ris_peers_v4_total: params[12],
        ris_peers_v6_seeing: params[13],
        ris_peers_v6_total: params[14],
        observed_neighbours: params[15],
        ioda_bgp_latest: params[16],
        ioda_bgp_baseline: params[17],
        ioda_ping_latest: params[18],
        atlas_probes_connected: params[19],
        atlas_probes_disconnected: params[20],
        atlas_anchors: params[21],
        last_ripestat_at_ms: params[22],
        last_ioda_at_ms: params[23],
        last_atlas_at_ms: params[24],
        status: params[25],
        status_detail: params[26],
        updated_at_ms: params[27],
      });
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    if (sql.includes("FROM network_dns_state") || sql.includes("FROM network_events")) {
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 0 } };
    }

    if (sql.startsWith("INSERT INTO network_")) {
      return { results: [], success: true, meta: { rows_read: 0, rows_written: 1, changes: 1 } };
    }

    throw new Error(`Unhandled SQL in MockD1Database: ${sql}`);
  }
}

interface StoredR2Object {
  body: string;
  options?: R2PutOptions;
}

class MockR2Bucket implements R2LikeBucket {
  readonly objects = new Map<string, StoredR2Object>();
  readonly putLog: string[] = [];

  async put(
    key: string,
    value: string | ArrayBuffer | ArrayBufferView | ReadableStream<Uint8Array> | null,
    options?: R2PutOptions,
  ): Promise<unknown> {
    if (typeof value !== "string") {
      throw new Error("MockR2Bucket expects string artifact bodies");
    }
    this.putLog.push(key);
    this.objects.set(key, { body: value, options });
    return { key };
  }
}

function assignDotPath(root: Record<string, unknown> | unknown[], dotPath: string, value: unknown): void {
  const parts = dotPath.split(".");
  let cursor: Record<string, unknown> | unknown[] = root;
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (part === "__proto__" || part === "constructor" || part === "prototype") {
      throw new Error(`Disallowed property key: ${part}`);
    }
    const isLast = i === parts.length - 1;
    const nextPart = parts[i + 1];
    const nextIsIndex = nextPart !== undefined && /^\d+$/.test(nextPart);
    if (Array.isArray(cursor)) {
      const idx = Number(part);
      if (isLast) {
        cursor[idx] = value;
      } else {
        if (!cursor[idx] || typeof cursor[idx] !== "object") {
          cursor[idx] = nextIsIndex ? [] : {};
        }
        cursor = cursor[idx] as Record<string, unknown> | unknown[];
      }
    } else {
      if (isLast) {
        cursor[part] = value;
      } else {
        if (!Object.hasOwn(cursor, part) || !cursor[part] || typeof cursor[part] !== "object") {
          cursor[part] = nextIsIndex ? [] : {};
        }
        cursor = cursor[part] as Record<string, unknown> | unknown[];
      }
    }
  }
}

function buildMockBodyForProbe(pc: NonNullable<(typeof SERVICES)[number]["probe_config"]>, probeType: string | null): string {
  if (pc.method === "HEAD") {
    return "";
  }
  const needsJson =
    probeType === "jwks_keys" ||
    Boolean(pc.expect_json_keys?.length) ||
    Boolean(pc.expect_json_nonempty?.length) ||
    Boolean(pc.expect_json_equals && Object.keys(pc.expect_json_equals).length > 0);
  if (!needsJson) {
    return pc.expect_body_contains ? `ok ${pc.expect_body_contains}` : "ok";
  }
  const startsWithArray =
    (pc.expect_json_keys ?? []).some((p) => /^\d+\./.test(p)) ||
    (pc.expect_json_nonempty ?? []).some((p) => /^\d+\./.test(p));
  const obj: Record<string, unknown> | unknown[] = startsWithArray ? [] : {};
  if (probeType === "jwks_keys" && !Array.isArray(obj)) {
    obj.keys = [{ kty: "RSA", kid: "test-kid" }];
  }
  for (const p of pc.expect_json_nonempty ?? []) {
    assignDotPath(obj, p, ["sample"]);
  }
  for (const p of pc.expect_json_keys ?? []) {
    assignDotPath(obj, p, p.endsWith("kty") ? "RSA" : "ok");
  }
  for (const [p, v] of Object.entries(pc.expect_json_equals ?? {})) {
    assignDotPath(obj, p, v);
  }
  if (pc.expect_body_contains && !Array.isArray(obj) && pc.expect_body_contains.length > 0) {
    obj._marker = pc.expect_body_contains;
  }
  return JSON.stringify(obj);
}

function makeFakeFetch(requestedUrls: string[]) {
  const byUrl = new Map<string, { status: number; headers: Record<string, string>; body: string }>();
  for (const svc of SERVICES) {
    if (!svc.probe_config) {
      continue;
    }
    const pc = svc.probe_config;
    const status = pc.expect_status[0];
    const ct = pc.expect_content_type
      ? (pc.expect_content_type.includes("/") ? pc.expect_content_type : `application/${pc.expect_content_type}`)
      : "text/plain";
    const headers: Record<string, string> = { "Content-Type": ct };
    for (const [hk, hv] of Object.entries(pc.expect_headers ?? {})) {
      headers[hk] = hv || "ok";
    }
    const body = buildMockBodyForProbe(pc, svc.probe_type);
    byUrl.set(pc.url, { status, headers, body });
    if (pc.secondary_url) {
      byUrl.set(pc.secondary_url, { status, headers, body });
    }
  }
  return async (input: string, _init?: RequestInit): Promise<Response> => {
    requestedUrls.push(input);
    const match = byUrl.get(input);
    if (match) {
      return new Response(match.status === 204 ? null : match.body, {
        status: match.status,
        headers: match.headers,
      });
    }
    return new Response("not found", { status: 404, headers: { "Content-Type": "text/plain" } });
  };
}

describe("quota_ledger circuit breaker (E5)", () => {
  it("trips at 25,001 writes, 500,001 reads, and 5,001 R2 Class A puts with silent 0-row rejection", async () => {
    const db = new MockD1Database();
    const day = "2026-12-19";
    const now = Date.parse("2026-12-19T12:00:00.000Z");

    // Fresh-day single overshoots fail cleanly without throwing CHECK errors.
    assert.equal((await reserveQuota(db, day, 500_001, 1, 1, now)).allowed, false);
    assert.equal((await reserveQuota(db, day, 1, 25_001, 1, now)).allowed, false);
    assert.equal((await reserveQuota(db, day, 1, 1, 5_001, now)).allowed, false);

    // Reserve exact caps.
    const okWrites = await reserveQuota(db, "2026-12-18", 10, 25_000, 10, now);
    assert.equal(okWrites.allowed, true);
    const tripWrites = await reserveQuota(db, "2026-12-18", 0, 1, 0, now);
    assert.equal(tripWrites.allowed, false);
    assert.equal(tripWrites.rowsWritten, 0);

    const okReads = await reserveQuota(db, "2026-12-17", 500_000, 10, 10, now);
    assert.equal(okReads.allowed, true);
    const tripReads = await reserveQuota(db, "2026-12-17", 1, 0, 0, now);
    assert.equal(tripReads.allowed, false);
    assert.equal(tripReads.rowsWritten, 0);

    const okR2 = await reserveQuota(db, "2026-12-16", 10, 10, 5_000, now);
    assert.equal(okR2.allowed, true);
    const tripR2 = await reserveQuota(db, "2026-12-16", 0, 0, 1, now);
    assert.equal(tripR2.allowed, false);
    assert.equal(tripR2.rowsWritten, 0);

    // adjustQuotaDelta clamps to [0, limit].
    await adjustQuotaDelta(db, "2026-12-16", -999, 999_999, -999_999, now);
    const adjusted = db.quotaLedger.get("2026-12-16");
    assert.ok(adjusted);
    assert.equal(adjusted.d1_reads, 0);
    assert.equal(adjusted.d1_writes, QUOTA_LIMITS.D1_WRITES);
    assert.equal(adjusted.r2_class_a, 0);
  });

  it("short-circuits runPollTick when quota_ledger is exhausted", async () => {
    const db = new MockD1Database();
    const r2 = new MockR2Bucket();
    const now = Date.parse("2026-12-19T12:04:00.000Z");
    const day = toUtcDay(now);
    await reserveQuota(db, day, 100, 25_000, 10, now);

    const fetched: string[] = [];
    const env: Env = {
      EYEEH_DB: db,
      EYEEH_SNAPSHOTS: r2,
      PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
      PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
      SHARD_COUNT: "3",
    };
    const summary = await runPollTick(env, now, makeFakeFetch(fetched));
    assert.equal(summary.skipped, true);
    assert.equal(summary.reason, "quota_exceeded");
    assert.equal(fetched.length, 0);
    assert.equal(r2.putLog.length, 0);
  });
});

describe("persistShardResults, refreshDailyRollups, and pruneRetentionTick", () => {
  it("preserves last_changed_at_ms when unchanged, logs transitions only on change, and batches <= 50", async () => {
    const db = new MockD1Database();
    const t0 = Date.parse("2026-12-19T10:00:00.000Z");
    const t1 = t0 + 120_000;
    const t2 = t1 + 120_000;

    const baseResult = (status: PollResult["status"], checkedAtMs: number): PollResult => ({
      slug: "github",
      shard: 0,
      status,
      status_detail: "Status update",
      region_summary: {},
      incidents: [],
      etag: '"v1"',
      last_modified: null,
      content_sha256: "a".repeat(64),
      checked_at_ms: checkedAtMs,
      latency_ms: 42,
      http_status: 200,
      not_modified: false,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
    });

    await persistShardResults(db, new Map(), [baseResult("operational", t0)], t0);
    assert.equal(db.transitions.length, 0);
    assert.equal(db.serviceState.get("github")?.last_changed_at_ms, t0);

    // Same status preserves last_changed_at_ms and inserts no transition.
    await persistShardResults(
      db,
      new Map(db.serviceState),
      [baseResult("operational", t1)],
      t1,
    );
    assert.equal(db.transitions.length, 0);
    assert.equal(db.serviceState.get("github")?.last_checked_at_ms, t1);
    assert.equal(db.serviceState.get("github")?.last_changed_at_ms, t0);

    // Status change updates last_changed_at_ms and inserts one transition.
    await persistShardResults(
      db,
      new Map(db.serviceState),
      [baseResult("degraded", t2)],
      t2,
    );
    assert.equal(db.transitions.length, 1);
    assert.equal(db.transitions[0].from_status, "operational");
    assert.equal(db.transitions[0].to_status, "degraded");
    assert.equal(db.serviceState.get("github")?.last_changed_at_ms, t2);

    // link_only forces 0 sentinels.
    await persistShardResults(
      db,
      new Map(db.serviceState),
      [{ ...baseResult("link_only", t2), slug: "rogers" }],
      t2,
    );
    assert.equal(db.serviceState.get("rogers")?.last_checked_at_ms, 0);
    assert.equal(db.serviceState.get("rogers")?.last_changed_at_ms, 0);
    assert.equal(db.serviceState.get("rogers")?.last_latency_ms, null);
    assert.equal(db.serviceState.get("rogers")?.last_http_status, null);

    // Daily rollup refresh is idempotent across retries (zero double-counting).
    const day = toUtcDay(t0);
    await refreshDailyRollups(db, day, t2);
    const first = { ...db.dailyRollups.get(`github::${day}`)! };
    await refreshDailyRollups(db, day, t2);
    const second = db.dailyRollups.get(`github::${day}`)!;
    assert.deepEqual(second, first);
    assert.equal(second.checks_total, 3);
    assert.equal(second.checks_operational, 2);
    assert.equal(second.checks_degraded, 1);
    assert.equal(second.worst_status, "degraded");

    // Batch chunking stays <= 50 even with 60 results (120 statements).
    const many: PollResult[] = [];
    for (let i = 0; i < 60; i += 1) {
      many.push({ ...baseResult("operational", t2), slug: `svc-${i}` });
    }
    await persistShardResults(db, new Map(), many, t2);
    assert.ok(db.batchSizes.every((size) => size <= D1_BATCH_MAX_STATEMENTS));
  });

  it("drains retention at LIMIT 250 per table and spares unresolved incidents", async () => {
    const db = new MockD1Database();
    const now = Date.parse("2026-12-19T12:00:00.000Z");
    const oldHourly = now - 31 * DAY_MS;
    const oldIncident = now - 91 * DAY_MS;
    const oldDay = toUtcDay(now - 96 * DAY_MS);

    for (let i = 0; i < 270; i += 1) {
      db.hourlyRollups.set(`s-${i}::${oldHourly}`, {
        slug: `s-${i}`,
        hour_bucket_ms: oldHourly,
        checks_total: 1,
        checks_operational: 1,
        checks_degraded: 0,
        checks_outage: 0,
        checks_maintenance: 0,
        checks_unknown: 0,
        worst_status: "operational",
      });
      db.dailyRollups.set(`s-${i}::${oldDay}`, {
        slug: `s-${i}`,
        utc_day: oldDay,
        checks_total: 1,
        checks_operational: 1,
        checks_degraded: 0,
        checks_outage: 0,
        checks_maintenance: 0,
        checks_unknown: 0,
        worst_status: "operational",
      });
      db.incidents.set(`inc-${i}`, {
        incident_id: `inc-${i}`,
        slug: "github",
        vendor_incident_id: `${i}`,
        title: "Old resolved",
        summary: "",
        impact: "degraded",
        status: "resolved",
        vendor_url: "https://www.githubstatus.com/",
        regions_json: "[]",
        started_at_ms: oldIncident,
        updated_at_ms: oldIncident,
        resolved_at_ms: oldIncident,
        source: "platform_probe",
        ai_analysis_json: null,
        ai_analyzed_at_ms: null,
      });
      db.transitions.push({
        id: i + 1,
        slug: "github",
        from_status: "operational",
        to_status: "degraded",
        observed_at_ms: oldIncident,
        incident_id: null,
      });
    }
    db.incidents.set("inc-active", {
      incident_id: "inc-active",
      slug: "github",
      vendor_incident_id: "active",
      title: "Still active",
      summary: "",
      impact: "degraded",
      status: "investigating",
      vendor_url: "https://www.githubstatus.com/",
      regions_json: "[]",
      started_at_ms: oldIncident,
      updated_at_ms: oldIncident,
      resolved_at_ms: null,
      source: "platform_probe",
      ai_analysis_json: null,
      ai_analyzed_at_ms: null,
    });
    db.quotaLedger.set(oldDay, {
      utc_day: oldDay,
      d1_reads: 10,
      d1_writes: 10,
      r2_class_a: 1,
      cron_runs: 1,
      ai_calls: 0,
      updated_at_ms: oldIncident,
    });

    const tick1 = await pruneRetentionTick(db, now);
    assert.equal(db.hourlyRollups.size, 20);
    assert.equal(db.dailyRollups.size, 20);
    assert.equal(db.incidents.size, 21); // 20 resolved + 1 active
    assert.equal(db.transitions.length, 20);
    assert.equal(db.quotaLedger.size, 0);
    assert.equal(tick1.deleted, 250 * 4 + 1);
    assert.equal(db.incidents.has("inc-active"), true);
  });

  it("B1: auto-resolves absent open incidents on clean authoritative polls and preserves them on 304/failure/non-authoritative", async () => {
    const db = new MockD1Database();
    const t0 = Date.parse("2026-12-19T12:00:00.000Z");
    const makePoll = (overrides: Partial<PollResult> = {}): PollResult => ({
      slug: "github",
      shard: 0,
      status: "degraded",
      status_detail: "Degraded",
      region_summary: {},
      incidents: [],
      etag: '"v1"',
      last_modified: null,
      content_sha256: "b".repeat(64),
      checked_at_ms: t0,
      latency_ms: 35,
      http_status: 200,
      not_modified: false,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      incidents_authoritative: true,
      ...overrides,
    });

    // Seed two active GitHub incidents.
    await persistShardResults(
      db,
      new Map(),
      [
        makePoll({
          incidents: [
            {
              incident_id: "github:inc-keep",
              slug: "github",
              vendor_incident_id: "inc-keep",
              title: "Keep open",
              summary: "",
              impact: "degraded",
              status: "investigating",
              vendor_url: "https://www.githubstatus.com/",
              regions: [],
              ca_impacted: true,
              started_at_ms: t0,
              updated_at_ms: t0,
              resolved_at_ms: null,
              source: "platform_probe",
            },
            {
              incident_id: "github:inc-close",
              slug: "github",
              vendor_incident_id: "inc-close",
              title: "Will resolve",
              summary: "",
              impact: "degraded",
              status: "investigating",
              vendor_url: "https://www.githubstatus.com/",
              regions: [],
              ca_impacted: true,
              started_at_ms: t0,
              updated_at_ms: t0,
              resolved_at_ms: null,
              source: "platform_probe",
            },
          ],
        }),
      ],
      t0,
    );

    // 304, failed, and incidents_authoritative=false must all preserve open incidents.
    await persistShardResults(db, new Map(db.serviceState), [makePoll({ not_modified: true, checked_at_ms: t0 + 120_000 })], t0 + 120_000);
    await persistShardResults(db, new Map(db.serviceState), [makePoll({ failed: true, checked_at_ms: t0 + 240_000 })], t0 + 240_000);
    await persistShardResults(db, new Map(db.serviceState), [makePoll({ incidents_authoritative: false, checked_at_ms: t0 + 360_000 })], t0 + 360_000);
    assert.equal(db.incidents.get("github:inc-keep")?.resolved_at_ms, null);
    assert.equal(db.incidents.get("github:inc-close")?.resolved_at_ms, null);

    // Authoritative poll listing only inc-keep closes inc-close and spares inc-keep.
    const tResolve = t0 + 480_000;
    await persistShardResults(
      db,
      new Map(db.serviceState),
      [
        makePoll({
          checked_at_ms: tResolve,
          incidents: [
            {
              incident_id: "github:inc-keep",
              slug: "github",
              vendor_incident_id: "inc-keep",
              title: "Keep open",
              summary: "",
              impact: "degraded",
              status: "monitoring",
              vendor_url: "https://www.githubstatus.com/",
              regions: [],
              ca_impacted: true,
              started_at_ms: t0,
              updated_at_ms: tResolve,
              resolved_at_ms: null,
              source: "platform_probe",
            },
          ],
        }),
      ],
      tResolve,
    );
    assert.equal(db.incidents.get("github:inc-keep")?.resolved_at_ms, null);
    assert.equal(db.incidents.get("github:inc-close")?.resolved_at_ms, tResolve);
    assert.equal(db.incidents.get("github:inc-close")?.status, "resolved");

    // Empty authoritative poll closes inc-keep too.
    const tClear = tResolve + 120_000;
    await persistShardResults(
      db,
      new Map(db.serviceState),
      [makePoll({ status: "operational", checked_at_ms: tClear, incidents: [] })],
      tClear,
    );
    assert.equal(db.incidents.get("github:inc-keep")?.resolved_at_ms, tClear);
    assert.equal(db.incidents.get("github:inc-keep")?.status, "resolved");
  });
});

describe("R2 delta gate and RFC 9111 Cache-Control (E4, E5)", () => {
  it("performs 0 puts on unchanged bytes, re-puts on header/body changes, and never uses s-maxage or list()", async () => {
    assert.equal(
      CACHE_CONTROL_FAST,
      "public, max-age=60, stale-while-revalidate=300, stale-if-error=86400",
    );
    assert.equal(
      CACHE_CONTROL_SLOW,
      "public, max-age=300, stale-while-revalidate=900, stale-if-error=86400",
    );
    assert.equal(/s-maxage/i.test(CACHE_CONTROL_FAST), false);
    assert.equal(/s-maxage/i.test(CACHE_CONTROL_SLOW), false);

    const bucket = new MockR2Bucket();
    assert.equal("list" in bucket, false);

    const items = [
      {
        key: "/v1/catalog.json",
        body: '{"ok":true}',
        contentType: "application/json; charset=utf-8",
        cacheControl: CACHE_CONTROL_SLOW,
      },
      {
        key: "/feed.xml",
        body: "<feed/>",
        contentType: "application/atom+xml; charset=utf-8",
        cacheControl: CACHE_CONTROL_FAST,
      },
    ];

    const first = await publishArtifactsDelta(bucket, new Map(), items, 1000);
    assert.deepEqual(first.uploaded, ["v1/catalog.json", "feed.xml"]);
    assert.equal(first.r2ClassA, 2);

    const digests = new Map(first.updatedDigests.map((d) => [d.artifact_key, d]));
    const second = await publishArtifactsDelta(bucket, digests, items, 2000);
    assert.equal(second.uploaded.length, 0);
    assert.equal(second.skipped.length, 2);
    assert.equal(second.r2ClassA, 0);
    assert.equal(bucket.putLog.length, 2);

    const third = await publishArtifactsDelta(
      bucket,
      digests,
      [items[0], { ...items[1], body: "<feed><entry/></feed>" }],
      3000,
    );
    assert.deepEqual(third.uploaded, ["feed.xml"]);
    assert.deepEqual(third.skipped, ["v1/catalog.json"]);
    assert.equal(third.r2ClassA, 1);
  });
});

describe("JSON, Atom, and SVG artifact generators (E7, E10)", () => {
  it("builds public catalog without internal fields, null sentinels for link_only, and caps incidents at 200", () => {
    const pubCatalog = buildCatalogJson({ catalog: CATALOG }) as {
      services: Array<Record<string, unknown>>;
    };
    assert.equal(pubCatalog.services.length, 33);
    for (const svc of pubCatalog.services) {
      assert.equal("wave1_probe_required" in svc, false);
      assert.equal("probe_config" in svc, false);
      assert.equal("allowed_hosts" in svc, false);
      assert.equal("notes" in svc, false);
      assert.equal("shard" in svc, false);
      assert.ok(svc.network, "Expected network metadata in public catalog");
    }

    const now = Date.parse("2026-12-19T12:00:00.000Z");
    const states = new Map<string, ServiceStateRow>([
      [
        "rogers",
        {
          slug: "rogers",
          shard: 0,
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
        },
      ],
      [
        "github",
        {
          slug: "github",
          shard: 0,
          status: "operational",
          status_detail: "Direct probe OK (HTTP 200, 42ms)",
          region_summary_json: "{}",
          etag: null,
          last_modified: null,
          content_sha256: null,
          last_checked_at_ms: now,
          last_changed_at_ms: now - HOUR_MS,
          consecutive_failures: 0,
          backoff_until_ms: 0,
          last_latency_ms: 42,
          last_http_status: 200,
        },
      ],
    ]);

    const manyIncidents: IncidentRow[] = [];
    for (let i = 0; i < 220; i += 1) {
      manyIncidents.push({
        incident_id: `github:inc-${i}`,
        slug: "github",
        vendor_incident_id: `inc-${i}`,
        title: `Incident ${i}`,
        summary: "Details",
        impact: "degraded",
        status: i === 0 ? "investigating" : "resolved",
        vendor_url: i === 0 ? "javascript:alert(1)" : "https://www.githubstatus.com/incidents/1",
        regions_json: "[]",
        started_at_ms: now - i * 1000,
        updated_at_ms: now - i * 1000,
        resolved_at_ms: i === 0 ? null : now - i * 1000,
        source: "platform_probe",
        ai_analysis_json: null,
        ai_analyzed_at_ms: null,
      });
    }

    const incArtifact = buildIncidentsJson({ catalog: CATALOG, incidents: manyIncidents }) as {
      count: number;
      incidents: Array<{ vendor_url: string }>;
    };
    assert.equal(incArtifact.count, 200);
    assert.equal(incArtifact.incidents[0].vendor_url, "https://www.githubstatus.com/");

    const statusDoc = buildStatusJson({
      catalog: {
        ...CATALOG,
        services: CATALOG.services.map((s) =>
          s.slug === "rogers"
            ? {
                ...s,
                adapter: "official_link_only",
                probe_endpoint: null,
                probe_type: null,
                probe_config: null,
              }
            : s,
        ),
      },
      states,
      incidents: manyIncidents.slice(0, 1),
      hourly24h: [
        {
          slug: "github",
          hour_bucket_ms: toHourBucketMs(now),
          checks_total: 4,
          checks_operational: 4,
          checks_degraded: 0,
          checks_outage: 0,
          checks_maintenance: 0,
          checks_unknown: 0,
          worst_status: "operational",
        },
      ],
      generatedAtMs: now,
    }) as {
      schema_version: number;
      ca_impacted_count: number;
      services: Array<Record<string, unknown>>;
    };
    assert.equal(statusDoc.schema_version, 4);
    assert.equal(statusDoc.ca_impacted_count, 1);

    const rogers = statusDoc.services.find((s) => s.slug === "rogers")!;
    assert.equal(rogers.status, "link_only");
    assert.equal(rogers.last_checked_at, null);
    assert.equal(rogers.last_changed_at, null);
    assert.equal(rogers.uptime_24h_pct, null);
    assert.equal(rogers.latency_ms, null);
    assert.equal((rogers.bars_24h as unknown[]).length, 24);

    const gh = statusDoc.services.find((s) => s.slug === "github")!;
    assert.equal(gh.last_checked_at, new Date(now).toISOString());
    assert.equal(gh.uptime_24h_pct, 100);
    assert.equal(gh.latency_ms, 42);
    assert.equal(gh.http_status, 200);
    assert.equal((gh.bars_24h as unknown[]).length, 24);
  });

  it("generates zero-CDATA escaped Atom 1.0 with RFC 4151 tag URIs and 50-entry cap", () => {
    const now = Date.parse("2026-12-19T12:00:00.000Z");
    const incidents: IncidentRow[] = [];
    for (let i = 0; i < 60; i += 1) {
      incidents.push({
        incident_id: `github:x${i}`,
        slug: "github",
        vendor_incident_id: i === 0 ? "bad/id?<1>" : `id-${i}`,
        title: i === 0 ? '<script>alert(1)</script>API & "Auth" <down>' : `Notice ${i}`,
        summary: i === 0 ? '<img src=x onerror=alert(1)>Degraded > 5% & "slow"' : "Normal",
        impact: "degraded",
        status: "investigating",
        vendor_url: i === 0 ? "https://evil.example/phish" : "https://www.githubstatus.com/inc",
        regions_json: "[]",
        started_at_ms: now - i * 1000,
        updated_at_ms: now - i * 1000,
        resolved_at_ms: null,
        source: "platform_probe",
        ai_analysis_json: null,
        ai_analyzed_at_ms: null,
      });
    }

    const xml = buildAtomFeedXml({ catalog: CATALOG, incidents });
    assert.equal(xml.includes("CDATA"), false);
    assert.equal(xml.includes("<script>"), false);
    assert.equal(xml.includes("onerror"), false);
    assert.equal(xml.includes("evil.example"), false);
    assert.equal(xml.includes('type="text"'), true);
    assert.equal(xml.includes("&amp;"), true);
    const alternateHrefs = [
      ...xml.matchAll(/<link rel="alternate" type="text\/html" href="([^"]+)"\/>/g),
    ].map((m) => m[1]);
    assert.equal(
      alternateHrefs.some((href) => new URL(href).href === "https://www.githubstatus.com/"),
      true,
    );
    assert.match(xml, /<id>tag:eyeeh\.ca,2026:incident:github:[0-9a-f]{16}:investigating<\/id>/);
    const entryCount = (xml.match(/<entry>/g) ?? []).length;
    assert.equal(entryCount, 50);
  });

  it("renders accessible hardcoded SVG badges with #0f172a on #eab308 and See vendor for link_only", () => {
    const github = SERVICES_BY_SLUG.get("github")!;
    const degradedSvg = buildBadgeSvg(github, "degraded");
    assert.equal(degradedSvg.includes('role="img"'), true);
    assert.equal(degradedSvg.includes("<title>GitHub: Degraded</title>"), true);
    assert.equal(degradedSvg.includes('aria-label="GitHub: Degraded"'), true);
    assert.equal(degradedSvg.includes(`fill="${STATUS_COLORS.degraded.bg}"`), true);
    assert.equal(degradedSvg.includes(`fill="${STATUS_COLORS.degraded.fg}"`), true);
    assert.equal(degradedSvg.includes("#eab308"), true);
    assert.equal(degradedSvg.includes("#0f172a"), true);

    const rogers = SERVICES_BY_SLUG.get("rogers")!;
    const syntheticLinkOnly = {
      ...rogers,
      adapter: "official_link_only" as const,
      probe_endpoint: null,
      probe_type: null,
      probe_config: null,
    };
    // Even if passed major_outage, official_link_only always renders "See vendor" on #334155.
    const linkOnlySvg = buildBadgeSvg(syntheticLinkOnly, "major_outage");
    assert.equal(linkOnlySvg.includes(STATUS_LABELS.link_only), true);
    assert.equal(linkOnlySvg.includes("See vendor"), true);
    assert.equal(linkOnlySvg.includes("#334155"), true);
    assert.equal(linkOnlySvg.includes("Major Outage"), false);
    assert.equal(linkOnlySvg.includes("<script"), false);
  });
});

describe("route-less Worker fetch() and 3-shard runPollTick() (E2, E4, E5, E10)", () => {
  it("returns hardened 404 from fetch() and strips leading slashes via computeR2Key()", async () => {
    assert.equal(computeR2Key("/v1/status.json"), "v1/status.json");
    assert.equal(computeR2Key("///feed.xml"), "feed.xml");

    const env: Env = {
      EYEEH_DB: new MockD1Database(),
      EYEEH_SNAPSHOTS: new MockR2Bucket(),
      PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
      PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
      SHARD_COUNT: "3",
    };
    const res = await worker.fetch(new Request("https://eyeeh-poller.invalid/"), env, {
      waitUntil() {},
    });
    assert.equal(res.status, 404);
    assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
    assert.equal(res.headers.get("Content-Security-Policy"), "default-src 'none'; sandbox");
    assert.equal(res.headers.get("Cache-Control"), "no-store");
  });

  it("executes all 3 shards end-to-end, seeds 33 service_state rows, publishes all 44 R2 keys, and delta-skips quiet repeat tick", async () => {
    const db = new MockD1Database();
    const r2 = new MockR2Bucket();
    const requestedUrls: string[] = [];
    const fakeFetch = makeFakeFetch(requestedUrls);
    const env: Env = {
      EYEEH_DB: db,
      EYEEH_SNAPSHOTS: r2,
      PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
      PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
      SHARD_COUNT: "3",
    };

    // Three consecutive 2-minute ticks hit shards 0, 1, and 2 (aligned away from :00/:15/:30/:45).
    const tShard0 = Date.parse("2026-12-19T12:04:00.000Z"); // shard 2 -> check mod 3
    const baseMs = Math.floor(tShard0 / 360_000) * 360_000 + 240_000;
    const s0 = await runPollTick(env, baseMs, fakeFetch);
    const s1 = await runPollTick(env, baseMs + 120_000, fakeFetch);
    const s2 = await runPollTick(env, baseMs + 240_000, fakeFetch);

    assert.deepEqual(new Set([s0.shard, s1.shard, s2.shard]), new Set([0, 1, 2]));
    assert.equal(s0.skipped, false);
    assert.equal(s1.skipped, false);
    assert.equal(s2.skipped, false);

    // Zero link_only services were ever probed.
    const linkOnlyHosts = new Set(
      SERVICES.filter((svc) => svc.adapter === "official_link_only").flatMap((svc) => [
        ...svc.allowed_hosts,
      ]),
    );
    for (const url of requestedUrls) {
      const host = new URL(url).hostname.toLowerCase();
      assert.equal(linkOnlyHosts.has(host), false, `Must never probe link_only host ${host}`);
    }

    // All 33 services exist in service_state (0 official_link_only, 33 probed operational).
    const expectedLinkOnly = SERVICES.filter((svc) => svc.adapter === "official_link_only").length;
    const expectedPolled = SERVICES.length - expectedLinkOnly;
    const allStates = await loadAllServiceStates(db);
    assert.equal(allStates.rows.length, 33);
    assert.equal(expectedLinkOnly, 0);
    assert.equal(expectedPolled, 33);
    assert.equal(allStates.rows.filter((r) => r.status === "link_only").length, expectedLinkOnly);
    assert.equal(allStates.rows.filter((r) => r.status === "operational").length, expectedPolled);
    for (const row of allStates.rows.filter((r) => r.status === "link_only")) {
      assert.equal(row.last_checked_at_ms, 0);
      assert.equal(row.last_changed_at_ms, 0);
    }

    // All 44 R2 keys published (11 static + 33 badges), no leading slashes, valid RFC 9111 Cache-Control.
    const expectedKeys = new Set<string>([
      "v1/status.json",
      "v1/history-24h.json",
      "v1/history-90d.json",
      "v1/incidents.json",
      "v1/catalog.json",
      "v1/breaches.json",
      "v1/network-ca.json",
      "feed.xml",
      "rss.xml",
      "breaches.xml",
      "network.xml",
      ...SERVICES.map((svc) => `badges/${svc.slug}.svg`),
    ]);
    assert.equal(expectedKeys.size, 44);
    assert.deepEqual(new Set(r2.objects.keys()), expectedKeys);
    for (const [key, obj] of r2.objects.entries()) {
      assert.equal(key.startsWith("/"), false);
      const cc = obj.options?.httpMetadata?.cacheControl ?? "";
      const expectedCc =
        key === "v1/status.json" || key === "feed.xml" || key === "rss.xml"
          ? CACHE_CONTROL_FAST
          : CACHE_CONTROL_SLOW;
      assert.equal(cc, expectedCc, `Unexpected Cache-Control on ${key}`);
      assert.equal(/s-maxage/i.test(cc), false);
    }

    const digests = await loadArtifactDigests(db);
    assert.equal(digests.rows.length, 44);
    assert.ok(db.batchSizes.every((size) => size <= D1_BATCH_MAX_STATEMENTS));

    // Quiet repeat tick (non-quarter-hour, unchanged statuses) only re-uploads v1/status.json.
    const quietTickMs = baseMs + 360_000; // 12:10:00Z, shard 2 again
    const quietSummary = await runPollTick(env, quietTickMs, fakeFetch);
    assert.equal(quietSummary.uploadedCount, 1);
    assert.equal(quietSummary.r2ClassA, 1);
    assert.equal(r2.putLog[r2.putLog.length - 1], "v1/status.json");

    // Helper sanity: upsertArtifactDigests works with empty array.
    const noop = await upsertArtifactDigests(db, []);
    assert.equal(noop.rowsWritten, 0);
  });

  it("B2 & N1: gates pruneRetentionTick to top-of-hour and refreshes yesterday's daily_rollups at 00:00 UTC", async () => {
    const db = new MockD1Database();
    const r2 = new MockR2Bucket();
    const env: Env = {
      EYEEH_DB: db,
      EYEEH_SNAPSHOTS: r2,
      PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
      PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
      SHARD_COUNT: "3",
    };
    const fakeFetch = makeFakeFetch([]);

    // Seed an expired resolved incident and a late-night hourly rollup from yesterday (23:00 UTC).
    const midnightMs = Date.parse("2026-12-20T00:00:00.000Z");
    const yesterdayDay = toUtcDay(midnightMs - DAY_MS);
    const lateHourMs = Date.parse("2026-12-19T23:00:00.000Z");
    db.hourlyRollups.set(`github::${lateHourMs}`, {
      slug: "github",
      hour_bucket_ms: lateHourMs,
      checks_total: 7,
      checks_operational: 6,
      checks_degraded: 1,
      checks_outage: 0,
      checks_maintenance: 0,
      checks_unknown: 0,
      worst_status: "degraded",
    });
    db.incidents.set("github:expired", {
      incident_id: "github:expired",
      slug: "github",
      vendor_incident_id: "expired",
      title: "Expired",
      summary: "",
      impact: "degraded",
      status: "resolved",
      vendor_url: "https://www.githubstatus.com/",
      regions_json: "[]",
      started_at_ms: midnightMs - 95 * DAY_MS,
      updated_at_ms: midnightMs - 95 * DAY_MS,
      resolved_at_ms: midnightMs - 95 * DAY_MS,
      source: "platform_probe",
      ai_analysis_json: null,
      ai_analyzed_at_ms: null,
    });

    // Non-top-of-hour tick (23:58 UTC) must NOT prune expired rows.
    const preMidnight = await runPollTick(env, midnightMs - 120_000, fakeFetch);
    assert.equal(preMidnight.prunedRows, 0);
    assert.equal(db.incidents.has("github:expired"), true);

    // Simulate a late 23:59 UTC check written to yesterday's rollup after 23:58 tick.
    const lateEntry = db.hourlyRollups.get(`github::${lateHourMs}`)!;
    lateEntry.checks_total += 2;
    lateEntry.checks_operational += 2;

    // 00:00 UTC tick must prune expired rows AND fold the updated 23:00 UTC checks into yesterday's daily_rollups.
    const atMidnight = await runPollTick(env, midnightMs, fakeFetch);
    assert.equal(atMidnight.prunedRows, 1);
    assert.equal(db.incidents.has("github:expired"), false);
    const yestRollup = db.dailyRollups.get(`github::${yesterdayDay}`);
    assert.ok(yestRollup);
    assert.equal(yestRollup.checks_total, lateEntry.checks_total);
    assert.equal(yestRollup.worst_status, "degraded");
  });

  it("D1 budget & idle vendor DoH: skips tick on exhausted quota, protects >= 23k write reserve, and publishes vendor_dns in idle window", async () => {
    const idleTickMs = Date.parse("2026-12-22T12:18:00.000Z"); // 18 % 15 = 3 > 1, isNetworkWindow (:18)
    const utcDay = toUtcDay(idleTickMs);

    // 1. Exhausted daily D1 write quota immediately skips tick with 0 external fetches and 0 R2 puts
    const fullDb = new MockD1Database();
    const fullR2 = new MockR2Bucket();
    await reserveQuota(fullDb, utcDay, 0, QUOTA_LIMITS.D1_WRITES, 0, idleTickMs);
    let blockedFetchCalls = 0;
    const blockedRes = await runPollTick(
      {
        EYEEH_DB: fullDb,
        EYEEH_SNAPSHOTS: fullR2,
        PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
        PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
        SHARD_COUNT: "3",
      },
      idleTickMs,
      async () => {
        blockedFetchCalls += 1;
        throw new Error("must not fetch");
      },
    );
    assert.equal(blockedRes.skipped, true);
    assert.equal(blockedRes.reason, "quota_exceeded");
    assert.equal(blockedFetchCalls, 0);
    assert.equal(fullR2.putLog.length, 0);

    // Seed all network + breach sync states & breach digests so needBreaches=false and isNetworkWindow triggers cleanly
    const seedFreshNetSync = async (db: MockD1Database): Promise<void> => {
      for (const key of [
        "net_doh_ca",
        "net_ioda_ca",
        "net_atlas_ca",
        "net_ripestat_ca",
        "net_peeringdb_ixps",
        "net_radar_ca",
        "net_ripestat_asns",
      ]) {
        await db
          .prepare(
            "INSERT INTO feed_sync_state (feed_key, etag, last_modified, content_sha256, last_synced_at_ms, last_status) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
          )
          .bind(key, null, null, null, idleTickMs - 30_000, 200)
          .run();
      }
      await upsertArtifactDigests(
        db,
        [
          {
            artifact_key: computeR2Key("/v1/breaches.json"),
            content_sha256: "seed",
            cache_control: "public, max-age=300",
            content_type: "application/json",
            byte_length: 2,
            published_at_ms: idleTickMs - 30_000,
          },
          {
            artifact_key: computeR2Key("/breaches.xml"),
            content_sha256: "seed",
            cache_control: "public, max-age=300",
            content_type: "application/rss+xml",
            byte_length: 2,
            published_at_ms: idleTickMs - 30_000,
          },
        ],
      );
      await upsertNetworkIspStates(
        db,
        CANADIAN_NETWORKS.map((n) => ({
          asn: n.asn,
          slug: n.slug,
          name: n.name,
          tier: n.tier,
          region: n.region,
          announced: 1,
          holder: null,
          v4_prefixes_ris: null,
          v6_prefixes_ris: null,
          v4_ips: null,
          v6_48s: null,
          ris_peers_v4_seeing: null,
          ris_peers_v4_total: null,
          ris_peers_v6_seeing: null,
          ris_peers_v6_total: null,
          observed_neighbours: null,
          ioda_bgp_latest: null,
          ioda_bgp_baseline: null,
          ioda_ping_latest: null,
          atlas_probes_connected: null,
          atlas_probes_disconnected: null,
          atlas_anchors: null,
          last_ripestat_at_ms: idleTickMs - 30_000,
          last_ioda_at_ms: idleTickMs - 30_000,
          last_atlas_at_ms: idleTickMs - 30_000,
          status: "operational",
          status_detail: "Seeded operational",
          updated_at_ms: idleTickMs - 30_000,
        })),
      );
    };

    const fetchedUrls: string[] = [];
    const baseFakeFetch = makeFakeFetch(fetchedUrls);
    const dohFriendlyFetch: FetchLike = async (input, init) => {
      const u = String(input);
      const parsed = new URL(u);
      if (parsed.hostname === "cloudflare-dns.com" || parsed.hostname === "dns.google") {
        return new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [{ type: 1, TTL: 120, data: "198.51.100.42" }],
          }),
          { status: 200, headers: { "content-type": "application/dns-json" } },
        );
      }
      return baseFakeFetch(u, init);
    };

    // 2. Near-ceiling daily D1 writes (>= 23,000) skips vendor_dns_health while completing core service probes
    const highWriteDb = new MockD1Database();
    const highWriteR2 = new MockR2Bucket();
    await seedFreshNetSync(highWriteDb);
    await reserveQuota(highWriteDb, utcDay, 100, 23_100, 0, idleTickMs);
    const highWriteSummary = await runPollTick(
      {
        EYEEH_DB: highWriteDb,
        EYEEH_SNAPSHOTS: highWriteR2,
        PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
        PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
        SHARD_COUNT: "3",
      },
      idleTickMs,
      dohFriendlyFetch,
    );
    assert.equal(highWriteSummary.skipped, false);
    assert.equal(highWriteDb.networkMeta.has("vendor_dns_health"), false);

    // 3. Healthy write headroom inside idle isNetworkWindow polls 4 vendor DoH targets & publishes /v1/network-ca.json
    const idleDb = new MockD1Database();
    const idleR2 = new MockR2Bucket();
    const capturedBodies = new Map<string, string>();
    const wrappedR2: R2LikeBucket = {
      async put(key: string, value: string, options?: R2PutOptions) {
        capturedBodies.set(key, value);
        return idleR2.put(key, value, options);
      },
    };
    await seedFreshNetSync(idleDb);
    await reserveQuota(idleDb, utcDay, 50, 100, 0, idleTickMs);
    const idleSummary = await runPollTick(
      {
        EYEEH_DB: idleDb,
        EYEEH_SNAPSHOTS: wrappedR2,
        PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
        PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
        SHARD_COUNT: "3",
      },
      idleTickMs,
      dohFriendlyFetch,
    );
    assert.equal(idleSummary.skipped, false);
    assert.equal(idleDb.networkMeta.has("vendor_dns_health"), true);
    const netBody = capturedBodies.get("v1/network-ca.json");
    assert.ok(netBody, "Expected v1/network-ca.json published when vendor_dns_health updated");
    const netPayload = JSON.parse(netBody) as {
      summary?: {
        vendor_dns_checked: number;
        vendor_dns_healthy: number;
        vendor_dns_dnssec: number;
      };
      vendor_dns?: unknown[];
    };
    assert.ok(netPayload.summary);
    assert.equal(netPayload.summary.vendor_dns_checked, 4);
    assert.equal(netPayload.summary.vendor_dns_healthy, 4);
    assert.equal(netPayload.summary.vendor_dns_dnssec, 4);
    assert.ok(Array.isArray(netPayload.vendor_dns));
    assert.equal(netPayload.vendor_dns.length, 4);
  });
});
