/**
 * Coalesced D1 persistence, idempotent rollups, retention drain, and shared-account
 * quota_ledger circuit breaker for EyeEh.
 * Enforces invariant E5 (zero raw per-poll rows; d1_reads <= 500k, d1_writes <= 25k, r2_class_a <= 5k).
 */

import type {
  ArtifactDigestRow,
  BreachRow,
  CanonicalStatus,
  D1LikeDatabase,
  D1LikePreparedStatement,
  D1Result,
  DailyRollupRow,
  FeedSyncStateRow,
  HourlyRollupRow,
  IncidentRow,
  NetworkDnsStateRow,
  NetworkEventRow,
  NetworkIspStateRow,
  NetworkMetaRow,
  PollResult,
  ServiceConfig,
  ServiceStateRow,
} from "./types.ts";
import type { AdvisoryPollResult } from "./adapters/vendor-advisories.ts";

export const QUOTA_LIMITS = {
  D1_READS: 500_000,
  D1_WRITES: 25_000,
  R2_CLASS_A: 5_000,
  AI_CALLS: 25,
} as const;

export const D1_BATCH_MAX_STATEMENTS = 50;
export const RETENTION_DELETE_LIMIT = 250;

const HOUR_MS = 3_600_000;
const DAY_MS = 86_400_000;
const HOURLY_RETENTION_MS = 30 * DAY_MS;
const DAILY_RETENTION_DAYS = 95;
const INCIDENT_RETENTION_MS = 90 * DAY_MS;
const TRANSITION_RETENTION_MS = 90 * DAY_MS;
const LEDGER_RETENTION_DAYS = 90;
const NETWORK_EVENT_OPEN_MAX_MS = 180 * DAY_MS;
const BREACH_RETENTION_MS = 365 * DAY_MS;
const MAX_NOT_IN_PARAMS = 80;

export interface PollCacheRow {
  cache_key: string;
  payload_json: string;
  updated_at_ms: number;
}

export interface QuotaReservationResult {
  allowed: boolean;
  rowsRead: number;
  rowsWritten: number;
}

export interface D1UsageTotals {
  rowsRead: number;
  rowsWritten: number;
}

export interface D1RowsResult<T> extends D1UsageTotals {
  rows: T[];
}

export interface PersistShardResult extends D1UsageTotals {
  statusChanged: boolean;
  incidentsMutated: boolean;
  persistedCount: number;
  flushedHourlyRows: HourlyRollupRow[];
  updatedStates: Map<string, ServiceStateRow>;
}

export interface SeedServicesResult extends D1UsageTotals {
  inserted: number;
}

export interface PruneRetentionResult extends D1UsageTotals {
  deleted: number;
}

export function toUtcDay(epochMs: number): string {
  return new Date(epochMs).toISOString().slice(0, 10);
}

export function utcDayToStartMs(utcDay: string): number {
  const parsed = Date.parse(`${utcDay}T00:00:00.000Z`);
  if (!Number.isFinite(parsed)) {
    throw new Error(`Invalid UTC day format: ${utcDay}`);
  }
  return parsed;
}

export function toHourBucketMs(epochMs: number): number {
  return Math.floor(epochMs / HOUR_MS) * HOUR_MS;
}

export function sumD1Meta(results: readonly D1Result<unknown>[]): D1UsageTotals {
  let rowsRead = 0;
  let rowsWritten = 0;
  for (const res of results) {
    rowsRead += res.meta?.rows_read ?? 0;
    rowsWritten += res.meta?.rows_written ?? 0;
  }
  return { rowsRead, rowsWritten };
}

function clampNonNegativeInt(value: number): number {
  if (!Number.isFinite(value) || value <= 0) {
    return 0;
  }
  return Math.ceil(value);
}

function toSafeSignedInt(value: number): number {
  if (!Number.isFinite(value)) {
    return 0;
  }
  return Math.trunc(value);
}

async function runChunkedBatch(
  db: D1LikeDatabase,
  statements: readonly D1LikePreparedStatement[],
): Promise<D1Result<Record<string, unknown>>[]> {
  if (statements.length === 0) {
    return [];
  }
  const allResults: D1Result<Record<string, unknown>>[] = [];
  for (let i = 0; i < statements.length; i += D1_BATCH_MAX_STATEMENTS) {
    const chunk = statements.slice(i, i + D1_BATCH_MAX_STATEMENTS);
    const batchRes = await db.batch(chunk);
    for (const item of batchRes) {
      allResults.push(item);
    }
  }
  return allResults;
}

/**
 * Runs grouped statement units in <= 50-statement D1 batches without ever
 * splitting a multi-statement unit (e.g. Tier B hourly flush + accumulator reset)
 * across chunk boundaries.
 */
async function runAtomicChunkedBatch(
  db: D1LikeDatabase,
  units: readonly (readonly D1LikePreparedStatement[])[],
): Promise<D1Result<Record<string, unknown>>[]> {
  const allResults: D1Result<Record<string, unknown>>[] = [];
  let chunk: D1LikePreparedStatement[] = [];
  const flushChunk = async () => {
    if (chunk.length === 0) return;
    const batchRes = await db.batch(chunk);
    for (const item of batchRes) {
      allResults.push(item);
    }
    chunk = [];
  };
  for (const unit of units) {
    if (unit.length === 0) continue;
    if (unit.length > D1_BATCH_MAX_STATEMENTS) {
      await flushChunk();
      const splitRes = await runChunkedBatch(db, unit);
      for (const item of splitRes) allResults.push(item);
      continue;
    }
    if (chunk.length + unit.length > D1_BATCH_MAX_STATEMENTS) {
      await flushChunk();
    }
    for (const stmt of unit) {
      chunk.push(stmt);
    }
  }
  await flushChunk();
  return allResults;
}

const WORST_STATUS_RANK: Readonly<Record<CanonicalStatus, number>> = {
  link_only: 0,
  operational: 1,
  unknown: 2,
  maintenance: 3,
  degraded: 4,
  partial_outage: 5,
  major_outage: 6,
};

function worseStatus(a: CanonicalStatus | undefined, b: CanonicalStatus): CanonicalStatus {
  if (!a) return b;
  return WORST_STATUS_RANK[b] > WORST_STATUS_RANK[a] ? b : a;
}

function hourlyCounterIncrements(status: CanonicalStatus): {
  op: number;
  deg: number;
  out: number;
  maint: number;
  unk: number;
} {
  switch (status) {
    case "operational":
      return { op: 1, deg: 0, out: 0, maint: 0, unk: 0 };
    case "degraded":
      return { op: 0, deg: 1, out: 0, maint: 0, unk: 0 };
    case "partial_outage":
    case "major_outage":
      return { op: 0, deg: 0, out: 1, maint: 0, unk: 0 };
    case "maintenance":
      return { op: 0, deg: 0, out: 0, maint: 1, unk: 0 };
    case "unknown":
    case "link_only":
      return { op: 0, deg: 0, out: 0, maint: 0, unk: 1 };
  }
}

/**
 * Purely computes the next coalesced service_state row (including 0009 latency/probe
 * fields and Tier B current-hour rollup accumulators) and, when the hour bucket rolls
 * over, emits the completed previous-hour row to flush into hourly_rollups.
 */
export function computeNextServiceStateRow(
  prev: ServiceStateRow | undefined,
  result: PollResult,
  nowMs: number,
): { row: ServiceStateRow; flushedHourlyRow: HourlyRollupRow | null } {
  const isLinkOnly = result.status === "link_only";
  const lastCheckedAtMs = isLinkOnly ? 0 : Math.trunc(result.checked_at_ms || nowMs);
  const lastChangedAtMs = isLinkOnly
    ? 0
    : prev && prev.status === result.status
      ? Math.trunc(prev.last_changed_at_ms)
      : lastCheckedAtMs;
  const lastLatencyMs =
    isLinkOnly || result.latency_ms === null || !Number.isFinite(result.latency_ms)
      ? null
      : Math.max(0, Math.trunc(result.latency_ms));
  const lastHttpStatus =
    isLinkOnly || result.http_status === null || !Number.isFinite(result.http_status)
      ? null
      : Math.trunc(result.http_status);

  let flushedHourlyRow: HourlyRollupRow | null = null;
  let hrBucketMs = 0;
  let hrTotal = 0;
  let hrOp = 0;
  let hrDeg = 0;
  let hrOut = 0;
  let hrMaint = 0;
  let hrUnk = 0;
  let hrWorst: CanonicalStatus = "unknown";
  let hrLatSum = 0;
  let hrLatCnt = 0;
  let hrLatMax: number | null = null;
  let hrFlaps = 0;

  if (!isLinkOnly) {
    const bucketMs = toHourBucketMs(lastCheckedAtMs);
    const inc = hourlyCounterIncrements(result.status);
    const flapInc = result.flap ? 1 : 0;
    const prevBucketMs = Math.max(0, Math.trunc(prev?.hr_bucket_ms ?? 0));
    const prevTotal = Math.max(0, Math.trunc(prev?.hr_total ?? 0));

    if (prevBucketMs > 0 && prevBucketMs === bucketMs) {
      hrBucketMs = bucketMs;
      hrTotal = prevTotal + 1;
      hrOp = Math.max(0, Math.trunc(prev?.hr_op ?? 0)) + inc.op;
      hrDeg = Math.max(0, Math.trunc(prev?.hr_deg ?? 0)) + inc.deg;
      hrOut = Math.max(0, Math.trunc(prev?.hr_out ?? 0)) + inc.out;
      hrMaint = Math.max(0, Math.trunc(prev?.hr_maint ?? 0)) + inc.maint;
      hrUnk = Math.max(0, Math.trunc(prev?.hr_unk ?? 0)) + inc.unk;
      hrWorst = worseStatus(prev?.hr_worst, result.status);
      hrLatSum =
        Math.max(0, Math.trunc(prev?.hr_lat_sum ?? 0)) + (lastLatencyMs !== null ? lastLatencyMs : 0);
      hrLatCnt =
        Math.max(0, Math.trunc(prev?.hr_lat_cnt ?? 0)) + (lastLatencyMs !== null ? 1 : 0);
      const prevMax = typeof prev?.hr_lat_max === "number" ? prev.hr_lat_max : null;
      hrLatMax =
        lastLatencyMs === null
          ? prevMax
          : prevMax === null
            ? lastLatencyMs
            : Math.max(prevMax, lastLatencyMs);
      hrFlaps = Math.max(0, Math.trunc(prev?.hr_flaps ?? 0)) + flapInc;
    } else {
      if (prevBucketMs > 0 && prevTotal > 0) {
        const prevLatSum = Math.max(0, Math.trunc(prev?.hr_lat_sum ?? 0));
        const prevLatCnt = Math.max(0, Math.trunc(prev?.hr_lat_cnt ?? 0));
        const prevLatMax = typeof prev?.hr_lat_max === "number" ? Math.trunc(prev.hr_lat_max) : null;
        flushedHourlyRow = {
          slug: result.slug,
          hour_bucket_ms: prevBucketMs,
          checks_total: prevTotal,
          checks_operational: Math.max(0, Math.trunc(prev?.hr_op ?? 0)),
          checks_degraded: Math.max(0, Math.trunc(prev?.hr_deg ?? 0)),
          checks_outage: Math.max(0, Math.trunc(prev?.hr_out ?? 0)),
          checks_maintenance: Math.max(0, Math.trunc(prev?.hr_maint ?? 0)),
          checks_unknown: Math.max(0, Math.trunc(prev?.hr_unk ?? 0)),
          worst_status: prev?.hr_worst ?? "unknown",
          avg_latency_ms: prevLatCnt > 0 ? Math.round(prevLatSum / prevLatCnt) : null,
          max_latency_ms: prevLatMax,
          checks_flap: Math.max(0, Math.trunc(prev?.hr_flaps ?? 0)),
          latency_sum_ms: prevLatSum,
          latency_count: prevLatCnt,
        };
      }
      hrBucketMs = bucketMs;
      hrTotal = 1;
      hrOp = inc.op;
      hrDeg = inc.deg;
      hrOut = inc.out;
      hrMaint = inc.maint;
      hrUnk = inc.unk;
      hrWorst = result.status;
      hrLatSum = lastLatencyMs !== null ? lastLatencyMs : 0;
      hrLatCnt = lastLatencyMs !== null ? 1 : 0;
      hrLatMax = lastLatencyMs;
      hrFlaps = flapInc;
    }
  }

  const latModel = result.latency_model;
  const latMu = latModel ? latModel.ewma_ln : (prev?.lat_ewma_mu ?? null);
  const latVar = latModel ? latModel.ewmv_ln : (prev?.lat_ewma_var ?? null);
  const latFast = latModel ? latModel.fast_ln : (prev?.lat_ewma_fast ?? null);
  const latSamples = latModel ? latModel.samples : Math.max(0, Math.trunc(prev?.lat_samples ?? 0));
  const latAnomalyStreak = latModel
    ? latModel.anomaly_streak
    : Math.max(0, Math.trunc(prev?.lat_anomaly_streak ?? 0));
  const latRelearnStreak = result.relearned_latency
    ? 0
    : latAnomalyStreak;
  const latLastColo = result.colo ?? prev?.lat_last_colo ?? null;

  const probePhase =
    result.probe_phase ??
    (result.status === "major_outage" || result.status === "partial_outage"
      ? "outage"
      : result.status === "degraded"
        ? "suspect"
        : "ok");
  const failureClass = result.failure_class ?? "none";
  const consecutiveSuccesses =
    result.consecutive_successes !== undefined
      ? Math.max(0, Math.trunc(result.consecutive_successes))
      : result.status === "operational"
        ? Math.max(0, Math.trunc(prev?.consecutive_successes ?? 0)) + 1
        : 0;
  const firstFailureAtMs =
    result.first_failure_at_ms !== undefined
      ? result.first_failure_at_ms
      : result.status === "operational"
        ? null
        : (prev?.first_failure_at_ms ?? null);
  const recoveryStartedAtMs =
    result.recovery_started_at_ms !== undefined
      ? result.recovery_started_at_ms
      : probePhase === "recovering"
        ? (prev?.recovery_started_at_ms ?? lastCheckedAtMs)
        : null;
  const probeAttempts =
    result.probe_attempts !== undefined
      ? Math.max(0, Math.trunc(result.probe_attempts))
      : 1;
  const checksJson =
    result.checks !== undefined
      ? JSON.stringify(result.checks.slice(0, 3))
      : (prev?.checks_json ?? "[]");
  const dnsCheckJson =
    result.dns_check !== undefined
      ? result.dns_check === null
        ? (prev?.dns_check_json ?? null)
        : JSON.stringify(result.dns_check)
      : (prev?.dns_check_json ?? null);
  const heldTicks =
    result.held_ticks !== undefined
      ? Math.max(0, Math.trunc(result.held_ticks))
      : result.status === "operational"
        ? 0
        : Math.max(0, Math.trunc(prev?.held_ticks ?? 0));

  const row: ServiceStateRow = {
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
    last_latency_ms: lastLatencyMs,
    last_http_status: lastHttpStatus,
    lat_ewma_mu: latMu,
    lat_ewma_var: latVar,
    lat_ewma_fast: latFast,
    lat_samples: latSamples,
    lat_anomaly_streak: latAnomalyStreak,
    lat_relearn_streak: latRelearnStreak,
    lat_last_colo: latLastColo,
    probe_phase: probePhase,
    failure_class: failureClass,
    consecutive_successes: consecutiveSuccesses,
    first_failure_at_ms: firstFailureAtMs,
    recovery_started_at_ms: recoveryStartedAtMs,
    probe_attempts: probeAttempts,
    checks_json: checksJson,
    dns_check_json: dnsCheckJson,
    held_ticks: heldTicks,
    hr_bucket_ms: hrBucketMs,
    hr_total: hrTotal,
    hr_op: hrOp,
    hr_deg: hrDeg,
    hr_out: hrOut,
    hr_maint: hrMaint,
    hr_unk: hrUnk,
    hr_worst: hrWorst,
    hr_lat_sum: hrLatSum,
    hr_lat_cnt: hrLatCnt,
    hr_lat_max: hrLatMax,
    hr_flaps: hrFlaps,
  };

  return { row, flushedHourlyRow };
}

/**
 * Extracts live buffered current-hour rollup rows directly from service_state
 * rows (Tier B compaction) with zero D1 hourly_rollups read queries.
 */
export function extractBufferedHourlyRows(
  states: Iterable<ServiceStateRow>,
  minBucketMs = 1,
): HourlyRollupRow[] {
  const out: HourlyRollupRow[] = [];
  for (const s of states) {
    const bucket = Math.trunc(s.hr_bucket_ms ?? 0);
    const total = Math.trunc(s.hr_total ?? 0);
    if (bucket < minBucketMs || total <= 0) {
      continue;
    }
    const latSum = Math.max(0, Math.trunc(s.hr_lat_sum ?? 0));
    const latCnt = Math.max(0, Math.trunc(s.hr_lat_cnt ?? 0));
    out.push({
      slug: s.slug,
      hour_bucket_ms: bucket,
      checks_total: total,
      checks_operational: Math.max(0, Math.trunc(s.hr_op ?? 0)),
      checks_degraded: Math.max(0, Math.trunc(s.hr_deg ?? 0)),
      checks_outage: Math.max(0, Math.trunc(s.hr_out ?? 0)),
      checks_maintenance: Math.max(0, Math.trunc(s.hr_maint ?? 0)),
      checks_unknown: Math.max(0, Math.trunc(s.hr_unk ?? 0)),
      worst_status: s.hr_worst ?? s.status,
      avg_latency_ms: latCnt > 0 ? Math.round(latSum / latCnt) : null,
      max_latency_ms: typeof s.hr_lat_max === "number" ? Math.trunc(s.hr_lat_max) : null,
      checks_flap: Math.max(0, Math.trunc(s.hr_flaps ?? 0)),
      latency_sum_ms: latSum,
      latency_count: latCnt,
    });
  }
  return out;
}

/**
 * Step A: Atomically reserves estimated quota for a cron tick in quota_ledger.
 * Returns allowed=false without throwing if any daily cap would be exceeded.
 */
export async function reserveQuota(
  db: D1LikeDatabase,
  utcDay: string,
  estReads: number,
  estWrites: number,
  estR2A: number,
  nowMs: number,
): Promise<QuotaReservationResult> {
  const safeReads = clampNonNegativeInt(estReads);
  const safeWrites = clampNonNegativeInt(estWrites);
  const safeR2A = clampNonNegativeInt(estR2A);

  if (
    safeReads > QUOTA_LIMITS.D1_READS ||
    safeWrites > QUOTA_LIMITS.D1_WRITES ||
    safeR2A > QUOTA_LIMITS.R2_CLASS_A
  ) {
    return { allowed: false, rowsRead: 0, rowsWritten: 0 };
  }

  const res = await db
    .prepare(
      `INSERT INTO quota_ledger (utc_day, d1_reads, d1_writes, r2_class_a, cron_runs, updated_at_ms)
       VALUES (?1, ?2, ?3, ?4, 1, ?5)
       ON CONFLICT(utc_day) DO UPDATE SET
         d1_reads = d1_reads + ?2,
         d1_writes = d1_writes + ?3,
         r2_class_a = r2_class_a + ?4,
         cron_runs = cron_runs + 1,
         updated_at_ms = ?5
       WHERE d1_reads + ?2 <= ${QUOTA_LIMITS.D1_READS}
         AND d1_writes + ?3 <= ${QUOTA_LIMITS.D1_WRITES}
         AND r2_class_a + ?4 <= ${QUOTA_LIMITS.R2_CLASS_A}`,
    )
    .bind(utcDay, safeReads, safeWrites, safeR2A, Math.trunc(nowMs))
    .run();

  const allowed = (res.meta?.changes ?? 0) > 0 || (res.meta?.rows_written ?? 0) > 0;
  return {
    allowed,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

/**
 * Step B: Reconciles estimated reservation deltas against actual D1 meta rows_read/rows_written
 * (including Step A + Step B self-writes) and actual R2 Class A put counts, clamped to CHECK bounds.
 */
export async function adjustQuotaDelta(
  db: D1LikeDatabase,
  utcDay: string,
  deltaReads: number,
  deltaWrites: number,
  deltaR2A: number,
  nowMs: number,
): Promise<D1UsageTotals> {
  const res = await db
    .prepare(
      `UPDATE quota_ledger
       SET
         d1_reads = MIN(${QUOTA_LIMITS.D1_READS}, MAX(0, d1_reads + ?2)),
         d1_writes = MIN(${QUOTA_LIMITS.D1_WRITES}, MAX(0, d1_writes + ?3)),
         r2_class_a = MIN(${QUOTA_LIMITS.R2_CLASS_A}, MAX(0, r2_class_a + ?4)),
         updated_at_ms = ?5
       WHERE utc_day = ?1`,
    )
    .bind(
      utcDay,
      toSafeSignedInt(deltaReads),
      toSafeSignedInt(deltaWrites),
      toSafeSignedInt(deltaR2A),
      Math.trunc(nowMs),
    )
    .run();

  return {
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export interface TodayQuotaUsageResult extends D1UsageTotals {
  d1Reads: number;
  d1Writes: number;
  r2ClassA: number;
  aiCalls: number;
}

export async function loadTodayQuotaUsage(
  db: D1LikeDatabase,
  utcDay: string,
): Promise<TodayQuotaUsageResult> {
  const res = await db
    .prepare(
      `SELECT d1_reads, d1_writes, r2_class_a, ai_calls
       FROM quota_ledger
       WHERE utc_day = ?1
       LIMIT 1`,
    )
    .bind(utcDay)
    .all<{
      d1_reads?: number | null;
      d1_writes?: number | null;
      r2_class_a?: number | null;
      ai_calls?: number | null;
    }>();
  const row = res.results[0];
  return {
    d1Reads: Number(row?.d1_reads ?? 0),
    d1Writes: Number(row?.d1_writes ?? 0),
    r2ClassA: Number(row?.r2_class_a ?? 0),
    aiCalls: Number(row?.ai_calls ?? 0),
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

/**
 * Seeds missing official_link_only rows into service_state with 0-timestamp sentinels
 * so all 33 services exist without probing link-only vendor portals (E10).
 */
export async function seedMissingServices(
  db: D1LikeDatabase,
  services: readonly ServiceConfig[],
  existingStates: ReadonlyMap<string, ServiceStateRow>,
  _nowMs: number,
): Promise<SeedServicesResult> {
  const statements: D1LikePreparedStatement[] = [];
  for (const svc of services) {
    if (svc.adapter !== "official_link_only" || existingStates.has(svc.slug)) {
      continue;
    }
    statements.push(
      db
        .prepare(
          `INSERT OR IGNORE INTO service_state (
             slug, shard, status, status_detail, region_summary_json,
             etag, last_modified, content_sha256,
             last_checked_at_ms, last_changed_at_ms, consecutive_failures, backoff_until_ms,
             last_latency_ms, last_http_status
           ) VALUES (?1, ?2, 'link_only', 'See official vendor portal', '{}', NULL, NULL, NULL, 0, 0, 0, 0, NULL, NULL)`,
        )
        .bind(svc.slug, svc.shard),
    );
  }
  const results = await runChunkedBatch(db, statements);
  const usage = sumD1Meta(results);
  return { inserted: statements.length, ...usage };
}

/**
 * Persists coalesced shard poll results in <= 50-statement D1 batches:
 * - updates service_state (preserving last_changed_at_ms when unchanged; 0 sentinel for link_only;
 *   updating 0009 latency EWMA, probe phase, and Tier B current-hour rollup accumulators)
 * - flushes completed prior hour into hourly_rollups ONCE per service-hour atomically with reset
 * - inserts state_transitions ONLY on status change
 * - upserts incidents (preserving earliest started_at_ms) and backdates recovery resolution
 */
export async function persistShardResults(
  db: D1LikeDatabase,
  prevStates: ReadonlyMap<string, ServiceStateRow>,
  results: readonly PollResult[],
  nowMs: number,
  openProbeSlugs?: ReadonlySet<string>,
): Promise<PersistShardResult> {
  const units: D1LikePreparedStatement[][] = [];
  let statusChanged = false;
  let incidentsMutated = false;
  const flushedHourlyRows: HourlyRollupRow[] = [];
  const updatedStates = new Map<string, ServiceStateRow>();

  for (const result of results) {
    const prev = prevStates.get(result.slug);
    const isLinkOnly = result.status === "link_only";
    const { row, flushedHourlyRow } = computeNextServiceStateRow(prev, result, nowMs);
    updatedStates.set(result.slug, row);

    const stateAndFlushUnit: D1LikePreparedStatement[] = [];

    if (flushedHourlyRow) {
      flushedHourlyRows.push(flushedHourlyRow);
      const latSum = flushedHourlyRow.latency_sum_ms ?? 0;
      const latCnt = flushedHourlyRow.latency_count ?? 0;
      const latMax = flushedHourlyRow.max_latency_ms ?? null;
      const avgLat = latCnt > 0 ? Math.round(latSum / latCnt) : null;
      const flaps = flushedHourlyRow.checks_flap ?? 0;

      stateAndFlushUnit.push(
        db
          .prepare(
            `INSERT INTO hourly_rollups (
               slug, hour_bucket_ms, checks_total,
               checks_operational, checks_degraded, checks_outage,
               checks_maintenance, checks_unknown, worst_status,
               avg_latency_ms, max_latency_ms, checks_flap,
               latency_sum_ms, latency_count
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(slug, hour_bucket_ms) DO UPDATE SET
               checks_total = hourly_rollups.checks_total + excluded.checks_total,
               checks_operational = hourly_rollups.checks_operational + excluded.checks_operational,
               checks_degraded = hourly_rollups.checks_degraded + excluded.checks_degraded,
               checks_outage = hourly_rollups.checks_outage + excluded.checks_outage,
               checks_maintenance = hourly_rollups.checks_maintenance + excluded.checks_maintenance,
               checks_unknown = hourly_rollups.checks_unknown + excluded.checks_unknown,
               worst_status = CASE
                 WHEN (
                   CASE excluded.worst_status
                     WHEN 'major_outage' THEN 6
                     WHEN 'partial_outage' THEN 5
                     WHEN 'degraded' THEN 4
                     WHEN 'maintenance' THEN 3
                     WHEN 'unknown' THEN 2
                     WHEN 'operational' THEN 1
                     ELSE 0
                   END
                 ) > (
                   CASE hourly_rollups.worst_status
                     WHEN 'major_outage' THEN 6
                     WHEN 'partial_outage' THEN 5
                     WHEN 'degraded' THEN 4
                     WHEN 'maintenance' THEN 3
                     WHEN 'unknown' THEN 2
                     WHEN 'operational' THEN 1
                     ELSE 0
                   END
                 )
                 THEN excluded.worst_status
                 ELSE hourly_rollups.worst_status
               END,
               latency_sum_ms = hourly_rollups.latency_sum_ms + excluded.latency_sum_ms,
               latency_count = hourly_rollups.latency_count + excluded.latency_count,
               avg_latency_ms = CASE
                 WHEN (hourly_rollups.latency_count + excluded.latency_count) > 0
                 THEN CAST(ROUND(CAST(hourly_rollups.latency_sum_ms + excluded.latency_sum_ms AS REAL) / (hourly_rollups.latency_count + excluded.latency_count)) AS INTEGER)
                 ELSE COALESCE(excluded.avg_latency_ms, hourly_rollups.avg_latency_ms)
               END,
               max_latency_ms = CASE
                 WHEN hourly_rollups.max_latency_ms IS NULL THEN excluded.max_latency_ms
                 WHEN excluded.max_latency_ms IS NULL THEN hourly_rollups.max_latency_ms
                 ELSE MAX(hourly_rollups.max_latency_ms, excluded.max_latency_ms)
               END,
               checks_flap = hourly_rollups.checks_flap + excluded.checks_flap`,
          )
          .bind(
            flushedHourlyRow.slug,
            flushedHourlyRow.hour_bucket_ms,
            flushedHourlyRow.checks_total,
            flushedHourlyRow.checks_operational,
            flushedHourlyRow.checks_degraded,
            flushedHourlyRow.checks_outage,
            flushedHourlyRow.checks_maintenance,
            flushedHourlyRow.checks_unknown,
            flushedHourlyRow.worst_status,
            avgLat,
            latMax,
            flaps,
            latSum,
            latCnt,
          ),
      );
    }

    stateAndFlushUnit.push(
      db
        .prepare(
          `INSERT INTO service_state (
             slug, shard, status, status_detail, region_summary_json,
             etag, last_modified, content_sha256,
             last_checked_at_ms, last_changed_at_ms, consecutive_failures, backoff_until_ms,
             last_latency_ms, last_http_status,
             lat_ewma_mu, lat_ewma_var, lat_ewma_fast, lat_samples, lat_anomaly_streak, lat_relearn_streak, lat_last_colo,
             probe_phase, failure_class, consecutive_successes, first_failure_at_ms, recovery_started_at_ms, probe_attempts,
             checks_json, dns_check_json, held_ticks,
             hr_bucket_ms, hr_total, hr_op, hr_deg, hr_out, hr_maint, hr_unk, hr_worst,
             hr_lat_sum, hr_lat_cnt, hr_lat_max, hr_flaps
           ) VALUES (
             ?1, ?2, ?3, ?4, ?5,
             ?6, ?7, ?8,
             ?9, ?10, ?11, ?12,
             ?13, ?14,
             ?15, ?16, ?17, ?18, ?19, ?20, ?21,
             ?22, ?23, ?24, ?25, ?26, ?27,
             ?28, ?29, ?30,
             ?31, ?32, ?33, ?34, ?35, ?36, ?37, ?38,
             ?39, ?40, ?41, ?42
           )
           ON CONFLICT(slug) DO UPDATE SET
             shard = excluded.shard,
             status = excluded.status,
             status_detail = excluded.status_detail,
             region_summary_json = excluded.region_summary_json,
             etag = excluded.etag,
             last_modified = excluded.last_modified,
             content_sha256 = excluded.content_sha256,
             last_checked_at_ms = excluded.last_checked_at_ms,
             last_changed_at_ms = excluded.last_changed_at_ms,
             consecutive_failures = excluded.consecutive_failures,
             backoff_until_ms = excluded.backoff_until_ms,
             last_latency_ms = excluded.last_latency_ms,
             last_http_status = excluded.last_http_status,
             lat_ewma_mu = excluded.lat_ewma_mu,
             lat_ewma_var = excluded.lat_ewma_var,
             lat_ewma_fast = excluded.lat_ewma_fast,
             lat_samples = excluded.lat_samples,
             lat_anomaly_streak = excluded.lat_anomaly_streak,
             lat_relearn_streak = excluded.lat_relearn_streak,
             lat_last_colo = excluded.lat_last_colo,
             probe_phase = excluded.probe_phase,
             failure_class = excluded.failure_class,
             consecutive_successes = excluded.consecutive_successes,
             first_failure_at_ms = excluded.first_failure_at_ms,
             recovery_started_at_ms = excluded.recovery_started_at_ms,
             probe_attempts = excluded.probe_attempts,
             checks_json = excluded.checks_json,
             dns_check_json = excluded.dns_check_json,
             held_ticks = excluded.held_ticks,
             hr_bucket_ms = excluded.hr_bucket_ms,
             hr_total = excluded.hr_total,
             hr_op = excluded.hr_op,
             hr_deg = excluded.hr_deg,
             hr_out = excluded.hr_out,
             hr_maint = excluded.hr_maint,
             hr_unk = excluded.hr_unk,
             hr_worst = excluded.hr_worst,
             hr_lat_sum = excluded.hr_lat_sum,
             hr_lat_cnt = excluded.hr_lat_cnt,
             hr_lat_max = excluded.hr_lat_max,
             hr_flaps = excluded.hr_flaps`,
        )
        .bind(
          row.slug,
          row.shard,
          row.status,
          row.status_detail,
          row.region_summary_json,
          row.etag,
          row.last_modified,
          row.content_sha256,
          row.last_checked_at_ms,
          row.last_changed_at_ms,
          row.consecutive_failures,
          row.backoff_until_ms,
          row.last_latency_ms,
          row.last_http_status,
          row.lat_ewma_mu ?? null,
          row.lat_ewma_var ?? null,
          row.lat_ewma_fast ?? null,
          row.lat_samples ?? 0,
          row.lat_anomaly_streak ?? 0,
          row.lat_relearn_streak ?? 0,
          row.lat_last_colo ?? null,
          row.probe_phase ?? "ok",
          row.failure_class ?? "none",
          row.consecutive_successes ?? 0,
          row.first_failure_at_ms ?? null,
          row.recovery_started_at_ms ?? null,
          row.probe_attempts ?? 1,
          row.checks_json ?? "[]",
          row.dns_check_json ?? null,
          row.held_ticks ?? 0,
          row.hr_bucket_ms ?? 0,
          row.hr_total ?? 0,
          row.hr_op ?? 0,
          row.hr_deg ?? 0,
          row.hr_out ?? 0,
          row.hr_maint ?? 0,
          row.hr_unk ?? 0,
          row.hr_worst ?? "unknown",
          row.hr_lat_sum ?? 0,
          row.hr_lat_cnt ?? 0,
          row.hr_lat_max ?? null,
          row.hr_flaps ?? 0,
        ),
    );

    units.push(stateAndFlushUnit);

    if (!isLinkOnly) {
      const lastCheckedAtMs = row.last_checked_at_ms;
      if (prev === undefined) {
        statusChanged = true;
      } else if (prev.status !== result.status) {
        statusChanged = true;
        const activeIncident =
          result.incidents.find((inc) => inc.resolved_at_ms === null) ?? result.incidents[0] ?? null;
        units.push([
          db
            .prepare(
              `INSERT INTO state_transitions (
                 slug, from_status, to_status, observed_at_ms, incident_id,
                 failure_class, probe_phase, colo, confidence_score
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)`,
            )
            .bind(
              result.slug,
              prev.status,
              result.status,
              lastCheckedAtMs,
              activeIncident ? activeIncident.incident_id : null,
              row.failure_class ?? "none",
              row.probe_phase ?? "ok",
              row.lat_last_colo ?? null,
              null,
            ),
        ]);
      }

      for (const inc of result.incidents) {
        incidentsMutated = true;
        units.push([
          db
            .prepare(
              `INSERT INTO incidents (
                 incident_id, slug, vendor_incident_id, title, summary,
                 impact, status, vendor_url, regions_json,
                 started_at_ms, updated_at_ms, resolved_at_ms, source,
                 confidence_level, suspected_cause, corroboration_json
               ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
               ON CONFLICT(incident_id) DO UPDATE SET
                 title = excluded.title,
                 summary = excluded.summary,
                 impact = excluded.impact,
                 status = excluded.status,
                 vendor_url = excluded.vendor_url,
                 regions_json = excluded.regions_json,
                 started_at_ms = MIN(incidents.started_at_ms, excluded.started_at_ms),
                 updated_at_ms = MAX(incidents.updated_at_ms, excluded.updated_at_ms),
                 resolved_at_ms = excluded.resolved_at_ms,
                 source = excluded.source,
                 confidence_level = COALESCE(excluded.confidence_level, incidents.confidence_level),
                 suspected_cause = COALESCE(excluded.suspected_cause, incidents.suspected_cause),
                 corroboration_json = COALESCE(excluded.corroboration_json, incidents.corroboration_json)`,
            )
            .bind(
              inc.incident_id,
              inc.slug,
              inc.vendor_incident_id,
              inc.title,
              inc.summary,
              inc.impact,
              inc.status,
              inc.vendor_url,
              JSON.stringify(inc.regions),
              Math.trunc(inc.started_at_ms),
              Math.trunc(inc.updated_at_ms),
              inc.resolved_at_ms === null ? null : Math.trunc(inc.resolved_at_ms),
              inc.source ?? "platform_probe",
              inc.confidence_level ?? null,
              inc.suspected_cause ?? null,
              inc.corroboration_json ?? null,
            ),
        ]);
      }

      const openProbeIds = result.incidents
        .filter((inc) => (inc.source ?? "platform_probe") === "platform_probe" && inc.resolved_at_ms === null)
        .map((inc) => inc.incident_id);
      const runAuthoritativeSweep =
        !result.not_modified &&
        !result.failed &&
        result.incidents_authoritative !== false &&
        result.incidents.length <= MAX_NOT_IN_PARAMS &&
        (openProbeSlugs === undefined || openProbeSlugs.has(result.slug));

      // Prevent duplicate open platform_probe incidents when a service bounces through unknown/degraded.
      if (
        !runAuthoritativeSweep &&
        !result.not_modified &&
        openProbeIds.length > 0 &&
        openProbeIds.length <= MAX_NOT_IN_PARAMS &&
        (openProbeSlugs === undefined || openProbeSlugs.has(result.slug))
      ) {
        const placeholders = openProbeIds.map((_, idx) => `?${3 + idx}`).join(", ");
        incidentsMutated = true;
        units.push([
          db
            .prepare(
              `UPDATE incidents
               SET resolved_at_ms = ?1,
                   updated_at_ms = MAX(updated_at_ms, ?1),
                   status = 'resolved'
               WHERE resolved_at_ms IS NULL
                 AND slug = ?2
                 AND source = 'platform_probe'
                 AND incident_id NOT IN (${placeholders})`,
            )
            .bind(lastCheckedAtMs, result.slug, ...openProbeIds),
        ]);
      }

      if (runAuthoritativeSweep) {
        const resolvedTs =
          typeof result.recovery_started_at_ms === "number" &&
          Number.isFinite(result.recovery_started_at_ms) &&
          result.recovery_started_at_ms > 0
            ? Math.trunc(result.recovery_started_at_ms)
            : lastCheckedAtMs;
        const presentIds = result.incidents.map((inc) => inc.incident_id);
        const conditions: string[] = [
          "resolved_at_ms IS NULL",
          "slug = ?2",
          "source = 'platform_probe'",
        ];
        const params: unknown[] = [resolvedTs, result.slug];
        let nextParam = 3;

        if (presentIds.length > 0) {
          const placeholders = presentIds.map((_, idx) => `?${nextParam + idx}`).join(", ");
          conditions.push(`incident_id NOT IN (${placeholders})`);
          for (const id of presentIds) {
            params.push(id);
          }
        }

        incidentsMutated = true;
        units.push([
          db
            .prepare(
              `UPDATE incidents
               SET resolved_at_ms = ?1,
                   updated_at_ms = MAX(updated_at_ms, ?1),
                   status = 'resolved'
               WHERE ${conditions.join(" AND ")}`,
            )
            .bind(...params),
        ]);
      }
    }
  }

  const batchResults = await runAtomicChunkedBatch(db, units);
  const usage = sumD1Meta(batchResults);
  return {
    statusChanged,
    incidentsMutated,
    persistedCount: results.length,
    flushedHourlyRows,
    updatedStates,
    ...usage,
  };
}

/**
 * Idempotently recomputes daily_rollups for utcDay by full-day SUM + MAX overwrite
 * across completed hourly_rollups UNION ALL live Tier B service_state accumulators
 * (zero double-counting on retries or hour rollovers).
 */
export async function refreshDailyRollups(
  db: D1LikeDatabase,
  utcDay: string,
  _nowMs: number,
): Promise<D1UsageTotals> {
  const dayStartMs = utcDayToStartMs(utcDay);
  const dayEndMs = dayStartMs + DAY_MS;

  const res = await db
    .prepare(
      `INSERT INTO daily_rollups (
         slug, utc_day, checks_total,
         checks_operational, checks_degraded, checks_outage,
         checks_maintenance, checks_unknown, worst_status,
         avg_latency_ms, max_latency_ms, checks_flap
       )
       SELECT
         slug,
         ?1,
         SUM(checks_total),
         SUM(checks_operational),
         SUM(checks_degraded),
         SUM(checks_outage),
         SUM(checks_maintenance),
         SUM(checks_unknown),
         CASE MAX(
           CASE worst_status
             WHEN 'major_outage' THEN 6
             WHEN 'partial_outage' THEN 5
             WHEN 'degraded' THEN 4
             WHEN 'maintenance' THEN 3
             WHEN 'unknown' THEN 2
             WHEN 'operational' THEN 1
             ELSE 0
           END
         )
           WHEN 6 THEN 'major_outage'
           WHEN 5 THEN 'partial_outage'
           WHEN 4 THEN 'degraded'
           WHEN 3 THEN 'maintenance'
           WHEN 2 THEN 'unknown'
           WHEN 1 THEN 'operational'
           ELSE 'unknown'
         END,
         CASE WHEN SUM(lat_cnt) > 0
           THEN CAST(ROUND(CAST(SUM(lat_sum) AS REAL) / SUM(lat_cnt)) AS INTEGER)
           ELSE NULL
         END,
         MAX(max_lat),
         SUM(checks_flap)
       FROM (
         SELECT
           slug, checks_total, checks_operational, checks_degraded, checks_outage,
           checks_maintenance, checks_unknown, worst_status,
           CASE WHEN latency_count > 0 THEN latency_sum_ms
                WHEN avg_latency_ms IS NOT NULL THEN avg_latency_ms * checks_total
                ELSE 0 END AS lat_sum,
           CASE WHEN latency_count > 0 THEN latency_count
                WHEN avg_latency_ms IS NOT NULL THEN checks_total
                ELSE 0 END AS lat_cnt,
           max_latency_ms AS max_lat,
           checks_flap
         FROM hourly_rollups
         WHERE hour_bucket_ms >= ?2 AND hour_bucket_ms < ?3
         UNION ALL
         SELECT
           slug, hr_total, hr_op, hr_deg, hr_out,
           hr_maint, hr_unk, hr_worst,
           hr_lat_sum AS lat_sum,
           hr_lat_cnt AS lat_cnt,
           hr_lat_max AS max_lat,
           hr_flaps AS checks_flap
         FROM service_state
         WHERE hr_bucket_ms >= ?2 AND hr_bucket_ms < ?3 AND hr_total > 0
       )
       GROUP BY slug
       ON CONFLICT(slug, utc_day) DO UPDATE SET
         checks_total = excluded.checks_total,
         checks_operational = excluded.checks_operational,
         checks_degraded = excluded.checks_degraded,
         checks_outage = excluded.checks_outage,
         checks_maintenance = excluded.checks_maintenance,
         checks_unknown = excluded.checks_unknown,
         worst_status = excluded.worst_status,
         avg_latency_ms = excluded.avg_latency_ms,
         max_latency_ms = excluded.max_latency_ms,
         checks_flap = excluded.checks_flap
       WHERE daily_rollups.checks_total IS NOT excluded.checks_total
          OR daily_rollups.checks_operational IS NOT excluded.checks_operational
          OR daily_rollups.checks_degraded IS NOT excluded.checks_degraded
          OR daily_rollups.checks_outage IS NOT excluded.checks_outage
          OR daily_rollups.checks_maintenance IS NOT excluded.checks_maintenance
          OR daily_rollups.checks_unknown IS NOT excluded.checks_unknown
          OR daily_rollups.worst_status IS NOT excluded.worst_status
          OR daily_rollups.avg_latency_ms IS NOT excluded.avg_latency_ms
          OR daily_rollups.max_latency_ms IS NOT excluded.max_latency_ms
          OR daily_rollups.checks_flap IS NOT excluded.checks_flap`,
    )
    .bind(utcDay, dayStartMs, dayEndMs)
    .run();

  return {
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

/**
 * Bounded multi-tick retention drain (LIMIT 250 per table) across hourly_rollups (>30d),
 * daily_rollups (>95d), resolved incidents (>90d), state_transitions (>90d), and quota_ledger (>90d).
 */
export async function pruneRetentionTick(
  db: D1LikeDatabase,
  nowMs: number,
): Promise<PruneRetentionResult> {
  const hourlyCutoffMs = Math.trunc(nowMs - HOURLY_RETENTION_MS);
  const dailyCutoffDay = toUtcDay(nowMs - DAILY_RETENTION_DAYS * DAY_MS);
  const incidentCutoffMs = Math.trunc(nowMs - INCIDENT_RETENTION_MS);
  const transitionCutoffMs = Math.trunc(nowMs - TRANSITION_RETENTION_MS);
  const ledgerCutoffDay = toUtcDay(nowMs - LEDGER_RETENTION_DAYS * DAY_MS);
  const openNetworkEventCutoffMs = Math.trunc(nowMs - NETWORK_EVENT_OPEN_MAX_MS);
  const breachCutoffMs = Math.trunc(nowMs - BREACH_RETENTION_MS);

  const statements: D1LikePreparedStatement[] = [
    db
      .prepare(
        `DELETE FROM hourly_rollups
         WHERE rowid IN (
           SELECT rowid FROM hourly_rollups WHERE hour_bucket_ms < ?1 LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(hourlyCutoffMs),
    db
      .prepare(
        `DELETE FROM daily_rollups
         WHERE rowid IN (
           SELECT rowid FROM daily_rollups WHERE utc_day < ?1 LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(dailyCutoffDay),
    db
      .prepare(
        `DELETE FROM incidents
         WHERE rowid IN (
           SELECT rowid FROM incidents
           WHERE resolved_at_ms IS NOT NULL AND resolved_at_ms < ?1
           LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(incidentCutoffMs),
    db
      .prepare(
        `DELETE FROM state_transitions
         WHERE rowid IN (
           SELECT rowid FROM state_transitions WHERE observed_at_ms < ?1 LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(transitionCutoffMs),
    db
      .prepare(
        `DELETE FROM quota_ledger
         WHERE rowid IN (
           SELECT rowid FROM quota_ledger WHERE utc_day < ?1 LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(ledgerCutoffDay),
    db
      .prepare(
        `DELETE FROM network_events
         WHERE rowid IN (
           SELECT rowid FROM network_events
           WHERE (ended_at_ms IS NOT NULL AND started_at_ms < ?1)
              OR started_at_ms < ?2
           LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(incidentCutoffMs, openNetworkEventCutoffMs),
    db
      .prepare(
        `DELETE FROM breaches
         WHERE rowid IN (
           SELECT rowid FROM breaches
           WHERE source NOT IN ('hibp', 'xposedornot') AND reported_at_ms < ?1
           LIMIT ${RETENTION_DELETE_LIMIT}
         )`,
      )
      .bind(breachCutoffMs),
  ];

  const batchResults = await runChunkedBatch(db, statements);
  let deleted = 0;
  for (const res of batchResults) {
    deleted += res.meta?.changes ?? 0;
  }
  const usage = sumD1Meta(batchResults);
  return { deleted, ...usage };
}

/** Upserts published artifact SHA-256 digests in <= 50-statement batches. */
export async function upsertArtifactDigests(
  db: D1LikeDatabase,
  digests: readonly ArtifactDigestRow[],
): Promise<D1UsageTotals> {
  const statements = digests.map((row) =>
    db
      .prepare(
        `INSERT INTO artifact_digests (
           artifact_key, content_sha256, cache_control, content_type, byte_length, published_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(artifact_key) DO UPDATE SET
           content_sha256 = excluded.content_sha256,
           cache_control = excluded.cache_control,
           content_type = excluded.content_type,
           byte_length = excluded.byte_length,
           published_at_ms = excluded.published_at_ms`,
      )
      .bind(
        row.artifact_key,
        row.content_sha256,
        row.cache_control,
        row.content_type,
        Math.max(0, Math.trunc(row.byte_length)),
        Math.trunc(row.published_at_ms),
      ),
  );
  const results = await runChunkedBatch(db, statements);
  return sumD1Meta(results);
}

export async function loadAllServiceStates(
  db: D1LikeDatabase,
): Promise<D1RowsResult<ServiceStateRow>> {
  const res = await db
    .prepare(
      `SELECT slug, shard, status, status_detail, region_summary_json,
              etag, last_modified, content_sha256,
              last_checked_at_ms, last_changed_at_ms, consecutive_failures, backoff_until_ms,
              last_latency_ms, last_http_status,
              lat_ewma_mu, lat_ewma_var, lat_ewma_fast, lat_samples, lat_anomaly_streak, lat_relearn_streak, lat_last_colo,
              probe_phase, failure_class, consecutive_successes, first_failure_at_ms, recovery_started_at_ms, probe_attempts,
              checks_json, dns_check_json, held_ticks,
              hr_bucket_ms, hr_total, hr_op, hr_deg, hr_out, hr_maint, hr_unk, hr_worst,
              hr_lat_sum, hr_lat_cnt, hr_lat_max, hr_flaps
       FROM service_state
       ORDER BY slug ASC`,
    )
    .all<ServiceStateRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadRecentIncidents(
  db: D1LikeDatabase,
  sinceMs: number,
  limit = 200,
): Promise<D1RowsResult<IncidentRow>> {
  const safeLimit = Math.max(1, Math.min(200, Math.trunc(limit)));
  const [activeRes, recentRes] = await db.batch<IncidentRow>([
    db
      .prepare(
        `SELECT incident_id, slug, vendor_incident_id, title, summary,
                impact, status, vendor_url, regions_json,
                started_at_ms, updated_at_ms, resolved_at_ms,
                source, ai_analysis_json, ai_analyzed_at_ms,
                confidence_level, suspected_cause, corroboration_json
         FROM incidents
         WHERE resolved_at_ms IS NULL
         ORDER BY updated_at_ms DESC
         LIMIT ?1`,
      )
      .bind(safeLimit),
    db
      .prepare(
        `SELECT incident_id, slug, vendor_incident_id, title, summary,
                impact, status, vendor_url, regions_json,
                started_at_ms, updated_at_ms, resolved_at_ms,
                source, ai_analysis_json, ai_analyzed_at_ms,
                confidence_level, suspected_cause, corroboration_json
         FROM incidents
         WHERE updated_at_ms >= ?1
         ORDER BY updated_at_ms DESC
         LIMIT ?2`,
      )
      .bind(Math.trunc(sinceMs), safeLimit),
  ]);
  const merged = new Map<string, IncidentRow>();
  for (const row of activeRes.results ?? []) {
    merged.set(row.incident_id, row);
  }
  for (const row of recentRes.results ?? []) {
    merged.set(row.incident_id, row);
  }
  const rows = [...merged.values()]
    .sort((a, b) =>
      b.updated_at_ms !== a.updated_at_ms
        ? b.updated_at_ms - a.updated_at_ms
        : a.incident_id.localeCompare(b.incident_id),
    )
    .slice(0, safeLimit);
  const usage = sumD1Meta([activeRes, recentRes]);
  return { rows, ...usage };
}

export async function loadHourlyRollups24h(
  db: D1LikeDatabase,
  sinceMs: number,
): Promise<D1RowsResult<HourlyRollupRow>> {
  const res = await db
    .prepare(
      `SELECT slug, hour_bucket_ms, checks_total,
              checks_operational, checks_degraded, checks_outage,
              checks_maintenance, checks_unknown, worst_status,
              avg_latency_ms, max_latency_ms, checks_flap,
              latency_sum_ms, latency_count
       FROM hourly_rollups
       WHERE hour_bucket_ms >= ?1
       ORDER BY hour_bucket_ms ASC`,
    )
    .bind(Math.trunc(sinceMs))
    .all<HourlyRollupRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadHourlyRollupsForBucket(
  db: D1LikeDatabase,
  bucketMs: number,
): Promise<D1RowsResult<HourlyRollupRow>> {
  const res = await db
    .prepare(
      `SELECT slug, hour_bucket_ms, checks_total,
              checks_operational, checks_degraded, checks_outage,
              checks_maintenance, checks_unknown, worst_status,
              avg_latency_ms, max_latency_ms, checks_flap,
              latency_sum_ms, latency_count
       FROM hourly_rollups
       WHERE hour_bucket_ms = ?1`,
    )
    .bind(Math.trunc(bucketMs))
    .all<HourlyRollupRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadPollCache(
  db: D1LikeDatabase,
  cacheKey: string,
): Promise<{ row: PollCacheRow | null; rowsRead: number; rowsWritten: number; available: boolean }> {
  try {
    const res = await db
      .prepare(
        `SELECT cache_key, payload_json, updated_at_ms
         FROM poll_cache
         WHERE cache_key = ?1`,
      )
      .bind(cacheKey)
      .all<PollCacheRow>();
    return {
      row: res.results[0] ?? null,
      rowsRead: res.meta?.rows_read ?? 0,
      rowsWritten: res.meta?.rows_written ?? 0,
      available: true,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/no such table/i.test(msg)) {
      return { row: null, rowsRead: 0, rowsWritten: 0, available: false };
    }
    throw err;
  }
}

export async function upsertPollCache(
  db: D1LikeDatabase,
  cacheKey: string,
  payloadJson: string,
  nowMs: number,
): Promise<D1UsageTotals> {
  const res = await db
    .prepare(
      `INSERT INTO poll_cache (cache_key, payload_json, updated_at_ms)
       VALUES (?1, ?2, ?3)
       ON CONFLICT(cache_key) DO UPDATE SET
         payload_json = excluded.payload_json,
         updated_at_ms = excluded.updated_at_ms
       WHERE poll_cache.payload_json IS NOT excluded.payload_json`,
    )
    .bind(cacheKey, payloadJson, Math.trunc(nowMs))
    .run();
  return {
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadDailyRollups90d(
  db: D1LikeDatabase,
  sinceUtcDay: string,
): Promise<D1RowsResult<DailyRollupRow>> {
  const res = await db
    .prepare(
      `SELECT slug, utc_day, checks_total,
              checks_operational, checks_degraded, checks_outage,
              checks_maintenance, checks_unknown, worst_status,
              avg_latency_ms, max_latency_ms, checks_flap
       FROM daily_rollups
       WHERE utc_day >= ?1
       ORDER BY utc_day ASC`,
    )
    .bind(sinceUtcDay)
    .all<DailyRollupRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadArtifactDigests(
  db: D1LikeDatabase,
): Promise<D1RowsResult<ArtifactDigestRow>> {
  const res = await db
    .prepare(
      `SELECT artifact_key, content_sha256, cache_control, content_type, byte_length, published_at_ms
       FROM artifact_digests`,
    )
    .all<ArtifactDigestRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

/** Atomically reserves Workers AI calls against the daily <= 25/day quota_ledger cap. */
export async function reserveAiQuota(
  db: D1LikeDatabase,
  utcDay: string,
  count: number,
  nowMs: number,
): Promise<QuotaReservationResult> {
  const safeCount = clampNonNegativeInt(count);
  if (safeCount === 0 || safeCount > QUOTA_LIMITS.AI_CALLS) {
    return { allowed: false, rowsRead: 0, rowsWritten: 0 };
  }
  const res = await db
    .prepare(
      `UPDATE quota_ledger
       SET ai_calls = ai_calls + ?2,
           updated_at_ms = ?3
       WHERE utc_day = ?1
         AND ai_calls + ?2 <= ${QUOTA_LIMITS.AI_CALLS}`,
    )
    .bind(utcDay, safeCount, Math.trunc(nowMs))
    .run();
  const allowed = (res.meta?.changes ?? 0) > 0 || (res.meta?.rows_written ?? 0) > 0;
  return {
    allowed,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

/**
 * Persists dual-signal official vendor status-page advisories strictly scoped to
 * source = 'vendor_advisory' so they never collide with direct platform_probe incidents.
 */
export async function persistVendorAdvisories(
  db: D1LikeDatabase,
  results: readonly AdvisoryPollResult[],
  nowMs: number,
  openAdvisorySlugs?: ReadonlySet<string>,
): Promise<PersistShardResult> {
  const statements: D1LikePreparedStatement[] = [];
  let statusChanged = false;
  let incidentsMutated = false;
  const checkedMs = Math.trunc(nowMs);

  for (const res of results) {
    if (!res.fetched || res.failed) {
      continue;
    }
    const hasOpenAdvisory = openAdvisorySlugs === undefined || openAdvisorySlugs.has(res.slug);
    if (res.notModified) {
      if (res.isRssWindowed && hasOpenAdvisory) {
        incidentsMutated = true;
        statements.push(
          db
            .prepare(
              `UPDATE incidents
               SET resolved_at_ms = ?1,
                   updated_at_ms = MAX(updated_at_ms, ?1),
                   status = 'resolved'
               WHERE resolved_at_ms IS NULL
                 AND slug = ?2
                 AND source = 'vendor_advisory'
                 AND updated_at_ms < ?3`,
            )
            .bind(checkedMs, res.slug, checkedMs - 24 * HOUR_MS),
        );
      }
      continue;
    }
    for (const inc of res.incidents) {
      statusChanged = true;
      incidentsMutated = true;
      statements.push(
        db
          .prepare(
            `INSERT INTO incidents (
               incident_id, slug, vendor_incident_id, title, summary,
               impact, status, vendor_url, regions_json,
               started_at_ms, updated_at_ms, resolved_at_ms, source
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, 'vendor_advisory')
             ON CONFLICT(incident_id) DO UPDATE SET
               title = excluded.title,
               summary = excluded.summary,
               impact = excluded.impact,
               status = excluded.status,
               vendor_url = excluded.vendor_url,
               regions_json = excluded.regions_json,
               started_at_ms = MIN(incidents.started_at_ms, excluded.started_at_ms),
               updated_at_ms = MAX(incidents.updated_at_ms, excluded.updated_at_ms),
               resolved_at_ms = NULL,
               source = 'vendor_advisory'
             WHERE incidents.title IS NOT excluded.title
                OR incidents.summary IS NOT excluded.summary
                OR incidents.impact IS NOT excluded.impact
                OR incidents.status IS NOT excluded.status
                OR incidents.vendor_url IS NOT excluded.vendor_url
                OR incidents.regions_json IS NOT excluded.regions_json
                OR incidents.resolved_at_ms IS NOT NULL
                OR incidents.updated_at_ms < excluded.updated_at_ms
                OR incidents.started_at_ms > excluded.started_at_ms`,
          )
          .bind(
            inc.incident_id,
            inc.slug,
            inc.vendor_incident_id,
            inc.title,
            inc.summary,
            inc.impact,
            inc.status,
            inc.vendor_url,
            JSON.stringify(inc.regions),
            Math.trunc(inc.started_at_ms),
            Math.trunc(inc.updated_at_ms),
            null,
          ),
      );
    }

    if (res.authoritative && res.incidents.length <= MAX_NOT_IN_PARAMS && hasOpenAdvisory) {
      const presentIds = res.incidents.map((inc) => inc.incident_id);
      const conds = [
        "resolved_at_ms IS NULL",
        "slug = ?2",
        "source = 'vendor_advisory'",
      ];
      const params: unknown[] = [checkedMs, res.slug];
      if (presentIds.length > 0) {
        const placeholders = presentIds.map((_, idx) => `?${3 + idx}`).join(", ");
        conds.push(`incident_id NOT IN (${placeholders})`);
        for (const id of presentIds) {
          params.push(id);
        }
      }
      incidentsMutated = true;
      statements.push(
        db
          .prepare(
            `UPDATE incidents
             SET resolved_at_ms = ?1,
                 updated_at_ms = MAX(updated_at_ms, ?1),
                 status = 'resolved'
             WHERE ${conds.join(" AND ")}`,
          )
          .bind(...params),
      );
    } else if (res.isRssWindowed && hasOpenAdvisory) {
      incidentsMutated = true;
      statements.push(
        db
          .prepare(
            `UPDATE incidents
             SET resolved_at_ms = ?1,
                 updated_at_ms = MAX(updated_at_ms, ?1),
                 status = 'resolved'
             WHERE resolved_at_ms IS NULL
               AND slug = ?2
               AND source = 'vendor_advisory'
               AND updated_at_ms < ?3`,
          )
          .bind(checkedMs, res.slug, checkedMs - 24 * HOUR_MS),
      );
    }
  }

  const batchResults = await runChunkedBatch(db, statements);
  const usage = sumD1Meta(batchResults);
  const actuallyMutated =
    incidentsMutated &&
    batchResults.some((r) => (r.meta?.changes ?? 0) > 0 || (r.meta?.rows_written ?? 0) > 0);
  return {
    statusChanged,
    incidentsMutated: actuallyMutated,
    persistedCount: results.length,
    flushedHourlyRows: [],
    updatedStates: new Map(),
    ...usage,
  };
}

export async function updateIncidentAiAnalysis(
  db: D1LikeDatabase,
  incidentId: string,
  aiAnalysisJson: string,
  nowMs: number,
): Promise<D1UsageTotals> {
  const res = await db
    .prepare(
      `UPDATE incidents
       SET ai_analysis_json = ?2,
           ai_analyzed_at_ms = ?3
       WHERE incident_id = ?1`,
    )
    .bind(incidentId, aiAnalysisJson, Math.trunc(nowMs))
    .run();
  return {
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadFeedSyncStates(
  db: D1LikeDatabase,
): Promise<D1RowsResult<FeedSyncStateRow>> {
  const res = await db
    .prepare(
      `SELECT feed_key, etag, last_modified, content_sha256, last_synced_at_ms, last_status
       FROM feed_sync_state`,
    )
    .all<FeedSyncStateRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function upsertFeedSyncStates(
  db: D1LikeDatabase,
  rows: readonly FeedSyncStateRow[],
): Promise<D1UsageTotals> {
  const statements = rows.map((r) =>
    db
      .prepare(
        `INSERT INTO feed_sync_state (
           feed_key, etag, last_modified, content_sha256, last_synced_at_ms, last_status
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
         ON CONFLICT(feed_key) DO UPDATE SET
           etag = excluded.etag,
           last_modified = excluded.last_modified,
           content_sha256 = excluded.content_sha256,
           last_synced_at_ms = excluded.last_synced_at_ms,
           last_status = excluded.last_status`,
      )
      .bind(
        r.feed_key,
        r.etag,
        r.last_modified,
        r.content_sha256,
        Math.trunc(r.last_synced_at_ms),
        r.last_status,
      ),
  );
  const res = await runChunkedBatch(db, statements);
  return sumD1Meta(res);
}

export async function upsertBreaches(
  db: D1LikeDatabase,
  rows: readonly BreachRow[],
): Promise<D1UsageTotals> {
  const statements = rows.map((b) =>
    db
      .prepare(
        `INSERT INTO breaches (
           breach_id, source, entity_name, domain, title, summary,
           breach_date, reported_at_ms, pwn_count, data_classes_json,
           sector, severity, verification, is_canadian, reference_url, attribution, ai_summary, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)
         ON CONFLICT(breach_id) DO UPDATE SET
           entity_name = excluded.entity_name,
           domain = COALESCE(excluded.domain, breaches.domain),
           title = excluded.title,
           summary = CASE
             WHEN excluded.source = 'ransomlook_leaks' AND excluded.pwn_count IS NULL AND breaches.pwn_count IS NOT NULL
             THEN breaches.summary
             ELSE excluded.summary
           END,
           breach_date = COALESCE(excluded.breach_date, breaches.breach_date),
           reported_at_ms = CASE
             WHEN excluded.source = 'ransomlook_leaks' AND excluded.breach_date IS NULL AND breaches.breach_date IS NOT NULL
             THEN breaches.reported_at_ms
             ELSE excluded.reported_at_ms
           END,
           pwn_count = COALESCE(excluded.pwn_count, breaches.pwn_count),
           data_classes_json = CASE
             WHEN excluded.data_classes_json = '[]' AND breaches.data_classes_json != '[]'
             THEN breaches.data_classes_json
             ELSE excluded.data_classes_json
           END,
           sector = excluded.sector,
           severity = CASE
             WHEN excluded.source = 'ransomlook_leaks' AND excluded.pwn_count IS NULL AND breaches.pwn_count IS NOT NULL
             THEN breaches.severity
             ELSE excluded.severity
           END,
           verification = excluded.verification,
           is_canadian = excluded.is_canadian,
           reference_url = excluded.reference_url,
           attribution = excluded.attribution,
           ai_summary = COALESCE(breaches.ai_summary, excluded.ai_summary),
           updated_at_ms = excluded.updated_at_ms
         WHERE breaches.entity_name IS NOT excluded.entity_name
            OR breaches.domain IS NOT COALESCE(excluded.domain, breaches.domain)
            OR breaches.title IS NOT excluded.title
            OR breaches.summary IS NOT (
              CASE
                WHEN excluded.source = 'ransomlook_leaks' AND excluded.pwn_count IS NULL AND breaches.pwn_count IS NOT NULL
                THEN breaches.summary
                ELSE excluded.summary
              END
            )
            OR breaches.breach_date IS NOT COALESCE(excluded.breach_date, breaches.breach_date)
            OR breaches.pwn_count IS NOT COALESCE(excluded.pwn_count, breaches.pwn_count)
            OR breaches.data_classes_json IS NOT (
              CASE
                WHEN excluded.data_classes_json = '[]' AND breaches.data_classes_json != '[]'
                THEN breaches.data_classes_json
                ELSE excluded.data_classes_json
              END
            )
            OR breaches.sector IS NOT excluded.sector
            OR breaches.severity IS NOT (
              CASE
                WHEN excluded.source = 'ransomlook_leaks' AND excluded.pwn_count IS NULL AND breaches.pwn_count IS NOT NULL
                THEN breaches.severity
                ELSE excluded.severity
              END
            )
            OR breaches.verification IS NOT excluded.verification
            OR breaches.is_canadian IS NOT excluded.is_canadian
            OR breaches.reference_url IS NOT excluded.reference_url
            OR breaches.attribution IS NOT excluded.attribution`,
      )
      .bind(
        b.breach_id,
        b.source,
        b.entity_name,
        b.domain,
        b.title,
        b.summary,
        b.breach_date,
        Math.trunc(b.reported_at_ms),
        b.pwn_count,
        b.data_classes_json,
        b.sector,
        b.severity,
        b.verification,
        b.is_canadian ? 1 : 0,
        b.reference_url,
        b.attribution,
        b.ai_summary,
        Math.trunc(b.updated_at_ms),
      ),
  );
  const res = await runChunkedBatch(db, statements);
  return sumD1Meta(res);
}

export async function loadRecentBreaches(
  db: D1LikeDatabase,
  limit = 250,
): Promise<D1RowsResult<BreachRow>> {
  const safeLimit = Math.max(1, Math.min(300, Math.trunc(limit)));
  const res = await db
    .prepare(
      `SELECT breach_id, source, entity_name, domain, title, summary,
              breach_date, reported_at_ms, pwn_count, data_classes_json,
              sector, severity, verification, is_canadian, reference_url, attribution, ai_summary, updated_at_ms
       FROM breaches
       ORDER BY reported_at_ms DESC
       LIMIT ?1`,
    )
    .bind(safeLimit)
    .all<BreachRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadEnrichedRansomLookIds(
  db: D1LikeDatabase,
): Promise<D1RowsResult<{ breach_id: string }>> {
  const res = await db
    .prepare(
      `SELECT breach_id
       FROM breaches
       WHERE source = 'ransomlook_leaks'
         AND (pwn_count IS NOT NULL OR data_classes_json != '[]')
       LIMIT 100`,
    )
    .all<{ breach_id: string }>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function updateBreachAiSummary(
  db: D1LikeDatabase,
  breachId: string,
  aiSummary: string,
  nowMs: number,
): Promise<D1UsageTotals> {
  const res = await db
    .prepare(
      `UPDATE breaches
       SET ai_summary = ?2,
           updated_at_ms = ?3
       WHERE breach_id = ?1`,
    )
    .bind(breachId, aiSummary, Math.trunc(nowMs))
    .run();
  return {
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

/* Canadian Network Health coalesced D1 persistence helpers (migrations/d1/0006_network_health.sql) */

export async function loadNetworkIspStates(
  db: D1LikeDatabase,
): Promise<D1RowsResult<NetworkIspStateRow>> {
  const res = await db
    .prepare(
      `SELECT asn, slug, name, tier, region, announced, holder,
              v4_prefixes_ris, v6_prefixes_ris, v4_ips, v6_48s,
              ris_peers_v4_seeing, ris_peers_v4_total, ris_peers_v6_seeing, ris_peers_v6_total,
              observed_neighbours, ioda_bgp_latest, ioda_bgp_baseline, ioda_ping_latest,
              atlas_probes_connected, atlas_probes_disconnected, atlas_anchors,
              last_ripestat_at_ms, last_ioda_at_ms, last_atlas_at_ms,
              status, status_detail, updated_at_ms
       FROM network_isp_state
       ORDER BY asn ASC`,
    )
    .all<NetworkIspStateRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function upsertNetworkIspStates(
  db: D1LikeDatabase,
  rows: readonly NetworkIspStateRow[],
): Promise<D1UsageTotals> {
  const statements = rows.map((r) =>
    db
      .prepare(
        `INSERT INTO network_isp_state (
           asn, slug, name, tier, region, announced, holder,
           v4_prefixes_ris, v6_prefixes_ris, v4_ips, v6_48s,
           ris_peers_v4_seeing, ris_peers_v4_total, ris_peers_v6_seeing, ris_peers_v6_total,
           observed_neighbours, ioda_bgp_latest, ioda_bgp_baseline, ioda_ping_latest,
           atlas_probes_connected, atlas_probes_disconnected, atlas_anchors,
           last_ripestat_at_ms, last_ioda_at_ms, last_atlas_at_ms,
           status, status_detail, updated_at_ms
         ) VALUES (
           ?1, ?2, ?3, ?4, ?5, ?6, ?7,
           ?8, ?9, ?10, ?11,
           ?12, ?13, ?14, ?15,
           ?16, ?17, ?18, ?19,
           ?20, ?21, ?22,
           ?23, ?24, ?25,
           ?26, ?27, ?28
         )
         ON CONFLICT(asn) DO UPDATE SET
           slug = excluded.slug,
           name = excluded.name,
           tier = excluded.tier,
           region = excluded.region,
           announced = excluded.announced,
           holder = excluded.holder,
           v4_prefixes_ris = excluded.v4_prefixes_ris,
           v6_prefixes_ris = excluded.v6_prefixes_ris,
           v4_ips = excluded.v4_ips,
           v6_48s = excluded.v6_48s,
           ris_peers_v4_seeing = excluded.ris_peers_v4_seeing,
           ris_peers_v4_total = excluded.ris_peers_v4_total,
           ris_peers_v6_seeing = excluded.ris_peers_v6_seeing,
           ris_peers_v6_total = excluded.ris_peers_v6_total,
           observed_neighbours = excluded.observed_neighbours,
           ioda_bgp_latest = excluded.ioda_bgp_latest,
           ioda_bgp_baseline = excluded.ioda_bgp_baseline,
           ioda_ping_latest = excluded.ioda_ping_latest,
           atlas_probes_connected = excluded.atlas_probes_connected,
           atlas_probes_disconnected = excluded.atlas_probes_disconnected,
           atlas_anchors = excluded.atlas_anchors,
           last_ripestat_at_ms = excluded.last_ripestat_at_ms,
           last_ioda_at_ms = excluded.last_ioda_at_ms,
           last_atlas_at_ms = excluded.last_atlas_at_ms,
           status = excluded.status,
           status_detail = excluded.status_detail,
           updated_at_ms = excluded.updated_at_ms
         WHERE network_isp_state.slug IS NOT excluded.slug
            OR network_isp_state.name IS NOT excluded.name
            OR network_isp_state.tier IS NOT excluded.tier
            OR network_isp_state.region IS NOT excluded.region
            OR network_isp_state.announced IS NOT excluded.announced
            OR network_isp_state.holder IS NOT excluded.holder
            OR network_isp_state.v4_prefixes_ris IS NOT excluded.v4_prefixes_ris
            OR network_isp_state.v6_prefixes_ris IS NOT excluded.v6_prefixes_ris
            OR network_isp_state.v4_ips IS NOT excluded.v4_ips
            OR network_isp_state.v6_48s IS NOT excluded.v6_48s
            OR network_isp_state.ris_peers_v4_seeing IS NOT excluded.ris_peers_v4_seeing
            OR network_isp_state.ris_peers_v4_total IS NOT excluded.ris_peers_v4_total
            OR network_isp_state.ris_peers_v6_seeing IS NOT excluded.ris_peers_v6_seeing
            OR network_isp_state.ris_peers_v6_total IS NOT excluded.ris_peers_v6_total
            OR network_isp_state.observed_neighbours IS NOT excluded.observed_neighbours
            OR ABS(COALESCE(network_isp_state.ioda_bgp_latest, -1) - COALESCE(excluded.ioda_bgp_latest, -1)) >= 1
            OR ABS(COALESCE(network_isp_state.ioda_bgp_baseline, -1) - COALESCE(excluded.ioda_bgp_baseline, -1)) >= 1
            OR ABS(COALESCE(network_isp_state.ioda_ping_latest, -1) - COALESCE(excluded.ioda_ping_latest, -1)) >= 1
            OR network_isp_state.atlas_probes_connected IS NOT excluded.atlas_probes_connected
            OR network_isp_state.atlas_probes_disconnected IS NOT excluded.atlas_probes_disconnected
            OR network_isp_state.atlas_anchors IS NOT excluded.atlas_anchors
            OR network_isp_state.last_ripestat_at_ms IS NOT excluded.last_ripestat_at_ms
            OR network_isp_state.status IS NOT excluded.status
            OR network_isp_state.status_detail IS NOT excluded.status_detail`,
      )
      .bind(
        r.asn,
        r.slug,
        r.name,
        r.tier,
        r.region,
        r.announced,
        r.holder,
        r.v4_prefixes_ris,
        r.v6_prefixes_ris,
        r.v4_ips,
        r.v6_48s,
        r.ris_peers_v4_seeing,
        r.ris_peers_v4_total,
        r.ris_peers_v6_seeing,
        r.ris_peers_v6_total,
        r.observed_neighbours,
        r.ioda_bgp_latest,
        r.ioda_bgp_baseline,
        r.ioda_ping_latest,
        r.atlas_probes_connected,
        r.atlas_probes_disconnected,
        r.atlas_anchors,
        r.last_ripestat_at_ms === null ? null : Math.trunc(r.last_ripestat_at_ms),
        r.last_ioda_at_ms === null ? null : Math.trunc(r.last_ioda_at_ms),
        r.last_atlas_at_ms === null ? null : Math.trunc(r.last_atlas_at_ms),
        r.status,
        r.status_detail,
        Math.trunc(r.updated_at_ms),
      ),
  );
  const res = await runChunkedBatch(db, statements);
  return sumD1Meta(res);
}

export async function loadNetworkDnsStates(
  db: D1LikeDatabase,
): Promise<D1RowsResult<NetworkDnsStateRow>> {
  const res = await db
    .prepare(
      `SELECT resolver_key, label, provider, endpoint_url, protocol, target_qname, target_qtype,
              status, latency_ms, http_status, dns_status, dnssec_ad, answer_count,
              status_detail, checked_at_ms
       FROM network_dns_state
       ORDER BY resolver_key ASC`,
    )
    .all<NetworkDnsStateRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function upsertNetworkDnsStates(
  db: D1LikeDatabase,
  rows: readonly NetworkDnsStateRow[],
): Promise<D1UsageTotals> {
  const statements = rows.map((r) =>
    db
      .prepare(
        `INSERT INTO network_dns_state (
           resolver_key, label, provider, endpoint_url, protocol, target_qname, target_qtype,
           status, latency_ms, http_status, dns_status, dnssec_ad, answer_count,
           status_detail, checked_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
         ON CONFLICT(resolver_key) DO UPDATE SET
           label = excluded.label,
           provider = excluded.provider,
           endpoint_url = excluded.endpoint_url,
           protocol = excluded.protocol,
           target_qname = excluded.target_qname,
           target_qtype = excluded.target_qtype,
           status = excluded.status,
           latency_ms = excluded.latency_ms,
           http_status = excluded.http_status,
           dns_status = excluded.dns_status,
           dnssec_ad = excluded.dnssec_ad,
           answer_count = excluded.answer_count,
           status_detail = excluded.status_detail,
           checked_at_ms = excluded.checked_at_ms`,
      )
      .bind(
        r.resolver_key,
        r.label,
        r.provider,
        r.endpoint_url,
        r.protocol,
        r.target_qname,
        r.target_qtype,
        r.status,
        r.latency_ms,
        r.http_status,
        r.dns_status,
        r.dnssec_ad,
        r.answer_count,
        r.status_detail,
        Math.trunc(r.checked_at_ms),
      ),
  );
  const res = await runChunkedBatch(db, statements);
  return sumD1Meta(res);
}

export async function loadRecentNetworkEvents(
  db: D1LikeDatabase,
  limit = 60,
): Promise<D1RowsResult<NetworkEventRow>> {
  const safeLimit = Math.max(1, Math.min(100, Math.trunc(limit)));
  const res = await db
    .prepare(
      `SELECT event_id, source, entity_type, entity_code, entity_name, datasource,
              title, summary, severity, score, started_at_ms, ended_at_ms,
              reference_url, updated_at_ms
       FROM network_events
       ORDER BY started_at_ms DESC
       LIMIT ?1`,
    )
    .bind(safeLimit)
    .all<NetworkEventRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function upsertNetworkEvents(
  db: D1LikeDatabase,
  rows: readonly NetworkEventRow[],
): Promise<D1UsageTotals> {
  const statements = rows.map((e) =>
    db
      .prepare(
        `INSERT INTO network_events (
           event_id, source, entity_type, entity_code, entity_name, datasource,
           title, summary, severity, score, started_at_ms, ended_at_ms,
           reference_url, updated_at_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
         ON CONFLICT(event_id) DO UPDATE SET
           title = excluded.title,
           summary = excluded.summary,
           severity = excluded.severity,
           score = excluded.score,
           ended_at_ms = excluded.ended_at_ms,
           reference_url = excluded.reference_url,
           updated_at_ms = excluded.updated_at_ms
         WHERE title IS NOT excluded.title
            OR summary IS NOT excluded.summary
            OR severity IS NOT excluded.severity
            OR score IS NOT excluded.score
            OR ended_at_ms IS NOT excluded.ended_at_ms
            OR reference_url IS NOT excluded.reference_url`,
      )
      .bind(
        e.event_id,
        e.source,
        e.entity_type,
        e.entity_code,
        e.entity_name,
        e.datasource,
        e.title,
        e.summary,
        e.severity,
        e.score,
        Math.trunc(e.started_at_ms),
        e.ended_at_ms === null ? null : Math.trunc(e.ended_at_ms),
        e.reference_url,
        Math.trunc(e.updated_at_ms),
      ),
  );
  const res = await runChunkedBatch(db, statements);
  return sumD1Meta(res);
}

export async function loadNetworkMeta(
  db: D1LikeDatabase,
): Promise<D1RowsResult<NetworkMetaRow>> {
  const res = await db
    .prepare(
      `SELECT meta_key, payload_json, updated_at_ms
       FROM network_meta
       ORDER BY meta_key ASC`,
    )
    .all<NetworkMetaRow>();
  return {
    rows: res.results,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function loadNetworkMetaByKey(
  db: D1LikeDatabase,
  metaKey: string,
): Promise<{ row: NetworkMetaRow | null; rowsRead: number; rowsWritten: number }> {
  const res = await db
    .prepare(
      `SELECT meta_key, payload_json, updated_at_ms
       FROM network_meta
       WHERE meta_key = ?1`,
    )
    .bind(metaKey)
    .all<NetworkMetaRow>();
  return {
    row: res.results[0] ?? null,
    rowsRead: res.meta?.rows_read ?? 0,
    rowsWritten: res.meta?.rows_written ?? 0,
  };
}

export async function upsertNetworkMeta(
  db: D1LikeDatabase,
  rows: readonly NetworkMetaRow[],
): Promise<D1UsageTotals> {
  const statements = rows.map((m) =>
    db
      .prepare(
        `INSERT INTO network_meta (meta_key, payload_json, updated_at_ms)
         VALUES (?1, ?2, ?3)
         ON CONFLICT(meta_key) DO UPDATE SET
           payload_json = excluded.payload_json,
           updated_at_ms = excluded.updated_at_ms
         WHERE network_meta.payload_json IS NOT excluded.payload_json`,
      )
      .bind(m.meta_key, m.payload_json, Math.trunc(m.updated_at_ms)),
  );
  const res = await runChunkedBatch(db, statements);
  return sumD1Meta(res);
}
