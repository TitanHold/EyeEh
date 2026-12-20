/**
 * Shared TypeScript contracts and minimal Cloudflare binding interfaces for EyeEh.
 * Zero runtime dependencies; Node 24 native-TS-strippable syntax only.
 */

export const CANONICAL_STATUSES = [
  "operational",
  "degraded",
  "partial_outage",
  "major_outage",
  "maintenance",
  "unknown",
  "link_only",
] as const;

export type CanonicalStatus = (typeof CANONICAL_STATUSES)[number];
export type IncidentImpact = Exclude<CanonicalStatus, "link_only">;

export const ADAPTER_KINDS = [
  "statuspage_v2",
  "rss_atom",
  "custom_json",
  "official_link_only",
] as const;

export type AdapterKind = (typeof ADAPTER_KINDS)[number];
export type ShardIndex = 0 | 1 | 2;

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

export interface ServiceConfig {
  readonly slug: string;
  readonly display_name: string;
  readonly category: string;
  readonly shard: ShardIndex;
  readonly canadian_focus: string;
  readonly official_status_url: string;
  readonly allowed_hosts: readonly string[];
  readonly adapter: AdapterKind;
  readonly feed_url: string | null;
  readonly incidents_url: string | null;
  readonly wave1_probe_required: boolean;
  readonly region_filters: readonly string[];
  readonly notes: string;
}

export interface ServicesCatalog {
  readonly schema_version: 2;
  readonly poll_cron: string;
  readonly shard_count: 3;
  readonly published_artifacts: readonly string[];
  readonly services: readonly ServiceConfig[];
  readonly link_only_policy: string;
}

export interface NormalizedIncident {
  incident_id: string;
  slug: string;
  vendor_incident_id: string;
  title: string;
  summary: string;
  impact: IncidentImpact;
  status: string;
  vendor_url: string;
  regions: string[];
  ca_impacted: boolean;
  started_at_ms: number;
  updated_at_ms: number;
  resolved_at_ms: number | null;
}

export interface PollResult {
  slug: string;
  shard: ShardIndex;
  status: CanonicalStatus;
  status_detail: string;
  region_summary: Record<string, string>;
  incidents: NormalizedIncident[];
  etag: string | null;
  last_modified: string | null;
  content_sha256: string | null;
  checked_at_ms: number;
  not_modified: boolean;
  failed: boolean;
  consecutive_failures: number;
  backoff_until_ms: number;
  /**
   * True when `incidents` is an authoritative complete active list (clean Statuspage
   * with incidents_url, Slack, Stripe). False when stale/partial/failed/unfetched
   * (304, fetch failure, Square incidents_url=null, incidents_url error, link_only).
   * Omitted/undefined on clean windowed rss_atom parses (24h / 20-entry window).
   */
  incidents_authoritative?: boolean;
}

export interface AdapterPollOptions {
  prevState?: ServiceStateRow | null;
  nowMs: number;
  fetchImpl?: FetchLike;
}

/* Exact D1 row contracts matching migrations/d1/0001_init.sql */

export interface ServiceStateRow {
  slug: string;
  shard: number;
  status: CanonicalStatus;
  status_detail: string;
  region_summary_json: string;
  etag: string | null;
  last_modified: string | null;
  content_sha256: string | null;
  last_checked_at_ms: number;
  last_changed_at_ms: number;
  consecutive_failures: number;
  backoff_until_ms: number;
}

export interface IncidentRow {
  incident_id: string;
  slug: string;
  vendor_incident_id: string;
  title: string;
  summary: string;
  impact: IncidentImpact;
  status: string;
  vendor_url: string;
  regions_json: string;
  started_at_ms: number;
  updated_at_ms: number;
  resolved_at_ms: number | null;
}

export interface StateTransitionRow {
  id?: number;
  slug: string;
  from_status: CanonicalStatus;
  to_status: CanonicalStatus;
  observed_at_ms: number;
  incident_id: string | null;
}

export interface HourlyRollupRow {
  slug: string;
  hour_bucket_ms: number;
  checks_total: number;
  checks_operational: number;
  checks_degraded: number;
  checks_outage: number;
  checks_maintenance: number;
  checks_unknown: number;
  worst_status: CanonicalStatus;
}

export interface DailyRollupRow {
  slug: string;
  utc_day: string;
  checks_total: number;
  checks_operational: number;
  checks_degraded: number;
  checks_outage: number;
  checks_maintenance: number;
  checks_unknown: number;
  worst_status: CanonicalStatus;
}

export interface ArtifactDigestRow {
  artifact_key: string;
  content_sha256: string;
  cache_control: string;
  content_type: string;
  byte_length: number;
  published_at_ms: number;
}

export interface QuotaLedgerRow {
  utc_day: string;
  d1_reads: number;
  d1_writes: number;
  r2_class_a: number;
  cron_runs: number;
  updated_at_ms: number;
}

/* Minimal structural Cloudflare Workers binding interfaces (zero @cloudflare/workers-types dep) */

export interface D1Meta {
  rows_read?: number;
  rows_written?: number;
  changes?: number;
  duration?: number;
  last_row_id?: number;
  served_by?: string;
  changed_db?: boolean;
  size_after?: number;
}

export interface D1Result<T = unknown> {
  results: T[];
  success: boolean;
  meta: D1Meta;
}

export interface D1LikePreparedStatement {
  bind(...values: unknown[]): D1LikePreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

export interface D1LikeDatabase {
  prepare(query: string): D1LikePreparedStatement;
  batch<T = Record<string, unknown>>(
    statements: D1LikePreparedStatement[],
  ): Promise<D1Result<T>[]>;
}

export interface R2HttpMetadata {
  contentType?: string;
  cacheControl?: string;
  contentDisposition?: string;
  contentEncoding?: string;
  contentLanguage?: string;
}

export interface R2PutOptions {
  httpMetadata?: R2HttpMetadata;
  customMetadata?: Record<string, string>;
  sha256?: ArrayBuffer | string;
}

/** Intentionally omits list() to enforce invariant E5 (zero R2.list()). */
export interface R2LikeBucket {
  put(
    key: string,
    value:
      | string
      | ArrayBuffer
      | ArrayBufferView
      | ReadableStream<Uint8Array>
      | null,
    options?: R2PutOptions,
  ): Promise<unknown>;
}

export interface ScheduledEventController {
  scheduledTime: number;
  cron: string;
  noRetry?(): void;
}

export interface ExecutionContextLike {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException?(): void;
}

export interface Env {
  EYEEH_DB: D1LikeDatabase;
  EYEEH_SNAPSHOTS: R2LikeBucket;
  PUBLIC_DATA_ORIGIN: string;
  PUBLIC_SITE_ORIGIN: string;
  SHARD_COUNT: string;
}
