/**
 * Shared TypeScript contracts and minimal Cloudflare binding interfaces for EyeEh.
 * Zero runtime dependencies; Node 24 native-TS-strippable syntax only.
 */

import type {
  ConfidenceLevel,
  FailureClass,
  LatencyModelState,
  OnDemandDnsCheck,
  ProbeCheckAttempt,
  ProbePhase,
  SubrequestBudget,
} from "./accuracy/types.ts";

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
  "platform_probe",
  "official_link_only",
] as const;

export type AdapterKind = (typeof ADAPTER_KINDS)[number];
export type ShardIndex = 0 | 1 | 2;

export const PROBE_TYPES = [
  "oidc_discovery",
  "jwks_keys",
  "api_health",
  "api_auth_gateway",
  "service_ping",
  "auth_portal",
  "http_head",
  "cors_preflight",
  "bgp_as_overview",
] as const;

export type ProbeType = (typeof PROBE_TYPES)[number];
export type ProbeHttpMethod = "GET" | "HEAD" | "OPTIONS";
export type ProbeJsonPrimitive = string | number | boolean;

export const ADVISORY_ADAPTER_KINDS = [
  "statuspage_incidents",
  "statuspage_status",
  "rss_atom",
  "slack_json",
  "stripe_json",
] as const;

export type AdvisoryAdapterKind = (typeof ADVISORY_ADAPTER_KINDS)[number];

export interface AdvisoryConfig {
  readonly adapter: AdvisoryAdapterKind;
  readonly url: string;
}

export const INCIDENT_SOURCES = [
  "platform_probe",
  "vendor_advisory",
] as const;

export type IncidentSource = (typeof INCIDENT_SOURCES)[number];

export const AI_LAYERS = [
  "DNS",
  "BGP",
  "Auth",
  "API",
  "Edge",
  "Application",
  "Unknown",
] as const;

export type AiLayer = (typeof AI_LAYERS)[number];

export interface AiOutageAnalysis {
  summary: string;
  likely_layer: AiLayer;
  canadian_smb_impact: string;
  mitigations: string[];
  model: string;
  analyzed_at: string;
  source_hash: string;
}

export const BREACH_SOURCES = [
  "hibp",
  "xposedornot",
  "ransomfeed",
  "ransomware_live",
  "ransomlook_leaks",
  "databreaches",
  "therecord",
  "cccs",
  "oipc_ab",
  "cisa_kev",
] as const;

export type BreachSourceKind = (typeof BREACH_SOURCES)[number];
export type BreachSeverity = "low" | "medium" | "high" | "critical";
export type BreachVerificationKind =
  | "confirmed_breach"
  | "data_leak"
  | "ransomware_claim"
  | "news_report"
  | "regulator_notice"
  | "cyber_advisory"
  | "exploited_cve";

export interface FeedHealthEntry {
  key: string;
  source: string;
  name: string;
  last_synced_at: string | null;
  last_status: number | null;
  entry_count: number;
}

export const ASN_ROLES = [
  "origin",
  "edge",
  "backbone",
  "dns",
  "byoip_origin",
] as const;

export type AsnRole = (typeof ASN_ROLES)[number];

export interface ServiceAsn {
  readonly asn: number;
  readonly holder: string;
  readonly role: AsnRole;
}

export interface ServiceNetworkMetadata {
  readonly service_hosts: readonly string[];
  readonly asns: readonly ServiceAsn[];
  readonly ip_ranges_url: string | null;
  readonly ip_ranges_docs_url: string | null;
  readonly observed_prefixes: readonly string[];
  readonly authoritative_ns: readonly string[];
  readonly dns_cert_targets: readonly string[];
  readonly bgp_monitor_ready: boolean;
}

export interface ProbeTargetConfig {
  readonly url: string;
  readonly label?: string;
  readonly method: ProbeHttpMethod;
  readonly expect_status: readonly number[];
  readonly expect_content_type?: string;
  readonly expect_body_contains?: string;
  readonly expect_location_contains?: string;
  readonly expect_headers?: Readonly<Record<string, string>>;
  readonly expect_json_keys?: readonly string[];
  readonly expect_json_nonempty?: readonly string[];
  readonly expect_json_equals?: Readonly<Record<string, ProbeJsonPrimitive>>;
}

export interface ProbeConfig {
  readonly url: string;
  readonly primary_label?: string;
  readonly secondary_url?: string;
  readonly secondary_label?: string;
  readonly confirm?: ProbeTargetConfig;
  readonly method: ProbeHttpMethod;
  readonly expect_status: readonly number[];
  readonly expect_content_type?: string;
  readonly expect_body_contains?: string;
  readonly expect_location_contains?: string;
  readonly expect_headers?: Readonly<Record<string, string>>;
  readonly expect_json_keys?: readonly string[];
  readonly expect_json_nonempty?: readonly string[];
  readonly expect_json_equals?: Readonly<Record<string, ProbeJsonPrimitive>>;
  readonly degraded_latency_ms: number;
}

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
  readonly probe_endpoint: string | null;
  readonly probe_type: ProbeType | null;
  readonly probe_docs_url: string | null;
  readonly probe_config: ProbeConfig | null;
  readonly advisory_config: AdvisoryConfig | null;
  readonly network: ServiceNetworkMetadata;
  readonly region_filters: readonly string[];
  readonly sector_tags?: readonly string[];
  readonly ca_cloud_regions?: readonly string[];
  readonly notes: string;
}

export interface ServicesCatalog {
  readonly schema_version: 4;
  readonly poll_cron: string;
  readonly shard_count: 3;
  readonly published_artifacts: readonly string[];
  readonly services: readonly ServiceConfig[];
  readonly link_only_policy: string;
  readonly edition_profile?: Readonly<Record<string, unknown>>;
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
  source: IncidentSource;
  ai_analysis_json?: string | null;
  ai_analyzed_at_ms?: number | null;
  confidence_level?: ConfidenceLevel | null;
  suspected_cause?: string | null;
  corroboration_json?: string | null;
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
  latency_ms: number | null;
  http_status: number | null;
  not_modified: boolean;
  failed: boolean;
  consecutive_failures: number;
  backoff_until_ms: number;
  incidents_authoritative?: boolean;
  probe_phase?: ProbePhase;
  failure_class?: FailureClass;
  consecutive_successes?: number;
  first_failure_at_ms?: number | null;
  recovery_started_at_ms?: number | null;
  held_ticks?: number;
  probe_attempts?: number;
  colo?: string | null;
  checks?: ProbeCheckAttempt[];
  dns_check?: OnDemandDnsCheck | null;
  latency_model?: LatencyModelState;
  latency_anomalous?: boolean;
  relearned_latency?: boolean;
  flap?: boolean;
}

export interface AdapterPollOptions {
  prevState?: ServiceStateRow | null;
  nowMs: number;
  fetchImpl?: FetchLike;
  budget?: SubrequestBudget;
  retryDelayMs?: number;
  activeAdvisoryImpaired?: boolean;
  prevColo?: string | null;
  openProbeIncident?: {
    incident_id: string;
    vendor_incident_id: string;
    started_at_ms: number;
  } | null;
}

/* Exact D1 row contracts matching migrations/d1/0001..0009 */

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
  last_latency_ms: number | null;
  last_http_status: number | null;
  lat_ewma_mu?: number | null;
  lat_ewma_var?: number | null;
  lat_ewma_fast?: number | null;
  lat_samples?: number;
  lat_anomaly_streak?: number;
  lat_relearn_streak?: number;
  lat_last_colo?: string | null;
  probe_phase?: ProbePhase;
  failure_class?: FailureClass;
  consecutive_successes?: number;
  first_failure_at_ms?: number | null;
  recovery_started_at_ms?: number | null;
  probe_attempts?: number;
  checks_json?: string;
  dns_check_json?: string | null;
  held_ticks?: number;
  hr_bucket_ms?: number;
  hr_total?: number;
  hr_op?: number;
  hr_deg?: number;
  hr_out?: number;
  hr_maint?: number;
  hr_unk?: number;
  hr_worst?: CanonicalStatus;
  hr_lat_sum?: number;
  hr_lat_cnt?: number;
  hr_lat_max?: number | null;
  hr_flaps?: number;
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
  source: IncidentSource;
  ai_analysis_json: string | null;
  ai_analyzed_at_ms: number | null;
  confidence_level?: ConfidenceLevel | null;
  suspected_cause?: string | null;
  corroboration_json?: string | null;
}

export interface StateTransitionRow {
  id?: number;
  slug: string;
  from_status: CanonicalStatus;
  to_status: CanonicalStatus;
  observed_at_ms: number;
  incident_id: string | null;
  failure_class?: FailureClass | null;
  probe_phase?: ProbePhase | null;
  colo?: string | null;
  confidence_score?: number | null;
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
  avg_latency_ms?: number | null;
  max_latency_ms?: number | null;
  checks_flap?: number;
  latency_sum_ms?: number;
  latency_count?: number;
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
  avg_latency_ms?: number | null;
  max_latency_ms?: number | null;
  checks_flap?: number;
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
  ai_calls: number;
  updated_at_ms: number;
}

export interface BreachRow {
  breach_id: string;
  source: BreachSourceKind;
  entity_name: string;
  domain: string | null;
  title: string;
  summary: string;
  breach_date: string | null;
  reported_at_ms: number;
  pwn_count: number | null;
  data_classes_json: string;
  sector: string;
  severity: BreachSeverity;
  verification: BreachVerificationKind;
  is_canadian: number;
  reference_url: string;
  attribution: string;
  ai_summary: string | null;
  updated_at_ms: number;
}

export interface FeedSyncStateRow {
  feed_key: string;
  etag: string | null;
  last_modified: string | null;
  content_sha256: string | null;
  last_synced_at_ms: number;
  last_status: number | null;
}

/* Canadian Network Health D1 row contracts matching migrations/d1/0006_network_health.sql */

export type NetworkHealthStatus =
  | "operational"
  | "degraded"
  | "partial_outage"
  | "major_outage"
  | "unknown";

export type NetworkEventSource = "ioda" | "radar" | "ripestat" | "dns";
export type NetworkEventEntityType = "country" | "asn" | "resolver";

export interface NetworkIspStateRow {
  asn: number;
  slug: string;
  name: string;
  tier: "national" | "regional" | "independent" | "satellite_infra";
  region: string;
  announced: number | null;
  holder: string | null;
  v4_prefixes_ris: number | null;
  v6_prefixes_ris: number | null;
  v4_ips: number | null;
  v6_48s: number | null;
  ris_peers_v4_seeing: number | null;
  ris_peers_v4_total: number | null;
  ris_peers_v6_seeing: number | null;
  ris_peers_v6_total: number | null;
  observed_neighbours: number | null;
  ioda_bgp_latest: number | null;
  ioda_bgp_baseline: number | null;
  ioda_ping_latest: number | null;
  atlas_probes_connected: number | null;
  atlas_probes_disconnected: number | null;
  atlas_anchors: number | null;
  last_ripestat_at_ms: number | null;
  last_ioda_at_ms: number | null;
  last_atlas_at_ms: number | null;
  status: NetworkHealthStatus;
  status_detail: string;
  updated_at_ms: number;
}

export interface NetworkDnsStateRow {
  resolver_key: string;
  label: string;
  provider: string;
  endpoint_url: string;
  protocol: "doh_json" | "doh_wire";
  target_qname: string;
  target_qtype: string;
  status: Exclude<NetworkHealthStatus, "partial_outage">;
  latency_ms: number | null;
  http_status: number | null;
  dns_status: number | null;
  dnssec_ad: number | null;
  answer_count: number | null;
  status_detail: string;
  checked_at_ms: number;
}

export interface NetworkEventRow {
  event_id: string;
  source: NetworkEventSource;
  entity_type: NetworkEventEntityType;
  entity_code: string;
  entity_name: string;
  datasource: string;
  title: string;
  summary: string;
  severity: BreachSeverity;
  score: number | null;
  started_at_ms: number;
  ended_at_ms: number | null;
  reference_url: string;
  updated_at_ms: number;
}

export interface NetworkMetaRow {
  meta_key: string;
  payload_json: string;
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

export interface AiLikeBinding {
  run(model: string, inputs: Record<string, unknown>): Promise<unknown>;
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

export interface VendorDnsHealthEntry {
  readonly slug: string;
  readonly host: string;
  readonly resolver: "cf_1111" | "google_8888";
  readonly status: "operational" | "degraded" | "major_outage" | "unknown";
  readonly dns_status: number | null;
  readonly dnssec_ad: boolean | null;
  readonly answer_count: number | null;
  readonly ttl_min: number | null;
  readonly latency_ms: number | null;
  readonly checked_at_ms: number;
}

export interface VendorDnsHealthSnapshot {
  readonly updated_at_ms: number;
  readonly cursor: number;
  readonly entries: Record<string, VendorDnsHealthEntry>;
}

export interface Env {
  EYEEH_DB: D1LikeDatabase;
  EYEEH_SNAPSHOTS: R2LikeBucket;
  AI?: AiLikeBinding;
  RADAR_API_TOKEN?: string;
  PUBLIC_DATA_ORIGIN: string;
  PUBLIC_SITE_ORIGIN: string;
  SHARD_COUNT: string;
}
