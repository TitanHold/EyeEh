/**
 * Shared TypeScript contracts for the EyeEh accuracy, latency-baseline,
 * multi-signal confidence, and correlation engine.
 *
 * Pure zero-I/O, zero-dependency, Node 22+ native-TS-strippable syntax only.
 */

import type {
  CanonicalStatus,
  IncidentImpact,
  NetworkHealthStatus,
} from "../types.ts";
import type {
  ImpairedIspSummary,
  IspGeoObservation,
  ProvinceCode,
  ProvinceImpact,
  ProvinceStatus,
} from "../geo-ca.ts";

export type {
  ImpairedIspSummary,
  IspGeoObservation,
  ProvinceCode,
  ProvinceImpact,
  ProvinceStatus,
};

export const ACCURACY_MODEL_VERSION = "eyeeh-accuracy/1" as const;

export const FAILURE_CLASSES = [
  "none",
  "timeout",
  "dns",
  "tls",
  "connect",
  "http_5xx",
  "http_4xx",
  "assertion",
  "redirect",
  "too_large",
  "rate_limited",
  "vantage_hold",
] as const;

export type FailureClass = (typeof FAILURE_CLASSES)[number];

export const PROBE_PHASES = [
  "ok",
  "suspect",
  "outage",
  "recovering",
  "held",
] as const;

export type ProbePhase = (typeof PROBE_PHASES)[number];

export const CONFIDENCE_LEVELS = ["high", "medium", "low"] as const;
export type ConfidenceLevel = (typeof CONFIDENCE_LEVELS)[number];
export type Confidence = ConfidenceLevel;

export const SIGNAL_FAMILIES = ["probe", "advisory", "dns", "network"] as const;
export type SignalFamily = (typeof SIGNAL_FAMILIES)[number];

export const SIGNAL_VERDICTS = ["ok", "impaired", "unknown"] as const;
export type SignalVerdict = (typeof SIGNAL_VERDICTS)[number];

export const CAUSE_TYPES = [
  "shared_provider",
  "cloud_region",
  "isp_asn",
  "dns",
  "probe_vantage",
  "application",
  "vendor_reported",
] as const;

export type CauseType = (typeof CAUSE_TYPES)[number];

export const CA_REACHABILITY_STATES = [
  "normal",
  "at_risk",
  "impaired",
  "unknown",
] as const;

export type CaReachability = (typeof CA_REACHABILITY_STATES)[number];

export type CdnCacheState = "HIT" | "MISS" | "STALE" | "UPDATING" | null;

export interface ProbeProtoInfo {
  readonly hsts: boolean | null;
  readonly h3: boolean | null;
  readonly cdn_cache: CdnCacheState;
  readonly date_skew_s: number | null;
}

export interface ProbeCheckAttempt {
  readonly label: string;
  readonly ok: boolean;
  readonly http_status: number | null;
  readonly latency_ms: number | null;
  readonly failure_class: FailureClass;
  readonly attempt: 1 | 2 | 3;
  readonly proto: ProbeProtoInfo;
}

export type CheckRecord = ProbeCheckAttempt;

export interface OnDemandDnsCheck {
  readonly host: string;
  readonly rcode: number | null;
  readonly dnssec_ad: boolean | null;
  readonly answer_count: number | null;
  readonly latency_ms: number | null;
  readonly checked_at_ms: number;
  readonly status: "operational" | "degraded" | "major_outage" | "unknown";
}

export interface LatencyModelState {
  readonly ewma_ln: number | null;
  readonly ewmv_ln: number | null;
  readonly fast_ln: number | null;
  readonly samples: number;
  readonly anomaly_streak: number;
}

export interface LatencyEvaluation {
  readonly baseline_ms: number | null;
  readonly p95_ms: number | null;
  readonly current_ms: number | null;
  readonly ratio: number | null;
  readonly z: number | null;
  readonly anomalous: boolean;
  readonly warm: boolean;
}

export type LatencyAssessment = LatencyEvaluation;

export interface ConfidenceSignal {
  readonly family: SignalFamily;
  readonly state: SignalVerdict;
  readonly age_s: number | null;
  readonly weight: number;
  readonly agrees: boolean | null;
}

export interface ConfidenceAssessment {
  readonly level: ConfidenceLevel;
  readonly score: number;
  readonly signals: readonly [
    ConfidenceSignal,
    ConfidenceSignal,
    ConfidenceSignal,
    ConfidenceSignal,
  ];
  readonly independent: number;
  readonly of: number;
}

export type ConfidenceInfo = ConfidenceAssessment;

export interface ConfidenceSummaryCounts {
  readonly high: number;
  readonly medium: number;
  readonly low: number;
}

export interface ProbeDetail {
  readonly phase: ProbePhase;
  readonly confirmed: boolean;
  readonly failure_class: FailureClass;
  readonly attempts: number;
  readonly targets_ok: number;
  readonly targets_total: number;
  readonly colo: string | null;
}

export interface AdvisoryDetail {
  readonly active: number;
  readonly max_impact: IncidentImpact | null;
  readonly feed_age_s: number | null;
}

export interface DnsDetail {
  readonly rcode: number | null;
  readonly dnssec_ad: boolean | null;
  readonly age_s: number | null;
  readonly source: "on_demand" | "rotation" | null;
}

export interface NetworkDetail {
  readonly asn: number | null;
  readonly isp_status: NetworkHealthStatus | null;
  readonly peers_impaired: number;
  readonly peers_total: number;
}

export interface SuspectedCause {
  readonly type: CauseType;
  readonly key: string;
  readonly label: string;
  readonly cluster_id: string | null;
}

export interface ServiceAssessment {
  readonly status: CanonicalStatus;
  readonly confidence: ConfidenceAssessment;
  readonly probe: ProbeDetail;
  readonly advisory: AdvisoryDetail;
  readonly dns: DnsDetail;
  readonly network: NetworkDetail;
  readonly latency: LatencyEvaluation;
  readonly checks: readonly ProbeCheckAttempt[];
  readonly suspected_cause: SuspectedCause | null;
  readonly ca_reachability: CaReachability;
}

export interface CorrelationCluster {
  readonly cluster_id: string;
  readonly type: CauseType;
  readonly key: string;
  readonly label: string;
  readonly members: readonly string[];
  readonly members_impaired: number;
  readonly members_total: number;
  readonly provinces: readonly ProvinceCode[];
  readonly confidence: ConfidenceLevel;
}

export interface VantageHoldSummary {
  readonly suspect: boolean;
  readonly shard: 0 | 1 | 2;
  readonly failing_count: number;
  readonly distinct_asns: number;
}

export interface CorrelationSummary {
  readonly clusters: readonly CorrelationCluster[];
  readonly vantage: VantageHoldSummary | null;
}

export interface CaAccessSummary {
  readonly status: ProvinceStatus;
  readonly provinces: readonly ProvinceImpact[];
  readonly isps_impaired: readonly ImpairedIspSummary[];
}

export interface SubrequestBudgetState {
  readonly limit: number;
  readonly reserved: number;
  readonly remaining: number;
  readonly spent: number;
}

export interface SubrequestBudget {
  readonly state: () => SubrequestBudgetState;
  readonly remaining: () => number;
  readonly take: (count?: number) => boolean;
}
