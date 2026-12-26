/**
 * Probe-vantage hold, origin-side shared-provider / cloud-region clustering,
 * DNS<->HTTP correlation, Canadian access-side reachability synthesis, and
 * subrequest budget enforcement for EyeEh.
 *
 * Pure zero-I/O module; Node 22+ native-TS-strippable syntax only.
 */

import {
  CLOUD_REGION_BY_KEY,
  PROVINCE_CODES,
  aggregateProvinceImpacts,
  isProvinceCode,
  resolveCloudRegionKeys,
} from "../geo-ca.ts";
import type {
  ImpairedIspSummary,
  IspGeoObservation,
  ProvinceCode,
  ProvinceStatus,
} from "../geo-ca.ts";
import type {
  CanonicalStatus,
  FeedSyncStateRow,
  NetworkDnsStateRow,
  NetworkHealthStatus,
  ServiceAsn,
  ServiceStateRow,
  VendorDnsHealthEntry,
} from "../types.ts";
import { evaluateServiceConfidence } from "./confidence.ts";
import type { AdvisorySignalItem } from "./confidence.ts";
import { evaluateLatencyState } from "./latency-model.ts";
import { ACCURACY_MODEL_VERSION, FAILURE_CLASSES, PROBE_PHASES } from "./types.ts";
import type {
  CaAccessSummary,
  CaReachability,
  CdnCacheState,
  ConfidenceLevel,
  ConfidenceSummaryCounts,
  CorrelationCluster,
  CorrelationSummary,
  FailureClass,
  LatencyModelState,
  OnDemandDnsCheck,
  ProbeCheckAttempt,
  ProbePhase,
  ProbeProtoInfo,
  ServiceAssessment,
  SubrequestBudget,
  SubrequestBudgetState,
  SuspectedCause,
  VantageHoldSummary,
} from "./types.ts";

export const SUBREQUEST_SOFT_CAP = 40;
export const MAX_EXTRA_SUBREQUESTS_PER_TICK = 6;

export const VANTAGE_MIN_FAILURES = 5;
export const VANTAGE_MIN_DISTINCT_ASNS = 3;
export const VANTAGE_MAX_CONSECUTIVE_HOLDS = 1;

export const VANTAGE_NETWORK_FAILURE_CLASSES: ReadonlySet<FailureClass> = new Set<FailureClass>([
  "timeout",
  "connect",
  "dns",
  "tls",
]);

const ORIGIN_EDGE_ROLES: ReadonlySet<ServiceAsn["role"]> = new Set([
  "origin",
  "edge",
  "byoip_origin",
]);

const PROVIDER_SLUG_BY_ASN: Readonly<Record<number, string>> = Object.freeze({
  16509: "aws",
  15169: "google-cloud",
  8075: "microsoft-azure",
  13335: "cloudflare",
});

const NET_STATUS_RANK: Readonly<Record<NetworkHealthStatus, number>> = {
  unknown: 0,
  operational: 1,
  degraded: 2,
  partial_outage: 3,
  major_outage: 4,
};

const FAILURE_CLASS_SET: ReadonlySet<string> = new Set<string>(FAILURE_CLASSES);
const PROBE_PHASE_SET: ReadonlySet<string> = new Set<string>(PROBE_PHASES);
const CF_COLO_RE = /^[A-Z]{3}$/;

export interface SubrequestBudgetInput {
  readonly probeTargets: number;
  readonly iodaFallback?: number;
  readonly advisoryFeeds: number;
  readonly breachSubrequests?: number;
  readonly networkSubrequests?: number;
  readonly softCap?: number;
  readonly maxExtra?: number;
}

/**
 * Computes the dynamic extra subrequest budget available for in-tick retries,
 * confirmation endpoints, and on-demand DoH while staying strictly <= softCap (40).
 */
export function computeExtraSubrequestBudget(input: SubrequestBudgetInput): {
  reserved: number;
  extra: number;
  limit: number;
} {
  const limit = Math.max(1, Math.trunc(input.softCap ?? SUBREQUEST_SOFT_CAP));
  const maxExtra = Math.max(0, Math.trunc(input.maxExtra ?? MAX_EXTRA_SUBREQUESTS_PER_TICK));
  const reserved =
    Math.max(0, Math.trunc(input.probeTargets)) +
    Math.max(0, Math.trunc(input.iodaFallback ?? 0)) +
    2 * Math.max(0, Math.trunc(input.advisoryFeeds)) +
    Math.max(0, Math.trunc(input.breachSubrequests ?? 0)) +
    Math.max(0, Math.trunc(input.networkSubrequests ?? 0));
  const extra = Math.max(0, Math.min(maxExtra, limit - reserved));
  return { reserved, extra, limit };
}

/**
 * Creates a mutable single-tick SubrequestBudget token shared across a shard's
 * poll calls so retries/confirm/DoH never exceed E3's subrequest budget.
 */
export function createSubrequestBudget(
  reserved: number,
  softCap = SUBREQUEST_SOFT_CAP,
  maxExtra = MAX_EXTRA_SUBREQUESTS_PER_TICK,
): SubrequestBudget {
  const limit = Math.max(1, Math.trunc(softCap));
  const safeReserved = Math.max(0, Math.trunc(reserved));
  const cap = Math.max(0, Math.min(Math.max(0, Math.trunc(maxExtra)), limit - safeReserved));
  let remainingCount = cap;
  let spentCount = 0;

  return {
    state(): SubrequestBudgetState {
      return {
        limit,
        reserved: safeReserved,
        remaining: remainingCount,
        spent: spentCount,
      };
    },
    remaining(): number {
      return remainingCount;
    },
    take(count = 1): boolean {
      const need = Math.max(1, Math.trunc(count));
      if (need > remainingCount) {
        return false;
      }
      remainingCount -= need;
      spentCount += need;
      return true;
    },
  };
}

export interface VantagePollObservation {
  readonly slug: string;
  readonly status: CanonicalStatus;
  readonly failure_class: FailureClass;
  readonly consecutive_failures: number;
  readonly primary_asn: number | null;
  readonly prev_status?: CanonicalStatus | null;
  readonly prev_consecutive_failures?: number;
  readonly prev_vantage_holds?: number;
}

export interface VantageHoldDecision {
  readonly slug: string;
  readonly hold: boolean;
  readonly status: CanonicalStatus;
  readonly consecutive_failures: number;
  readonly failure_class: FailureClass;
  readonly probe_phase: ProbePhase | null;
  readonly next_vantage_holds: number;
}

export interface VantageHoldEvaluation {
  readonly suspect: boolean;
  readonly vantage: VantageHoldSummary | null;
  readonly heldSlugs: readonly string[];
  readonly decisionsBySlug: ReadonlyMap<string, VantageHoldDecision>;
}

/**
 * Detects a likely probe-vantage network fault within a single shard tick:
 * >= 5 network-level failures (timeout/connect/dns/tls) spanning >= 3 distinct
 * origin ASNs. Holds affected services' prior status and failure counters for
 * at most 1 consecutive tick per service so real outages are never masked.
 */
export function detectAndApplyVantageHold(
  shard: 0 | 1 | 2,
  observations: readonly VantagePollObservation[],
): VantageHoldEvaluation {
  const networkFailures = observations.filter(
    (obs) =>
      obs.status !== "operational" &&
      obs.status !== "link_only" &&
      VANTAGE_NETWORK_FAILURE_CLASSES.has(obs.failure_class),
  );

  const distinctAsns = new Set<number>();
  for (const obs of networkFailures) {
    if (typeof obs.primary_asn === "number" && Number.isInteger(obs.primary_asn) && obs.primary_asn > 0) {
      distinctAsns.add(obs.primary_asn);
    }
  }

  const suspect =
    networkFailures.length >= VANTAGE_MIN_FAILURES &&
    distinctAsns.size >= VANTAGE_MIN_DISTINCT_ASNS;

  const networkFailSlugs = new Set<string>(networkFailures.map((o) => o.slug));
  const heldSlugs: string[] = [];
  const decisionsBySlug = new Map<string, VantageHoldDecision>();

  for (const obs of observations) {
    const prevHolds = Math.max(0, Math.trunc(obs.prev_vantage_holds ?? 0));
    const isNetworkFail = networkFailSlugs.has(obs.slug);

    if (suspect && isNetworkFail && prevHolds < VANTAGE_MAX_CONSECUTIVE_HOLDS) {
      const preservedStatus: CanonicalStatus =
        obs.prev_status && obs.prev_status !== "link_only" ? obs.prev_status : "unknown";
      heldSlugs.push(obs.slug);
      decisionsBySlug.set(obs.slug, {
        slug: obs.slug,
        hold: true,
        status: preservedStatus,
        consecutive_failures: Math.max(0, Math.trunc(obs.prev_consecutive_failures ?? 0)),
        failure_class: "vantage_hold",
        probe_phase: "held",
        next_vantage_holds: prevHolds + 1,
      });
    } else if (suspect && isNetworkFail) {
      // Already held on the previous tick: release hold and allow ladder progression.
      decisionsBySlug.set(obs.slug, {
        slug: obs.slug,
        hold: false,
        status: obs.status,
        consecutive_failures: Math.max(0, Math.trunc(obs.consecutive_failures)),
        failure_class: obs.failure_class,
        probe_phase: null,
        next_vantage_holds: VANTAGE_MAX_CONSECUTIVE_HOLDS,
      });
    } else {
      // Healthy or non-vantage tick resets consecutive hold budget when operational.
      const resetHolds = obs.status === "operational" ? 0 : prevHolds;
      decisionsBySlug.set(obs.slug, {
        slug: obs.slug,
        hold: false,
        status: obs.status,
        consecutive_failures: Math.max(0, Math.trunc(obs.consecutive_failures)),
        failure_class: obs.failure_class,
        probe_phase: null,
        next_vantage_holds: resetHolds,
      });
    }
  }

  heldSlugs.sort((a, b) => a.localeCompare(b));

  return {
    suspect,
    vantage: suspect
      ? {
          suspect: true,
          shard,
          failing_count: networkFailures.length,
          distinct_asns: distinctAsns.size,
        }
      : null,
    heldSlugs,
    decisionsBySlug,
  };
}

export function isServiceImpairedStatus(status: CanonicalStatus): boolean {
  return status === "degraded" || status === "partial_outage" || status === "major_outage";
}

export function getPrimaryOriginAsn(asns: readonly ServiceAsn[]): ServiceAsn | null {
  for (const entry of asns) {
    if (ORIGIN_EDGE_ROLES.has(entry.role)) {
      return entry;
    }
  }
  return asns[0] ?? null;
}

export interface ClusterServiceInput {
  readonly slug: string;
  readonly display_name: string;
  readonly status: CanonicalStatus;
  readonly hasActiveAdvisory?: boolean;
  readonly asns: readonly ServiceAsn[];
  readonly ca_cloud_regions?: readonly string[];
  readonly region_filters?: readonly string[];
}

/**
 * Detects shared-provider ASN clusters and Canadian cloud-region clusters
 * across all catalog services.
 */
export function detectCorrelationClusters(
  services: readonly ClusterServiceInput[],
): CorrelationCluster[] {
  const bySlug = new Map<string, ClusterServiceInput>(services.map((s) => [s.slug, s]));
  const clusters: CorrelationCluster[] = [];

  // 1. Shared-provider origin/edge ASN clusters.
  const asnGroups = new Map<number, { holder: string; members: ClusterServiceInput[] }>();
  for (const svc of services) {
    const seenAsn = new Set<number>();
    for (const asnInfo of svc.asns) {
      if (!ORIGIN_EDGE_ROLES.has(asnInfo.role) || seenAsn.has(asnInfo.asn)) {
        continue;
      }
      seenAsn.add(asnInfo.asn);
      let group = asnGroups.get(asnInfo.asn);
      if (!group) {
        group = { holder: asnInfo.holder, members: [] };
        asnGroups.set(asnInfo.asn, group);
      }
      group.members.push(svc);
    }
  }

  for (const [asn, group] of asnGroups.entries()) {
    if (group.members.length < 2) {
      continue;
    }
    const impaired = group.members.filter((m) => isServiceImpairedStatus(m.status));
    if (impaired.length === 0) {
      continue;
    }
    const providerSlug = PROVIDER_SLUG_BY_ASN[asn];
    const providerSvc = providerSlug ? bySlug.get(providerSlug) : undefined;
    const providerOwnImpaired = Boolean(
      providerSvc && (isServiceImpairedStatus(providerSvc.status) || providerSvc.hasActiveAdvisory),
    );
    const dependentImpaired = impaired.filter((m) => m.slug !== providerSlug).length;
    const minThreshold = Math.max(2, Math.ceil(0.25 * group.members.length));

    const triggered =
      impaired.length >= minThreshold || (providerOwnImpaired && dependentImpaired >= 1);
    if (!triggered) {
      continue;
    }

    const provinceSet = new Set<ProvinceCode>();
    for (const m of impaired) {
      for (const rKey of resolveCloudRegionKeys(m.ca_cloud_regions, m.region_filters)) {
        const meta = CLOUD_REGION_BY_KEY.get(rKey);
        if (meta) provinceSet.add(meta.province);
      }
    }
    const provinces = PROVINCE_CODES.filter((code) => provinceSet.has(code));
    const confidence: ConfidenceLevel =
      impaired.length >= 3 || providerOwnImpaired ? "high" : "medium";

    clusters.push({
      cluster_id: `cluster:asn:AS${asn}`,
      type: "shared_provider",
      key: `AS${asn}`,
      label: `Shared provider AS${asn} (${group.holder})`,
      members: impaired.map((m) => m.slug).sort((a, b) => a.localeCompare(b)),
      members_impaired: impaired.length,
      members_total: group.members.length,
      provinces,
      confidence,
    });
  }

  // 2. Canadian cloud-region clusters.
  const regionGroups = new Map<string, ClusterServiceInput[]>();
  for (const svc of services) {
    const keys = resolveCloudRegionKeys(svc.ca_cloud_regions, svc.region_filters);
    for (const key of keys) {
      let list = regionGroups.get(key);
      if (!list) {
        list = [];
        regionGroups.set(key, list);
      }
      list.push(svc);
    }
  }

  for (const [regionKey, members] of regionGroups.entries()) {
    const meta = CLOUD_REGION_BY_KEY.get(regionKey);
    if (!meta) continue;
    const impaired = members.filter((m) => isServiceImpairedStatus(m.status));
    if (impaired.length === 0) continue;

    const providerSvc = bySlug.get(meta.provider_slug);
    const providerOwnImpaired = Boolean(
      providerSvc && (isServiceImpairedStatus(providerSvc.status) || providerSvc.hasActiveAdvisory),
    );
    const dependentImpaired = impaired.filter((m) => m.slug !== meta.provider_slug).length;
    const minThreshold = Math.max(2, Math.ceil(0.25 * members.length));

    const triggered =
      (members.length >= 2 && impaired.length >= minThreshold) ||
      (providerOwnImpaired && dependentImpaired >= 1);
    if (!triggered) continue;

    const confidence: ConfidenceLevel =
      impaired.length >= 3 || providerOwnImpaired ? "high" : "medium";

    clusters.push({
      cluster_id: `cluster:region:${regionKey}`,
      type: "cloud_region",
      key: regionKey,
      label: `${meta.label} cluster`,
      members: impaired.map((m) => m.slug).sort((a, b) => a.localeCompare(b)),
      members_impaired: impaired.length,
      members_total: members.length,
      provinces: [meta.province],
      confidence,
    });
  }

  clusters.sort((a, b) =>
    b.members_impaired !== a.members_impaired
      ? b.members_impaired - a.members_impaired
      : a.cluster_id.localeCompare(b.cluster_id),
  );

  return clusters;
}

export interface SuspectedCauseInput {
  readonly slug: string;
  readonly probeStatus: CanonicalStatus;
  readonly probePhase: ProbePhase;
  readonly failureClass: FailureClass;
  readonly httpStatus: number | null;
  readonly vendorReported: boolean;
  readonly dnsSignalState: "ok" | "impaired" | "unknown";
  readonly dnsHost?: string | null;
  readonly impairedCaResolverKey?: string | null;
  readonly serviceAsns: readonly ServiceAsn[];
  readonly ispByAsn: ReadonlyMap<number, IspGeoObservation>;
  readonly memberClusters: readonly CorrelationCluster[];
}

/**
 * Attributes a single deterministic SuspectedCause using DNS<->HTTP correlation,
 * ISP/backbone ASN matching, cloud-region/shared-provider clusters, and
 * isolated application fallback.
 */
export function attributeSuspectedCause(input: SuspectedCauseInput): SuspectedCause | null {
  if (input.probePhase === "held" || input.failureClass === "vantage_hold") {
    return {
      type: "probe_vantage",
      key: "vantage",
      label: "Probe vantage network anomaly (held)",
      cluster_id: null,
    };
  }

  if (input.probeStatus === "operational" && input.vendorReported) {
    return {
      type: "vendor_reported",
      key: input.slug,
      label: "Vendor status advisory active (direct probe healthy)",
      cluster_id: null,
    };
  }

  if (!isServiceImpairedStatus(input.probeStatus)) {
    return null;
  }

  // 1. DNS<->HTTP correlation
  const isDnsHttpSignal = input.failureClass === "dns" || input.httpStatus === 530;
  const isNetConnectSignal = input.failureClass === "timeout" || input.failureClass === "connect";

  if (isDnsHttpSignal && input.impairedCaResolverKey) {
    return {
      type: "dns",
      key: `resolver:${input.impairedCaResolverKey}`,
      label: `Canadian DNS resolver impaired (${input.impairedCaResolverKey})`,
      cluster_id: null,
    };
  }

  if ((isDnsHttpSignal || isNetConnectSignal) && input.dnsSignalState === "impaired") {
    return {
      type: "dns",
      key: input.dnsHost ? input.dnsHost : input.slug,
      label: "DNS resolution failure confirmed via DoH",
      cluster_id: null,
    };
  }

  // 2. Service backbone/origin ASN matches an impaired Canadian ISP
  for (const asnInfo of input.serviceAsns) {
    if (asnInfo.role !== "backbone" && asnInfo.role !== "origin") continue;
    const isp = input.ispByAsn.get(asnInfo.asn);
    if (isp && (isp.status === "partial_outage" || isp.status === "major_outage")) {
      return {
        type: "isp_asn",
        key: `AS${isp.asn}`,
        label: `Canadian ISP/backbone AS${isp.asn} (${isp.name}) impaired`,
        cluster_id: null,
      };
    }
  }

  // 3. Cloud-region cluster (more specific than ASN cluster)
  const regionCluster = input.memberClusters.find((c) => c.type === "cloud_region");
  if (regionCluster) {
    return {
      type: "cloud_region",
      key: regionCluster.key,
      label: regionCluster.label,
      cluster_id: regionCluster.cluster_id,
    };
  }

  // 4. Shared-provider ASN cluster
  const providerCluster = input.memberClusters.find((c) => c.type === "shared_provider");
  if (providerCluster) {
    return {
      type: "shared_provider",
      key: providerCluster.key,
      label: providerCluster.label,
      cluster_id: providerCluster.cluster_id,
    };
  }

  // 5. Isolated application/service failure
  return {
    type: "application",
    key: input.slug,
    label:
      input.dnsSignalState === "ok"
        ? "Isolated service issue (DNS and ASN peers healthy)"
        : "Isolated service issue",
    cluster_id: null,
  };
}

function deriveNationalAccessStatus(
  provinces: readonly { status: ProvinceStatus }[],
  ispsImpaired: readonly ImpairedIspSummary[],
): ProvinceStatus {
  const anyMeasured = provinces.some((p) => p.status !== "no_data");
  if (!anyMeasured) {
    return "no_data";
  }

  const hasNationalMajor = ispsImpaired.some(
    (isp) => isp.tier === "national" && isp.status === "major_outage",
  );
  const majorProvinceCount = provinces.filter((p) => p.status === "major_outage").length;
  if (hasNationalMajor || majorProvinceCount >= 3) {
    return "major_outage";
  }

  const hasNationalPartial = ispsImpaired.some(
    (isp) => isp.tier === "national" && isp.status === "partial_outage",
  );
  if (hasNationalPartial || majorProvinceCount >= 1) {
    return "partial_outage";
  }

  if (ispsImpaired.length > 0) {
    return "degraded";
  }
  return "operational";
}

function resolveIspProvinces(
  isp: IspGeoObservation,
  asnProvinces?: ReadonlyMap<number, readonly ProvinceCode[]>,
): ProvinceCode[] {
  const raw = isp.provinces && isp.provinces.length > 0 ? isp.provinces : asnProvinces?.get(isp.asn);
  if (!raw) return [];
  const seen = new Set<ProvinceCode>();
  const out: ProvinceCode[] = [];
  for (const p of raw) {
    if (isProvinceCode(p) && !seen.has(p)) {
      seen.add(p);
      out.push(p);
    }
  }
  return out;
}

/**
 * Computes Canadian access-side ISP reachability across all 13 provinces and
 * territories (BC..NU) without falsely marking edge-probed services as down.
 */
export function computeCaAccessSummary(
  isps: readonly IspGeoObservation[],
  options: {
    readonly asnProvinces?: ReadonlyMap<number, readonly ProvinceCode[]>;
    readonly cloudRegionsImpaired?: readonly string[];
    readonly servicesAtRiskByProvince?: ReadonlyMap<ProvinceCode, number>;
  } = {},
): CaAccessSummary {
  const ispsImpaired: ImpairedIspSummary[] = [];
  for (const isp of isps) {
    if (isp.status === "degraded" || isp.status === "partial_outage" || isp.status === "major_outage") {
      ispsImpaired.push({
        asn: isp.asn,
        name: isp.name,
        tier: isp.tier,
        status: isp.status,
        provinces: resolveIspProvinces(isp, options.asnProvinces),
      });
    }
  }
  ispsImpaired.sort((a, b) => {
    const rankDiff = NET_STATUS_RANK[b.status] - NET_STATUS_RANK[a.status];
    return rankDiff !== 0 ? rankDiff : a.asn - b.asn;
  });

  const provinces = aggregateProvinceImpacts(isps, options);
  const status = deriveNationalAccessStatus(provinces, ispsImpaired);

  return {
    status,
    provinces,
    isps_impaired: ispsImpaired,
  };
}

/**
 * Computes Canadian eyeball reachability for a single service based on national
 * and regional ISP telemetry, the service's own backbone/origin ASN, and
 * Canadian cloud-region impairment.
 */
export function computeServiceCaReachability(
  caAccess: CaAccessSummary,
  serviceAsns: readonly ServiceAsn[],
  ispByAsn: ReadonlyMap<number, IspGeoObservation>,
  serviceCloudRegions: readonly string[],
  impairedCloudRegions: ReadonlySet<string>,
): CaReachability {
  if (caAccess.status === "no_data") {
    return "unknown";
  }

  const hasNationalMajor = caAccess.isps_impaired.some(
    (isp) => isp.tier === "national" && isp.status === "major_outage",
  );
  if (hasNationalMajor) {
    return "impaired";
  }

  let ownAsnImpaired: NetworkHealthStatus | null = null;
  for (const asnInfo of serviceAsns) {
    if (asnInfo.role !== "backbone" && asnInfo.role !== "origin") continue;
    const isp = ispByAsn.get(asnInfo.asn);
    if (!isp) continue;
    if (isp.status === "major_outage") {
      return "impaired";
    }
    if (isp.status === "partial_outage" || isp.status === "degraded") {
      ownAsnImpaired = isp.status;
    }
  }

  const hasNationalPartial = caAccess.isps_impaired.some(
    (isp) => isp.tier === "national" && isp.status === "partial_outage",
  );
  const hasRegionalMajor = caAccess.isps_impaired.some(
    (isp) => isp.tier === "regional" && isp.status === "major_outage",
  );
  const hasCloudRegionImpaired = serviceCloudRegions.some((r) => impairedCloudRegions.has(r));

  if (ownAsnImpaired !== null || hasNationalPartial || hasRegionalMajor || hasCloudRegionImpaired) {
    return "at_risk";
  }

  return "normal";
}

/* Publish-time helpers for buildAccuracySnapshot */

export type EnrichedServiceStateRow = ServiceStateRow & {
  readonly probe_phase?: string | null;
  readonly failure_class?: string | null;
  readonly consecutive_successes?: number | null;
  readonly first_failure_at_ms?: number | null;
  readonly recovery_started_at_ms?: number | null;
  readonly vantage_holds?: number | null;
  readonly probe_attempts?: number | null;
  readonly last_colo?: string | null;
  readonly checks_json?: string | null;
  readonly dns_check_json?: string | null;
  readonly lat_ewma_ln?: number | null;
  readonly lat_ewmv_ln?: number | null;
  readonly lat_fast_ln?: number | null;
  readonly lat_samples?: number | null;
  readonly lat_anomaly_streak?: number | null;
};

export interface SnapshotServiceInput {
  readonly slug: string;
  readonly display_name: string;
  readonly adapter: "platform_probe" | "official_link_only";
  readonly has_advisory_feed: boolean;
  readonly asns: readonly ServiceAsn[];
  readonly region_filters?: readonly string[];
  readonly ca_cloud_regions?: readonly string[];
}

export interface AccuracySnapshotInput {
  readonly nowMs: number;
  readonly services: readonly SnapshotServiceInput[];
  readonly states: ReadonlyMap<string, EnrichedServiceStateRow>;
  readonly activeAdvisoriesBySlug?: ReadonlyMap<string, readonly AdvisorySignalItem[]>;
  readonly feedSyncByKey?: ReadonlyMap<string, FeedSyncStateRow>;
  readonly vendorDnsBySlug?: ReadonlyMap<string, VendorDnsHealthEntry>;
  readonly networkIsps?: readonly IspGeoObservation[];
  readonly networkDns?: readonly Pick<NetworkDnsStateRow, "resolver_key" | "status">[];
  readonly asnProvinces?: ReadonlyMap<number, readonly ProvinceCode[]>;
  readonly vantage?: VantageHoldSummary | null;
}

export interface AccuracySnapshot {
  readonly accuracy_model: typeof ACCURACY_MODEL_VERSION;
  readonly assessmentsBySlug: ReadonlyMap<string, ServiceAssessment>;
  readonly confidenceSummary: ConfidenceSummaryCounts;
  readonly correlation: CorrelationSummary;
  readonly ca_access: CaAccessSummary;
}

function parseFailureClass(raw: unknown): FailureClass {
  return typeof raw === "string" && FAILURE_CLASS_SET.has(raw) ? (raw as FailureClass) : "none";
}

function parseProbePhase(raw: unknown, fallbackStatus: CanonicalStatus): ProbePhase {
  if (typeof raw === "string" && PROBE_PHASE_SET.has(raw)) {
    return raw as ProbePhase;
  }
  if (fallbackStatus === "major_outage" || fallbackStatus === "partial_outage") {
    return "outage";
  }
  if (fallbackStatus === "degraded") {
    return "suspect";
  }
  return "ok";
}

function parseColo(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const code = raw.trim().toUpperCase();
  return CF_COLO_RE.test(code) ? code : null;
}

function parseCdnCache(raw: unknown): CdnCacheState {
  if (raw === "HIT" || raw === "MISS" || raw === "STALE" || raw === "UPDATING") {
    return raw;
  }
  return null;
}

export function parseChecksJson(rawJson: string | null | undefined): ProbeCheckAttempt[] {
  if (!rawJson) return [];
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    if (!Array.isArray(parsed)) return [];
    const out: ProbeCheckAttempt[] = [];
    for (const item of parsed.slice(0, 3)) {
      if (typeof item !== "object" || item === null) continue;
      const obj = item as Record<string, unknown>;
      if (typeof obj.label !== "string" || typeof obj.ok !== "boolean") continue;
      const attemptNum = obj.attempt === 2 ? 2 : obj.attempt === 3 ? 3 : 1;
      const rawProto =
        typeof obj.proto === "object" && obj.proto !== null
          ? (obj.proto as Record<string, unknown>)
          : {};
      out.push({
        label: obj.label.slice(0, 80),
        ok: obj.ok,
        http_status: typeof obj.http_status === "number" && Number.isFinite(obj.http_status) ? Math.trunc(obj.http_status) : null,
        latency_ms: typeof obj.latency_ms === "number" && Number.isFinite(obj.latency_ms) ? Math.max(0, Math.round(obj.latency_ms)) : null,
        failure_class: parseFailureClass(obj.failure_class),
        attempt: attemptNum,
        proto: {
          hsts: typeof rawProto.hsts === "boolean" ? rawProto.hsts : null,
          h3: typeof rawProto.h3 === "boolean" ? rawProto.h3 : null,
          cdn_cache: parseCdnCache(rawProto.cdn_cache),
          date_skew_s:
            typeof rawProto.date_skew_s === "number" && Number.isFinite(rawProto.date_skew_s)
              ? Math.round(rawProto.date_skew_s)
              : null,
        },
      });
    }
    return out;
  } catch {
    return [];
  }
}

export function parseDnsCheckJson(rawJson: string | null | undefined): OnDemandDnsCheck | null {
  if (!rawJson) return null;
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    if (typeof parsed !== "object" || parsed === null) return null;
    const obj = parsed as Record<string, unknown>;
    if (typeof obj.host !== "string" || typeof obj.checked_at_ms !== "number") return null;
    const status =
      obj.status === "operational" ||
      obj.status === "degraded" ||
      obj.status === "major_outage" ||
      obj.status === "unknown"
        ? obj.status
        : "unknown";
    return {
      host: obj.host.slice(0, 128),
      rcode: typeof obj.rcode === "number" && Number.isFinite(obj.rcode) ? Math.trunc(obj.rcode) : null,
      dnssec_ad: typeof obj.dnssec_ad === "boolean" ? obj.dnssec_ad : null,
      answer_count:
        typeof obj.answer_count === "number" && Number.isFinite(obj.answer_count)
          ? Math.max(0, Math.trunc(obj.answer_count))
          : null,
      latency_ms:
        typeof obj.latency_ms === "number" && Number.isFinite(obj.latency_ms)
          ? Math.max(0, Math.round(obj.latency_ms))
          : null,
      checked_at_ms: Math.trunc(obj.checked_at_ms),
      status,
    };
  } catch {
    return null;
  }
}

/**
 * Orchestrates publish-time latency evaluation, correlation clustering,
 * multi-signal confidence scoring, suspected-cause attribution, and Canadian
 * access-side reachability across all catalog services in a single O(N) pass.
 */
export function buildAccuracySnapshot(input: AccuracySnapshotInput): AccuracySnapshot {
  const isps = input.networkIsps ?? [];
  const ispByAsn = new Map<number, IspGeoObservation>(isps.map((isp) => [isp.asn, isp]));

  // Identify any impaired Canadian DoH resolver for DNS correlation.
  const impairedResolver = (input.networkDns ?? []).find(
    (r) => r.status === "major_outage" || r.status === "degraded",
  );
  const impairedCaResolverKey = impairedResolver?.resolver_key ?? null;

  // Build peer counts per primary origin/edge ASN and cluster inputs.
  const peerTotalByAsn = new Map<number, number>();
  const peerImpairedByAsn = new Map<number, number>();
  const clusterInputs: ClusterServiceInput[] = [];

  for (const svc of input.services) {
    const row = input.states.get(svc.slug);
    const status: CanonicalStatus =
      svc.adapter === "official_link_only" ? "link_only" : (row?.status ?? "unknown");
    const activeAdvs = input.activeAdvisoriesBySlug?.get(svc.slug) ?? [];
    const hasActiveAdv = activeAdvs.some(
      (a) =>
        a.ca_impacted &&
        (a.impact === "degraded" || a.impact === "partial_outage" || a.impact === "major_outage"),
    );

    clusterInputs.push({
      slug: svc.slug,
      display_name: svc.display_name,
      status,
      hasActiveAdvisory: hasActiveAdv,
      asns: svc.asns,
      ca_cloud_regions: svc.ca_cloud_regions,
      region_filters: svc.region_filters,
    });

    const primary = getPrimaryOriginAsn(svc.asns);
    if (primary && svc.adapter !== "official_link_only") {
      peerTotalByAsn.set(primary.asn, (peerTotalByAsn.get(primary.asn) ?? 0) + 1);
      if (isServiceImpairedStatus(status)) {
        peerImpairedByAsn.set(primary.asn, (peerImpairedByAsn.get(primary.asn) ?? 0) + 1);
      }
    }
  }

  const clusters = detectCorrelationClusters(clusterInputs);
  const clustersBySlug = new Map<string, CorrelationCluster[]>();
  const impairedCloudRegions = new Set<string>();

  for (const cluster of clusters) {
    if (cluster.type === "cloud_region") {
      impairedCloudRegions.add(cluster.key);
    }
    for (const slug of cluster.members) {
      let list = clustersBySlug.get(slug);
      if (!list) {
        list = [];
        clustersBySlug.set(slug, list);
      }
      list.push(cluster);
    }
  }

  // Also mark cloud regions as impaired when the cloud provider itself is impaired.
  for (const svc of input.services) {
    const row = input.states.get(svc.slug);
    const status = row?.status ?? "unknown";
    if (!isServiceImpairedStatus(status)) continue;
    for (const key of resolveCloudRegionKeys(svc.ca_cloud_regions, svc.region_filters)) {
      const meta = CLOUD_REGION_BY_KEY.get(key);
      if (meta && meta.provider_slug === svc.slug) {
        impairedCloudRegions.add(key);
      }
    }
  }

  // First-pass access summary (to compute per-service ca_reachability and province service-at-risk counts).
  const initialCaAccess = computeCaAccessSummary(isps, {
    asnProvinces: input.asnProvinces,
    cloudRegionsImpaired: [...impairedCloudRegions],
  });

  const reachabilityBySlug = new Map<string, CaReachability>();
  const servicesAtRiskByProvince = new Map<ProvinceCode, number>();
  for (const code of PROVINCE_CODES) {
    servicesAtRiskByProvince.set(code, 0);
  }

  const hasNationalMajor = initialCaAccess.isps_impaired.some(
    (isp) => isp.tier === "national" && isp.status === "major_outage",
  );
  const impairedProvinceSet = new Set<ProvinceCode>(
    initialCaAccess.provinces
      .filter((p) => p.status === "degraded" || p.status === "partial_outage" || p.status === "major_outage")
      .map((p) => p.code),
  );

  for (const svc of input.services) {
    const svcCloudRegions = resolveCloudRegionKeys(svc.ca_cloud_regions, svc.region_filters);
    const reach = computeServiceCaReachability(
      initialCaAccess,
      svc.asns,
      ispByAsn,
      svcCloudRegions,
      impairedCloudRegions,
    );
    reachabilityBySlug.set(svc.slug, reach);

    if (reach === "impaired" || reach === "at_risk") {
      if (hasNationalMajor) {
        for (const code of PROVINCE_CODES) {
          if (impairedProvinceSet.has(code)) {
            servicesAtRiskByProvince.set(code, (servicesAtRiskByProvince.get(code) ?? 0) + 1);
          }
        }
      } else {
        const affectedProvs = new Set<ProvinceCode>();
        for (const rKey of svcCloudRegions) {
          if (impairedCloudRegions.has(rKey)) {
            const meta = CLOUD_REGION_BY_KEY.get(rKey);
            if (meta) {
              for (const p of meta.served_provinces) affectedProvs.add(p);
            }
          }
        }
        for (const asnInfo of svc.asns) {
          const isp = ispByAsn.get(asnInfo.asn);
          if (isp && (isp.status === "degraded" || isp.status === "partial_outage" || isp.status === "major_outage")) {
            for (const p of resolveIspProvinces(isp, input.asnProvinces)) {
              affectedProvs.add(p);
            }
          }
        }
        if (affectedProvs.size === 0) {
          for (const code of impairedProvinceSet) {
            affectedProvs.add(code);
          }
        }
        for (const code of affectedProvs) {
          servicesAtRiskByProvince.set(code, (servicesAtRiskByProvince.get(code) ?? 0) + 1);
        }
      }
    }
  }

  const caAccess = computeCaAccessSummary(isps, {
    asnProvinces: input.asnProvinces,
    cloudRegionsImpaired: [...impairedCloudRegions],
    servicesAtRiskByProvince,
  });

  const assessmentsBySlug = new Map<string, ServiceAssessment>();
  let highCount = 0;
  let mediumCount = 0;
  let lowCount = 0;

  for (const svc of input.services) {
    const isLinkOnly = svc.adapter === "official_link_only";
    const row = input.states.get(svc.slug);
    const probeStatus: CanonicalStatus = isLinkOnly ? "link_only" : (row?.status ?? "unknown");
    const probePhase = parseProbePhase(row?.probe_phase, probeStatus);
    const failureClass = parseFailureClass(row?.failure_class);
    const checks = parseChecksJson(row?.checks_json);
    const onDemandDns = parseDnsCheckJson(row?.dns_check_json);
    const rotationDns = input.vendorDnsBySlug?.get(svc.slug) ?? null;

    const latencyState: Partial<LatencyModelState> = {
      ewma_ln: row?.lat_ewma_ln ?? null,
      ewmv_ln: row?.lat_ewmv_ln ?? null,
      fast_ln: row?.lat_fast_ln ?? null,
      samples: row?.lat_samples ?? 0,
      anomaly_streak: row?.lat_anomaly_streak ?? 0,
    };
    const latency = evaluateLatencyState(latencyState, isLinkOnly ? null : (row?.last_latency_ms ?? null));

    const primaryAsn = getPrimaryOriginAsn(svc.asns);
    const primaryAsnNum = primaryAsn?.asn ?? null;
    const matchedIsp =
      (primaryAsnNum !== null ? ispByAsn.get(primaryAsnNum) : undefined) ??
      svc.asns.map((a) => ispByAsn.get(a.asn)).find((x): x is IspGeoObservation => x !== undefined) ??
      null;

    // Exclude self from peer counts so peers reflect other services on the same ASN.
    const rawPeersTotal = primaryAsnNum !== null ? (peerTotalByAsn.get(primaryAsnNum) ?? 0) : 0;
    const rawPeersImpaired = primaryAsnNum !== null ? (peerImpairedByAsn.get(primaryAsnNum) ?? 0) : 0;
    const selfCounted = !isLinkOnly && primaryAsnNum !== null ? 1 : 0;
    const selfImpaired = selfCounted === 1 && isServiceImpairedStatus(probeStatus) ? 1 : 0;
    const peersTotal = Math.max(0, rawPeersTotal - selfCounted);
    const peersImpaired = Math.max(0, rawPeersImpaired - selfImpaired);

    const memberClusters = clustersBySlug.get(svc.slug) ?? [];
    const activeAdvisories = input.activeAdvisoriesBySlug?.get(svc.slug) ?? [];
    const advSyncRow = input.feedSyncByKey?.get(`adv:${svc.slug}`) ?? null;

    const targetsTotal = checks.length > 0 ? checks.length : isLinkOnly ? 0 : 1;
    const targetsOk =
      checks.length > 0
        ? checks.filter((c) => c.ok).length
        : probeStatus === "operational"
          ? targetsTotal
          : 0;

    const confRes = evaluateServiceConfidence({
      nowMs: input.nowMs,
      probeStatus,
      probePhase,
      failureClass,
      consecutiveFailures: row?.consecutive_failures ?? 0,
      consecutiveSuccesses: row?.consecutive_successes ?? 0,
      probeAttempts: row?.probe_attempts ?? (checks.length > 0 ? checks.length : 1),
      targetsOk,
      targetsTotal,
      probeCheckedAtMs: isLinkOnly ? null : (row?.last_checked_at_ms ?? null),
      probeColo: parseColo(row?.last_colo),
      baselineWarm: latency.warm,
      rateLimited: failureClass === "rate_limited" || row?.last_http_status === 429,
      hasAdvisoryFeed: svc.has_advisory_feed,
      activeAdvisories,
      advisorySync: advSyncRow
        ? {
            last_synced_at_ms: advSyncRow.last_synced_at_ms,
            last_status: advSyncRow.last_status,
          }
        : null,
      onDemandDns,
      rotationDns,
      primaryAsn: matchedIsp?.asn ?? primaryAsnNum,
      ispStatus: matchedIsp?.status ?? null,
      ispUpdatedAtMs: matchedIsp?.updated_at_ms ?? null,
      peersImpaired,
      peersTotal,
      inCorrelationCluster: memberClusters.length > 0,
    });

    if (confRes.confidence.level === "high") highCount += 1;
    else if (confRes.confidence.level === "medium") mediumCount += 1;
    else lowCount += 1;

    const dnsSignal = confRes.confidence.signals[2];
    const suspectedCause = attributeSuspectedCause({
      slug: svc.slug,
      probeStatus,
      probePhase,
      failureClass,
      httpStatus: row?.last_http_status ?? null,
      vendorReported: confRes.vendorReported,
      dnsSignalState: dnsSignal.state,
      dnsHost: onDemandDns?.host ?? rotationDns?.host ?? null,
      impairedCaResolverKey,
      serviceAsns: svc.asns,
      ispByAsn,
      memberClusters,
    });

    assessmentsBySlug.set(svc.slug, {
      status: confRes.corroboratedStatus,
      confidence: confRes.confidence,
      probe: confRes.probe,
      advisory: confRes.advisory,
      dns: confRes.dns,
      network: confRes.network,
      latency,
      checks,
      suspected_cause: suspectedCause,
      ca_reachability: reachabilityBySlug.get(svc.slug) ?? "unknown",
    });
  }

  return {
    accuracy_model: ACCURACY_MODEL_VERSION,
    assessmentsBySlug,
    confidenceSummary: {
      high: highCount,
      medium: mediumCount,
      low: lowCount,
    },
    correlation: {
      clusters,
      vantage: input.vantage ?? null,
    },
    ca_access: caAccess,
  };
}

export interface FailureClassificationInput {
  readonly ok: boolean;
  readonly errorCode?: string | null;
  readonly httpStatus?: number | null;
  readonly reason?: string | null;
  readonly assertionFailed?: boolean;
}

const TIMEOUT_RE = /\btimeout\b|timed out|\babort(?:ed)?\b/i;
const DNS_ERR_RE = /\bdns\b|getaddrinfo|enotfound|nxdomain|servfail|name not resolved|error 1016/i;
const TLS_ERR_RE = /\btls\b|\bssl\b|certificate|handshake|x509/i;
const CONNECT_ERR_RE = /econnreset|econnrefused|reset|refused|socket|network|unreachable|fetch failed/i;

/**
 * Classifies a probe outcome into the canonical 12-class FailureClass taxonomy.
 */
export function classifyProbeFailure(input: FailureClassificationInput): FailureClass {
  if (input.ok) {
    return "none";
  }
  const code = (input.errorCode ?? "").toUpperCase();
  const status = typeof input.httpStatus === "number" && Number.isFinite(input.httpStatus) ? Math.trunc(input.httpStatus) : null;
  const reason = input.reason ?? "";

  if (code === "VANTAGE_HOLD") return "vantage_hold";
  if (code === "RATE_LIMITED" || status === 429) return "rate_limited";
  if (code === "RESPONSE_TOO_LARGE") return "too_large";
  if (
    code === "TOO_MANY_REDIRECTS" ||
    code === "INVALID_REDIRECT" ||
    code === "DISALLOWED_REDIRECT"
  ) {
    return "redirect";
  }
  if (input.assertionFailed || code === "ASSERTION") return "assertion";
  if (code === "TIMEOUT" || TIMEOUT_RE.test(reason)) return "timeout";
  if (status === 530 || DNS_ERR_RE.test(reason)) return "dns";
  if (status === 525 || status === 526 || TLS_ERR_RE.test(reason)) return "tls";
  if (status === 521 || status === 522 || status === 523) return "connect";
  if (status !== null && status >= 500 && status <= 599) return "http_5xx";
  if (status !== null && status >= 400 && status <= 499) return "http_4xx";
  if (code === "NETWORK_ERROR" || CONNECT_ERR_RE.test(reason)) return "connect";
  return "connect";
}

function parseCdnCacheHeader(raw: string | undefined): CdnCacheState {
  if (!raw) return null;
  const upper = raw.toUpperCase();
  if (upper.includes("UPDATING")) return "UPDATING";
  if (upper.includes("STALE")) return "STALE";
  if (upper.includes("HIT")) return "HIT";
  if (upper.includes("MISS")) return "MISS";
  return null;
}

/**
 * Extracts safe protocol/cache metadata (HSTS, HTTP/3 alt-svc, CDN cache state,
 * and Date header clock skew) from sanitized lowercase HTTP response headers.
 */
export function extractProbeProtoInfo(
  headers: Readonly<Record<string, string>> | null | undefined,
  nowMs: number,
): ProbeProtoInfo {
  if (!headers) {
    return { hsts: null, h3: null, cdn_cache: null, date_skew_s: null };
  }
  const hstsRaw = headers["strict-transport-security"];
  const hsts = typeof hstsRaw === "string" ? /max-age=\d+/i.test(hstsRaw) : false;

  const altSvcRaw = headers["alt-svc"];
  const h3 = typeof altSvcRaw === "string" ? /\bh3(?:-|\s*=)/i.test(altSvcRaw) : false;

  const cdnCache =
    parseCdnCacheHeader(headers["cf-cache-status"]) ?? parseCdnCacheHeader(headers["x-cache"]);

  let dateSkewS: number | null = null;
  const dateRaw = headers["date"];
  if (typeof dateRaw === "string" && dateRaw.trim().length > 0) {
    const parsedMs = Date.parse(dateRaw);
    if (Number.isFinite(parsedMs)) {
      dateSkewS = Math.round((parsedMs - nowMs) / 1000);
    }
  }

  return {
    hsts,
    h3,
    cdn_cache: cdnCache,
    date_skew_s: dateSkewS,
  };
}
