/**
 * Multi-signal corroboration and confidence scoring model for EyeEh.
 *
 * Combines 4 independent signal families:
 *   1. probe    (weight 3.0 if confirmed, 1.5 if unconfirmed)
 *   2. advisory (weight 2.0)
 *   3. dns      (weight 1.0)
 *   4. network  (weight 1.0)
 *
 * Pure zero-I/O module; Node 22+ native-TS-strippable syntax only.
 */

import type {
  CanonicalStatus,
  IncidentImpact,
  NetworkHealthStatus,
  VendorDnsHealthEntry,
} from "../types.ts";
import type {
  AdvisoryDetail,
  ConfidenceAssessment,
  ConfidenceLevel,
  ConfidenceSignal,
  DnsDetail,
  FailureClass,
  NetworkDetail,
  OnDemandDnsCheck,
  ProbeDetail,
  ProbePhase,
  SignalVerdict,
} from "./types.ts";

export const WEIGHT_PROBE_CONFIRMED = 3;
export const WEIGHT_PROBE_UNCONFIRMED = 1.5;
export const WEIGHT_ADVISORY = 2;
export const WEIGHT_DNS = 1;
export const WEIGHT_NETWORK = 1;

export const ADVISORY_FRESH_MAX_AGE_S = 1_800; // 30 minutes
export const DNS_FRESH_MAX_AGE_S = 10_800; // 3 hours

export const CONFIDENCE_HIGH_MIN = 80;
export const CONFIDENCE_MEDIUM_MIN = 55;
export const CONFIDENCE_CAP_PROBE_UNKNOWN = 40;
export const CONFIDENCE_CAP_PROBE_UNCONFIRMED = 75;
export const CONFIDENCE_CAP_UNCORROBORATED_IMPAIRED = 79;
export const CONFIDENCE_CAP_VENDOR_REPORTED_CONFLICT = 54;

const IMPACT_RANK: Readonly<Record<IncidentImpact, number>> = {
  operational: 0,
  unknown: 1,
  maintenance: 2,
  degraded: 3,
  partial_outage: 4,
  major_outage: 5,
};

export interface AdvisorySignalItem {
  readonly impact: IncidentImpact;
  readonly ca_impacted: boolean;
  readonly updated_at_ms: number;
}

export interface AdvisorySyncInfo {
  readonly last_synced_at_ms: number;
  readonly last_status: number | null;
}

export interface ConfidenceEvaluationInput {
  readonly nowMs: number;
  readonly probeStatus: CanonicalStatus;
  readonly probePhase?: ProbePhase;
  readonly failureClass?: FailureClass;
  readonly consecutiveFailures?: number;
  readonly consecutiveSuccesses?: number;
  readonly probeAttempts?: number;
  readonly targetsOk?: number;
  readonly targetsTotal?: number;
  readonly probeCheckedAtMs?: number | null;
  readonly probeColo?: string | null;
  readonly baselineWarm?: boolean;
  readonly rateLimited?: boolean;
  readonly hasAdvisoryFeed: boolean;
  readonly activeAdvisories: readonly AdvisorySignalItem[];
  readonly advisorySync?: AdvisorySyncInfo | null;
  readonly onDemandDns?: OnDemandDnsCheck | null;
  readonly rotationDns?: VendorDnsHealthEntry | null;
  readonly primaryAsn?: number | null;
  readonly ispStatus?: NetworkHealthStatus | null;
  readonly ispUpdatedAtMs?: number | null;
  readonly peersImpaired?: number;
  readonly peersTotal?: number;
  readonly inCorrelationCluster?: boolean;
}

export interface ConfidenceEvaluationResult {
  readonly confidence: ConfidenceAssessment;
  readonly corroboratedStatus: CanonicalStatus;
  readonly vendorReported: boolean;
  readonly probe: ProbeDetail;
  readonly advisory: AdvisoryDetail;
  readonly dns: DnsDetail;
  readonly network: NetworkDetail;
}

function toAgeSeconds(nowMs: number, tsMs: number | null | undefined): number | null {
  if (typeof tsMs !== "number" || !Number.isFinite(tsMs) || tsMs <= 0) {
    return null;
  }
  return Math.max(0, Math.round((nowMs - tsMs) / 1000));
}

function isImpairedImpact(impact: IncidentImpact): boolean {
  return impact === "degraded" || impact === "partial_outage" || impact === "major_outage";
}

function evaluateProbeSignal(input: ConfidenceEvaluationInput): {
  signal: ConfidenceSignal;
  detail: ProbeDetail;
} {
  const phase: ProbePhase = input.probePhase ?? (input.probeStatus === "operational" ? "ok" : "suspect");
  const failureClass: FailureClass = input.failureClass ?? "none";
  const consecutiveFailures = Math.max(0, Math.trunc(input.consecutiveFailures ?? 0));
  const consecutiveSuccesses = Math.max(0, Math.trunc(input.consecutiveSuccesses ?? 0));
  const attempts = Math.max(0, Math.trunc(input.probeAttempts ?? 1));
  const ageS = toAgeSeconds(input.nowMs, input.probeCheckedAtMs);

  let state: SignalVerdict;
  if (
    input.probeStatus === "unknown" ||
    input.probeStatus === "link_only" ||
    phase === "held" ||
    failureClass === "vantage_hold" ||
    failureClass === "rate_limited" ||
    input.rateLimited === true
  ) {
    state = "unknown";
  } else if (input.probeStatus === "operational" || input.probeStatus === "maintenance") {
    state = "ok";
  } else {
    state = "impaired";
  }

  let confirmed = false;
  if (state === "impaired") {
    confirmed = consecutiveFailures >= 2 || attempts >= 2 || phase === "outage";
  } else if (state === "ok") {
    confirmed = consecutiveSuccesses >= 2 && input.baselineWarm === true;
  }

  const weight = confirmed ? WEIGHT_PROBE_CONFIRMED : WEIGHT_PROBE_UNCONFIRMED;
  const targetsTotal = Math.max(0, Math.trunc(input.targetsTotal ?? 1));
  const targetsOk = Math.max(
    0,
    Math.min(targetsTotal, Math.trunc(input.targetsOk ?? (state === "ok" ? targetsTotal : 0))),
  );

  return {
    signal: {
      family: "probe",
      state,
      age_s: ageS,
      weight,
      agrees: null,
    },
    detail: {
      phase,
      confirmed,
      failure_class: failureClass,
      attempts,
      targets_ok: targetsOk,
      targets_total: targetsTotal,
      colo: input.probeColo ?? null,
    },
  };
}

function evaluateAdvisorySignal(input: ConfidenceEvaluationInput): {
  signal: ConfidenceSignal;
  detail: AdvisoryDetail;
} {
  const relevantImpaired = input.activeAdvisories.filter(
    (adv) => adv.ca_impacted && isImpairedImpact(adv.impact),
  );
  const syncAgeS = toAgeSeconds(input.nowMs, input.advisorySync?.last_synced_at_ms);

  if (relevantImpaired.length > 0) {
    let maxImpact: IncidentImpact = relevantImpaired[0].impact;
    let latestUpdatedMs = relevantImpaired[0].updated_at_ms;
    for (const adv of relevantImpaired) {
      if (IMPACT_RANK[adv.impact] > IMPACT_RANK[maxImpact]) {
        maxImpact = adv.impact;
      }
      if (adv.updated_at_ms > latestUpdatedMs) {
        latestUpdatedMs = adv.updated_at_ms;
      }
    }
    const advAgeS = toAgeSeconds(input.nowMs, latestUpdatedMs) ?? syncAgeS;
    return {
      signal: {
        family: "advisory",
        state: "impaired",
        age_s: advAgeS,
        weight: WEIGHT_ADVISORY,
        agrees: null,
      },
      detail: {
        active: relevantImpaired.length,
        max_impact: maxImpact,
        feed_age_s: syncAgeS,
      },
    };
  }

  if (
    input.hasAdvisoryFeed &&
    syncAgeS !== null &&
    syncAgeS <= ADVISORY_FRESH_MAX_AGE_S &&
    (input.advisorySync?.last_status === 200 || input.advisorySync?.last_status === 304)
  ) {
    return {
      signal: {
        family: "advisory",
        state: "ok",
        age_s: syncAgeS,
        weight: WEIGHT_ADVISORY,
        agrees: null,
      },
      detail: {
        active: 0,
        max_impact: null,
        feed_age_s: syncAgeS,
      },
    };
  }

  return {
    signal: {
      family: "advisory",
      state: "unknown",
      age_s: syncAgeS,
      weight: WEIGHT_ADVISORY,
      agrees: null,
    },
    detail: {
      active: 0,
      max_impact: null,
      feed_age_s: syncAgeS,
    },
  };
}

function evaluateDnsSignal(input: ConfidenceEvaluationInput): {
  signal: ConfidenceSignal;
  detail: DnsDetail;
} {
  const onDemand = input.onDemandDns ?? null;
  const rotation = input.rotationDns ?? null;

  let source: "on_demand" | "rotation" | null = null;
  let rcode: number | null = null;
  let dnssecAd: boolean | null = null;
  let answerCount: number | null = null;
  let status: "operational" | "degraded" | "major_outage" | "unknown" = "unknown";
  let checkedAtMs: number | null = null;

  if (onDemand && (!rotation || onDemand.checked_at_ms >= rotation.checked_at_ms)) {
    source = "on_demand";
    rcode = onDemand.rcode;
    dnssecAd = onDemand.dnssec_ad;
    answerCount = onDemand.answer_count;
    status = onDemand.status;
    checkedAtMs = onDemand.checked_at_ms;
  } else if (rotation) {
    source = "rotation";
    rcode = rotation.dns_status;
    dnssecAd = rotation.dnssec_ad;
    answerCount = rotation.answer_count;
    status = rotation.status;
    checkedAtMs = rotation.checked_at_ms;
  }

  const ageS = toAgeSeconds(input.nowMs, checkedAtMs);
  let state: SignalVerdict = "unknown";

  if (source !== null && ageS !== null && ageS <= DNS_FRESH_MAX_AGE_S) {
    if (rcode === 2 || rcode === 3 || status === "major_outage") {
      state = "impaired";
    } else if (rcode === 0 && (answerCount ?? 0) > 0) {
      // DNSSEC AD is reported in DnsDetail for transparency, never drives verdict.
      state = "ok";
    }
  }

  return {
    signal: {
      family: "dns",
      state,
      age_s: ageS,
      weight: WEIGHT_DNS,
      agrees: null,
    },
    detail: {
      rcode,
      dnssec_ad: dnssecAd,
      age_s: ageS,
      source,
    },
  };
}

function evaluateNetworkSignal(input: ConfidenceEvaluationInput): {
  signal: ConfidenceSignal;
  detail: NetworkDetail;
} {
  const asn = input.primaryAsn ?? null;
  const ispStatus = input.ispStatus ?? null;
  const peersImpaired = Math.max(0, Math.trunc(input.peersImpaired ?? 0));
  const peersTotal = Math.max(0, Math.trunc(input.peersTotal ?? 0));
  const ageS = toAgeSeconds(input.nowMs, input.ispUpdatedAtMs);

  let state: SignalVerdict = "unknown";
  if (ispStatus === "partial_outage" || ispStatus === "major_outage" || peersImpaired >= 2) {
    state = "impaired";
  } else if (
    (ispStatus === "operational" && peersImpaired === 0) ||
    (ispStatus === null && peersTotal >= 1 && peersImpaired === 0)
  ) {
    state = "ok";
  }

  return {
    signal: {
      family: "network",
      state,
      age_s: ageS,
      weight: WEIGHT_NETWORK,
      agrees: null,
    },
    detail: {
      asn,
      isp_status: ispStatus,
      peers_impaired: peersImpaired,
      peers_total: peersTotal,
    },
  };
}

export function classifyConfidenceLevel(score: number): ConfidenceLevel {
  if (score >= CONFIDENCE_HIGH_MIN) {
    return "high";
  }
  if (score >= CONFIDENCE_MEDIUM_MIN) {
    return "medium";
  }
  return "low";
}

/**
 * Computes the 4-signal confidence breakdown, numeric score (0..100), level,
 * independent corroboration counts (0..3), and corroborated status for one service.
 */
export function evaluateServiceConfidence(
  input: ConfidenceEvaluationInput,
): ConfidenceEvaluationResult {
  const probeRes = evaluateProbeSignal(input);
  const advRes = evaluateAdvisorySignal(input);
  const dnsRes = evaluateDnsSignal(input);
  const netRes = evaluateNetworkSignal(input);

  const probeState = probeRes.signal.state;
  const wp = probeRes.signal.weight;

  let support = 0;
  let conflict = 0;
  let missing = 0;
  let independent = 0;
  let ofCount = 0;

  const evalSecondary = (raw: ConfidenceSignal): ConfidenceSignal => {
    if (raw.state === "unknown") {
      missing += raw.weight;
      return { ...raw, agrees: null };
    }
    ofCount += 1;
    if (probeState === "unknown") {
      missing += raw.weight;
      return { ...raw, agrees: null };
    }
    if (raw.state === probeState) {
      support += raw.weight;
      independent += 1;
      return { ...raw, agrees: true };
    }
    conflict += raw.weight;
    return { ...raw, agrees: false };
  };

  const advSig = evalSecondary(advRes.signal);
  const dnsSig = evalSecondary(dnsRes.signal);
  const netSig = evalSecondary(netRes.signal);

  const denom = wp + support + conflict + 0.5 * missing;
  let score = denom > 0 ? Math.round((100 * (wp + support)) / denom) : 0;
  score = Math.max(0, Math.min(100, score));

  // Cap 1: Unknown/unverified/held probe cannot exceed 40 ("low").
  if (probeState === "unknown") {
    score = Math.min(score, CONFIDENCE_CAP_PROBE_UNKNOWN);
  } else if (!probeRes.detail.confirmed) {
    // Cap 2: Unconfirmed probe cannot exceed 75 ("medium").
    score = Math.min(score, CONFIDENCE_CAP_PROBE_UNCONFIRMED);
  }

  // Hard rule A: impaired + high requires confirmed probe AND (support >= 1 OR cluster hit OR deterministic failure x2).
  const deterministicFailure =
    (probeRes.detail.failure_class === "assertion" || probeRes.detail.failure_class === "http_5xx") &&
    probeRes.detail.attempts >= 2;
  if (
    probeState === "impaired" &&
    !(
      probeRes.detail.confirmed &&
      (support >= 1 || input.inCorrelationCluster === true || deterministicFailure)
    )
  ) {
    score = Math.min(score, CONFIDENCE_CAP_UNCORROBORATED_IMPAIRED);
  }

  // Hard rule B: operational probe contradicted by an impaired vendor advisory forces "low".
  if (probeState === "ok" && advSig.state === "impaired") {
    score = Math.min(score, CONFIDENCE_CAP_VENDOR_REPORTED_CONFLICT);
  }

  const level = classifyConfidenceLevel(score);

  // Corroborated status preserves probeStatus except when a CA-impacting partial/major vendor advisory is active while probe looks ok.
  const vendorReported =
    input.probeStatus === "operational" &&
    advSig.state === "impaired" &&
    (advRes.detail.max_impact === "partial_outage" || advRes.detail.max_impact === "major_outage");
  const corroboratedStatus: CanonicalStatus = vendorReported ? "degraded" : input.probeStatus;

  return {
    confidence: {
      level,
      score,
      signals: [probeRes.signal, advSig, dnsSig, netSig],
      independent,
      of: ofCount,
    },
    corroboratedStatus,
    vendorReported,
    probe: probeRes.detail,
    advisory: advRes.detail,
    dns: dnsRes.detail,
    network: netRes.detail,
  };
}
