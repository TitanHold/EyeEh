import { describe, it } from "node:test";
import assert from "node:assert/strict";

import {
  CANADIAN_PROVINCES,
  CF_COLO_PROVINCE,
  CLOUD_REGION_PROVINCE,
  PROVINCE_CODES,
  aggregateProvinceImpacts,
  isProvinceCode,
  resolveCloudRegionKeys,
} from "../../src/geo-ca.ts";
import type { IspGeoObservation, ProvinceCode } from "../../src/geo-ca.ts";
import {
  LATENCY_ANOMALY_SHADOW_MODE,
  LATENCY_RELEARN_STREAK,
  LATENCY_WARM_SAMPLES,
  createInitialLatencyState,
  evaluateLatencyState,
  extractCfRayColo,
  selectTickColo,
  updateLatencyModel,
} from "../../src/accuracy/latency-model.ts";
import {
  ADVISORY_FRESH_MAX_AGE_S,
  DNS_FRESH_MAX_AGE_S,
  evaluateServiceConfidence,
} from "../../src/accuracy/confidence.ts";
import {
  SUBREQUEST_SOFT_CAP,
  attributeSuspectedCause,
  buildAccuracySnapshot,
  classifyProbeFailure,
  computeCaAccessSummary,
  computeExtraSubrequestBudget,
  createSubrequestBudget,
  detectAndApplyVantageHold,
  detectCorrelationClusters,
  extractProbeProtoInfo,
  parseChecksJson,
  parseDnsCheckJson,
} from "../../src/accuracy/correlation.ts";
import type { EnrichedServiceStateRow, SnapshotServiceInput } from "../../src/accuracy/correlation.ts";
import { ACCURACY_MODEL_VERSION, FAILURE_CLASSES } from "../../src/accuracy/types.ts";
import type { LatencyModelState } from "../../src/accuracy/types.ts";

const NOW_MS = Date.parse("2026-12-22T18:00:00.000Z");

function makeStateRow(
  slug: string,
  overrides: Partial<EnrichedServiceStateRow> = {},
): EnrichedServiceStateRow {
  return {
    slug,
    shard: 0,
    status: "operational",
    status_detail: "Direct probe OK",
    region_summary_json: "{}",
    etag: null,
    last_modified: null,
    content_sha256: null,
    last_checked_at_ms: NOW_MS - 60_000,
    last_changed_at_ms: NOW_MS - 3_600_000,
    consecutive_failures: 0,
    backoff_until_ms: 0,
    last_latency_ms: 120,
    last_http_status: 200,
    probe_phase: "ok",
    failure_class: "none",
    consecutive_successes: 5,
    first_failure_at_ms: null,
    recovery_started_at_ms: null,
    vantage_holds: 0,
    probe_attempts: 1,
    last_colo: "YYZ",
    checks_json: "[]",
    dns_check_json: null,
    lat_ewma_ln: Math.log(120),
    lat_ewmv_ln: 0.0225,
    lat_fast_ln: Math.log(120),
    lat_samples: 30,
    lat_anomaly_streak: 0,
    ...overrides,
  };
}

describe("src/geo-ca.ts (13 Canadian provinces/territories & aggregation)", () => {
  it("defines all 13 canonical provinces/territories, cloud regions, and CF PoPs", () => {
    assert.equal(PROVINCE_CODES.length, 13);
    assert.equal(CANADIAN_PROVINCES.length, 13);
    assert.equal(isProvinceCode("ON"), true);
    assert.equal(isProvinceCode("YT"), true);
    assert.equal(isProvinceCode("NU"), true);
    assert.equal(isProvinceCode("YK"), false);
    assert.equal(CLOUD_REGION_PROVINCE["aws:ca-central-1"], "QC");
    assert.equal(CLOUD_REGION_PROVINCE["aws:ca-west-1"], "AB");
    assert.equal(CLOUD_REGION_PROVINCE["azure:canadacentral"], "ON");
    assert.equal(CF_COLO_PROVINCE.YXE, "SK");
    assert.equal(CF_COLO_PROVINCE.YYZ, "ON");

    assert.deepEqual(resolveCloudRegionKeys(undefined, ["ca-central-1", "ca-west-1"]), [
      "aws:ca-central-1",
      "aws:ca-west-1",
    ]);
    assert.deepEqual(resolveCloudRegionKeys(undefined, ["Canada Central", "Canada East"]), [
      "azure:canadacentral",
      "azure:canadaeast",
    ]);
  });

  it("never marks a province operational when isps_measured === 0 (returns no_data)", () => {
    const unknownOnly: IspGeoObservation[] = [
      { asn: 812, name: "Rogers", tier: "national", status: "unknown", provinces: ["ON", "NB"] },
    ];
    const impacts = aggregateProvinceImpacts(unknownOnly);
    assert.equal(impacts.length, 13);
    for (const p of impacts) {
      assert.equal(p.status, "no_data");
      assert.equal(p.isps_measured, 0);
      assert.equal(p.isps_impaired, 0);
    }
    const on = impacts.find((p) => p.code === "ON");
    assert.equal(on?.isps_total, 1);
    assert.equal(on?.status, "no_data");
  });

  it("aggregates tier-weighted ISP health and asnProvinces fallback deterministically", () => {
    const asnProvinces = new Map<number, readonly ProvinceCode[]>([
      [812, ["ON", "NB", "NS"]],
      [577, ["ON", "QC", "NB"]],
      [5645, ["ON"]],
      [6058, ["YT", "NT", "NU"]],
    ]);
    const isps: IspGeoObservation[] = [
      { asn: 812, name: "Rogers", tier: "national", status: "major_outage" },
      { asn: 577, name: "Bell", tier: "national", status: "operational" },
      { asn: 5645, name: "TekSavvy", tier: "independent", status: "operational" },
      { asn: 6058, name: "Northwestel", tier: "regional", status: "degraded" },
    ];
    const impacts = aggregateProvinceImpacts(isps, {
      asnProvinces,
      cloudRegionsImpaired: ["aws:ca-central-1"],
      servicesAtRiskByProvince: new Map<ProvinceCode, number>([["ON", 12]]),
    });

    const on = impacts.find((p) => p.code === "ON")!;
    assert.equal(on.status, "major_outage");
    assert.equal(on.isps_total, 3);
    assert.equal(on.isps_measured, 3);
    assert.equal(on.isps_impaired, 1);
    assert.deepEqual(on.impaired_asns, [812]);
    assert.equal(on.services_at_risk, 12);
    assert.deepEqual(on.cloud_regions_impaired, ["aws:ca-central-1"]);

    const qc = impacts.find((p) => p.code === "QC")!;
    assert.equal(qc.status, "operational");
    assert.deepEqual(qc.cloud_regions_impaired, ["aws:ca-central-1"]);

    const yt = impacts.find((p) => p.code === "YT")!;
    assert.equal(yt.status, "degraded");
    assert.deepEqual(yt.impaired_asns, [6058]);

    const sk = impacts.find((p) => p.code === "SK")!;
    assert.equal(sk.status, "no_data");
  });

  it("keeps single independent major_outage at partial_outage when national ISPs are healthy", () => {
    const isps: IspGeoObservation[] = [
      { asn: 577, name: "Bell", tier: "national", status: "operational", provinces: ["ON"] },
      { asn: 812, name: "Rogers", tier: "national", status: "operational", provinces: ["ON"] },
      { asn: 5645, name: "TekSavvy", tier: "independent", status: "major_outage", provinces: ["ON"] },
    ];
    const on = aggregateProvinceImpacts(isps).find((p) => p.code === "ON")!;
    assert.equal(on.status, "partial_outage");
    assert.deepEqual(on.impaired_asns, [5645]);
  });
});

describe("src/accuracy/latency-model.ts (log-space EWMA & anomaly detection)", () => {
  it("handles cold start safely and does not seed baseline from failed probes", () => {
    assert.equal(LATENCY_ANOMALY_SHADOW_MODE, true);
    const failedFirst = updateLatencyModel(createInitialLatencyState(), {
      latencyMs: 4000,
      probeOk: false,
      hardThresholdMs: 2500,
    });
    assert.equal(failedFirst.nextState.samples, 0);
    assert.equal(failedFirst.nextState.ewma_ln, null);
    assert.equal(failedFirst.evaluation.warm, false);
    assert.equal(failedFirst.hardThresholdExceeded, true);

    const seeded = updateLatencyModel(failedFirst.nextState, {
      latencyMs: 120,
      probeOk: true,
    });
    assert.equal(seeded.nextState.samples, 1);
    assert.equal(seeded.evaluation.baseline_ms, 120);
    assert.equal(seeded.evaluation.warm, false);
    assert.equal(seeded.evaluation.anomalous, false);
    assert.ok(seeded.evaluation.p95_ms !== null && seeded.evaluation.p95_ms > 120);
  });

  it("converges over warmup, freezes baseline during sustained anomalies, and respects shadow mode", () => {
    let state: LatencyModelState = createInitialLatencyState();
    for (let i = 0; i < LATENCY_WARM_SAMPLES + 5; i += 1) {
      const res = updateLatencyModel(state, { latencyMs: 100, probeOk: true });
      state = res.nextState;
    }
    const warmEval = evaluateLatencyState(state, 100);
    assert.equal(warmEval.warm, true);
    assert.equal(warmEval.baseline_ms, 100);
    assert.equal(warmEval.anomalous, false);

    const ewmaBeforeSpike = state.ewma_ln!;
    const ewmvBeforeSpike = state.ewmv_ln!;

    // Single severe jitter (1500ms) followed by normal (100ms) must not fire sustainedAnomaly.
    const spike1 = updateLatencyModel(state, { latencyMs: 1500, probeOk: true });
    assert.equal(spike1.sustainedAnomaly, false);
    assert.equal(spike1.evaluation.anomalous, false);

    // Now sustain high latency (1500ms) for 3 samples under shadow mode.
    const spike2 = updateLatencyModel(spike1.nextState, { latencyMs: 1500, probeOk: true });
    const spike3 = updateLatencyModel(spike2.nextState, { latencyMs: 1500, probeOk: true });
    assert.equal(spike3.sustainedAnomaly, true);
    assert.equal(spike3.evaluation.anomalous, true);
    assert.equal(spike3.hardThresholdExceeded, false);
    // Shadow mode keeps shouldDegradeStatus false below fixed hardThresholdMs.
    assert.equal(spike3.shouldDegradeStatus, false);
    // Baseline stays frozen once anomalous.
    assert.equal(spike3.nextState.ewma_ln, spike2.nextState.ewma_ln);
    assert.equal(spike3.nextState.ewmv_ln, spike2.nextState.ewmv_ln);
    assert.ok(Math.abs(spike3.nextState.ewma_ln! - ewmaBeforeSpike) < 0.05);
    assert.ok(Math.abs(spike3.nextState.ewmv_ln! - ewmvBeforeSpike) < 0.05);

    // With shadowMode disabled, sustained anomaly drives status degradation.
    const activeMode = updateLatencyModel(spike2.nextState, {
      latencyMs: 1500,
      probeOk: true,
      shadowMode: false,
    });
    assert.equal(activeMode.sustainedAnomaly, true);
    assert.equal(activeMode.shouldDegradeStatus, true);
  });

  it("widens z-threshold from 3.0 to 4.0 when Cloudflare colo changes", () => {
    // Baseline: 100ms, sigma = 0.28; next sample 290ms yields z ~ 3.48 (between 3.0 and 4.0) and delta >= 150ms.
    const sigma = 0.28;
    const tunedState: LatencyModelState = {
      ewma_ln: Math.log(100),
      ewmv_ln: sigma * sigma,
      fast_ln: Math.log(255),
      samples: 40,
      anomaly_streak: 1,
    };
    const sameColo = updateLatencyModel(tunedState, {
      latencyMs: 290,
      probeOk: true,
      coloChanged: false,
    });
    const changedColo = updateLatencyModel(tunedState, {
      latencyMs: 290,
      probeOk: true,
      coloChanged: true,
    });

    assert.equal(sameColo.sampleAnomalous, true);
    assert.equal(sameColo.sustainedAnomaly, true);
    assert.equal(changedColo.sampleAnomalous, false);
    assert.equal(changedColo.sustainedAnomaly, false);
  });

  it("re-learns baseline after 240 consecutive non-outage anomalies, but stays frozen during outages", () => {
    const preRelearn: LatencyModelState = {
      ewma_ln: Math.log(100),
      ewmv_ln: 0.0225,
      fast_ln: Math.log(500),
      samples: 50,
      anomaly_streak: LATENCY_RELEARN_STREAK - 1,
    };

    const duringOutage = updateLatencyModel(preRelearn, {
      latencyMs: 500,
      probeOk: true,
      isOutage: true,
    });
    assert.equal(duringOutage.relearned, false);
    assert.equal(duringOutage.nextState.ewma_ln, preRelearn.ewma_ln);
    assert.equal(duringOutage.nextState.anomaly_streak, LATENCY_RELEARN_STREAK);

    const nonOutage = updateLatencyModel(preRelearn, {
      latencyMs: 500,
      probeOk: true,
      isOutage: false,
    });
    assert.equal(nonOutage.relearned, true);
    assert.equal(nonOutage.nextState.anomaly_streak, 0);
    assert.equal(nonOutage.evaluation.baseline_ms, 500);
    assert.equal(nonOutage.evaluation.anomalous, false);
  });

  it("extracts valid 3-letter cf-ray colos and computes deterministic tick mode", () => {
    assert.equal(extractCfRayColo("8f9a1234abcd5678-YYZ"), "YYZ");
    assert.equal(extractCfRayColo("8f9a1234abcd5678-yul"), "YUL");
    assert.equal(extractCfRayColo("invalid"), null);
    assert.equal(extractCfRayColo(null), null);

    assert.equal(selectTickColo(["YUL", "YYZ", "YYZ", "YVR"]), "YYZ");
    // Tie broken alphabetically; non-3-letter strings ignored.
    assert.equal(selectTickColo(["YYZ", "YUL", "invalid-colo", "123", null]), "YUL");
    assert.equal(selectTickColo([null, "12"]), null);
  });
});

describe("src/accuracy/confidence.ts (4-signal corroboration model)", () => {
  it("scores high (100, 3/3) when confirmed warm probe agrees with advisory, DNS, and network", () => {
    const res = evaluateServiceConfidence({
      nowMs: NOW_MS,
      probeStatus: "operational",
      probePhase: "ok",
      consecutiveSuccesses: 4,
      baselineWarm: true,
      probeCheckedAtMs: NOW_MS - 30_000,
      hasAdvisoryFeed: true,
      activeAdvisories: [],
      advisorySync: { last_synced_at_ms: NOW_MS - 120_000, last_status: 200 },
      rotationDns: {
        slug: "github",
        host: "api.github.com",
        resolver: "cf_1111",
        status: "operational",
        dns_status: 0,
        dnssec_ad: false,
        answer_count: 2,
        ttl_min: 60,
        latency_ms: 25,
        checked_at_ms: NOW_MS - 600_000,
      },
      primaryAsn: 36459,
      peersTotal: 3,
      peersImpaired: 0,
    });

    assert.equal(res.confidence.score, 100);
    assert.equal(res.confidence.level, "high");
    assert.equal(res.confidence.independent, 3);
    assert.equal(res.confidence.of, 3);
    assert.equal(res.corroboratedStatus, "operational");
    assert.equal(res.vendorReported, false);
    assert.equal(res.confidence.signals[0].family, "probe");
    assert.equal(res.confidence.signals[0].agrees, null);
    assert.equal(res.confidence.signals[1].agrees, true);
    assert.equal(res.confidence.signals[2].agrees, true);
    assert.equal(res.confidence.signals[3].agrees, true);
  });

  it("enforces probe-unknown cap (<= 40) and unconfirmed-probe cap (<= 75)", () => {
    const unknownProbe = evaluateServiceConfidence({
      nowMs: NOW_MS,
      probeStatus: "unknown",
      hasAdvisoryFeed: true,
      activeAdvisories: [],
      advisorySync: { last_synced_at_ms: NOW_MS - 60_000, last_status: 200 },
    });
    assert.ok(unknownProbe.confidence.score <= 40);
    assert.equal(unknownProbe.confidence.level, "low");
    assert.equal(unknownProbe.confidence.independent, 0);

    const coldStart = evaluateServiceConfidence({
      nowMs: NOW_MS,
      probeStatus: "operational",
      probePhase: "ok",
      consecutiveSuccesses: 1,
      baselineWarm: false,
      hasAdvisoryFeed: true,
      activeAdvisories: [],
      advisorySync: { last_synced_at_ms: NOW_MS - 60_000, last_status: 200 },
      onDemandDns: {
        host: "api.example.ca",
        rcode: 0,
        dnssec_ad: true,
        answer_count: 2,
        latency_ms: 18,
        checked_at_ms: NOW_MS - 30_000,
        status: "operational",
      },
      primaryAsn: 16509,
      peersTotal: 4,
      peersImpaired: 0,
    });
    assert.equal(coldStart.probe.confirmed, false);
    assert.equal(coldStart.confidence.score, 75);
    assert.equal(coldStart.confidence.level, "medium");
  });

  it("forces low confidence and corroborated degraded status on vendor-reported outage conflict", () => {
    const res = evaluateServiceConfidence({
      nowMs: NOW_MS,
      probeStatus: "operational",
      probePhase: "ok",
      consecutiveSuccesses: 10,
      baselineWarm: true,
      hasAdvisoryFeed: true,
      activeAdvisories: [
        { impact: "major_outage", ca_impacted: true, updated_at_ms: NOW_MS - 60_000 },
      ],
      advisorySync: { last_synced_at_ms: NOW_MS - 60_000, last_status: 200 },
      primaryAsn: 16509,
      peersTotal: 4,
      peersImpaired: 0,
    });
    assert.ok(res.confidence.score <= 54);
    assert.equal(res.confidence.level, "low");
    assert.equal(res.vendorReported, true);
    assert.equal(res.corroboratedStatus, "degraded");
    assert.equal(res.confidence.signals[1].state, "impaired");
    assert.equal(res.confidence.signals[1].agrees, false);
  });

  it("enforces impaired+high hard rule and respects DNS/advisory staleness cutoffs", () => {
    // Confirmed timeout without corroboration, cluster, or deterministic 5xx/assertion cannot exceed 79.
    const uncorroborated = evaluateServiceConfidence({
      nowMs: NOW_MS,
      probeStatus: "major_outage",
      probePhase: "outage",
      failureClass: "timeout",
      consecutiveFailures: 3,
      probeAttempts: 2,
      hasAdvisoryFeed: true,
      activeAdvisories: [],
      // Stale advisory (> 30m) and stale DNS (> 3h) must evaluate as unknown.
      advisorySync: { last_synced_at_ms: NOW_MS - (ADVISORY_FRESH_MAX_AGE_S + 120) * 1000, last_status: 200 },
      rotationDns: {
        slug: "svc",
        host: "api.svc.ca",
        resolver: "cf_1111",
        status: "operational",
        dns_status: 0,
        dnssec_ad: true,
        answer_count: 1,
        ttl_min: 60,
        latency_ms: 20,
        checked_at_ms: NOW_MS - (DNS_FRESH_MAX_AGE_S + 600) * 1000,
      },
    });
    assert.equal(uncorroborated.confidence.signals[1].state, "unknown");
    assert.equal(uncorroborated.confidence.signals[2].state, "unknown");
    assert.ok(uncorroborated.confidence.score <= 79);
    assert.equal(uncorroborated.confidence.level, "medium");

    // Confirmed outage corroborated by impaired advisory + impaired on-demand DNS reaches high.
    const corroborated = evaluateServiceConfidence({
      nowMs: NOW_MS,
      probeStatus: "major_outage",
      probePhase: "outage",
      failureClass: "dns",
      consecutiveFailures: 2,
      probeAttempts: 2,
      hasAdvisoryFeed: true,
      activeAdvisories: [
        { impact: "major_outage", ca_impacted: true, updated_at_ms: NOW_MS - 30_000 },
      ],
      onDemandDns: {
        host: "api.svc.ca",
        rcode: 2,
        dnssec_ad: false,
        answer_count: 0,
        latency_ms: 40,
        checked_at_ms: NOW_MS - 10_000,
        status: "major_outage",
      },
    });
    assert.equal(corroborated.dns.source, "on_demand");
    assert.equal(corroborated.confidence.level, "high");
    assert.equal(corroborated.confidence.independent, 2);
    assert.equal(corroborated.confidence.of, 2);
  });
});

describe("src/accuracy/correlation.ts (budget, vantage hold, clustering, CA access)", () => {
  it("keeps worst-case subrequests <= 40 across every cron minute (0..58) and shard (0..2)", () => {
    const shardProfile = [
      { probeTargets: 11, iodaFallback: 1, advisoryFeeds: 8 }, // Shard 0
      { probeTargets: 12, iodaFallback: 0, advisoryFeeds: 8 }, // Shard 1
      { probeTargets: 11, iodaFallback: 0, advisoryFeeds: 7 }, // Shard 2
    ] as const;

    for (let minute = 0; minute < 60; minute += 2) {
      const shard = (minute / 2) % 3;
      const prof = shardProfile[shard];
      const needBreaches = minute <= 5;
      const isQuarterHour = minute % 15 <= 1;
      const isNetworkWindow = !needBreaches && minute >= 12 && !isQuarterHour;
      const breachSubrequests = needBreaches ? (minute === 0 ? 10 : 12) : 0;
      const networkSubrequests = isNetworkWindow ? 8 : 0;

      const calc = computeExtraSubrequestBudget({
        probeTargets: prof.probeTargets,
        iodaFallback: prof.iodaFallback,
        advisoryFeeds: prof.advisoryFeeds,
        breachSubrequests,
        networkSubrequests,
      });

      assert.ok(
        calc.reserved + calc.extra <= SUBREQUEST_SOFT_CAP,
        `Minute :${minute} shard ${shard} exceeded 40 (${calc.reserved} + ${calc.extra})`,
      );
      if (minute === 2 && shard === 1) {
        assert.equal(calc.reserved, 40);
        assert.equal(calc.extra, 0);
      }
      if (minute === 0 && shard === 0) {
        assert.equal(calc.reserved, 38);
        assert.equal(calc.extra, 2);
      }
    }

    const budget = createSubrequestBudget(38);
    assert.equal(budget.remaining(), 2);
    assert.equal(budget.take(), true);
    assert.equal(budget.take(), true);
    assert.equal(budget.take(), false);
    assert.deepEqual(budget.state(), { limit: 40, reserved: 38, remaining: 0, spent: 2 });
  });

  it("triggers vantage hold on >=5 network failures across >=3 ASNs and caps at 1 consecutive tick", () => {
    const makeFail = (slug: string, asn: number, prevHolds = 0) => ({
      slug,
      status: "degraded" as const,
      failure_class: "timeout" as const,
      consecutive_failures: 1,
      primary_asn: asn,
      prev_status: "operational" as const,
      prev_consecutive_failures: 0,
      prev_vantage_holds: prevHolds,
    });

    // Tick 1: 5 failures across 3 ASNs -> held!
    const tick1 = detectAndApplyVantageHold(0, [
      makeFail("a", 16509),
      makeFail("b", 8075),
      makeFail("c", 13335),
      makeFail("d", 36459),
      makeFail("e", 20940),
    ]);
    assert.equal(tick1.suspect, true);
    assert.equal(tick1.heldSlugs.length, 5);
    assert.equal(tick1.decisionsBySlug.get("a")?.hold, true);
    assert.equal(tick1.decisionsBySlug.get("a")?.status, "operational");
    assert.equal(tick1.decisionsBySlug.get("a")?.consecutive_failures, 0);
    assert.equal(tick1.decisionsBySlug.get("a")?.failure_class, "vantage_hold");
    assert.equal(tick1.decisionsBySlug.get("a")?.next_vantage_holds, 1);

    // Tick 2: same services still failing with prev_vantage_holds=1 -> MUST NOT hold a second time!
    const tick2 = detectAndApplyVantageHold(0, [
      makeFail("a", 16509, 1),
      makeFail("b", 8075, 1),
      makeFail("c", 13335, 1),
      makeFail("d", 36459, 1),
      makeFail("e", 20940, 1),
    ]);
    assert.equal(tick2.suspect, true);
    assert.equal(tick2.heldSlugs.length, 0);
    assert.equal(tick2.decisionsBySlug.get("a")?.hold, false);
    assert.equal(tick2.decisionsBySlug.get("a")?.status, "degraded");
    assert.equal(tick2.decisionsBySlug.get("a")?.consecutive_failures, 1);

    // 5 failures all on 1 ASN (real AWS outage) -> must NOT trigger vantage hold.
    const sameAsn = detectAndApplyVantageHold(1, [
      makeFail("a", 16509),
      makeFail("b", 16509),
      makeFail("c", 16509),
      makeFail("d", 16509),
      makeFail("e", 16509),
    ]);
    assert.equal(sameAsn.suspect, false);
    assert.equal(sameAsn.heldSlugs.length, 0);
  });

  it("detects shared-provider ASN clusters, cloud-region clusters, and attributes all 7 cause types", () => {
    const clusters = detectCorrelationClusters([
      {
        slug: "aws",
        display_name: "AWS",
        status: "partial_outage",
        asns: [{ asn: 16509, holder: "Amazon.com, Inc.", role: "origin" }],
        ca_cloud_regions: ["aws:ca-central-1"],
      },
      {
        slug: "slack",
        display_name: "Slack",
        status: "major_outage",
        asns: [{ asn: 16509, holder: "Amazon.com, Inc.", role: "origin" }],
        ca_cloud_regions: ["aws:ca-central-1"],
      },
      {
        slug: "github",
        display_name: "GitHub",
        status: "operational",
        asns: [{ asn: 36459, holder: "GitHub, Inc.", role: "origin" }],
      },
    ]);

    assert.ok(clusters.some((c) => c.type === "shared_provider" && c.key === "AS16509"));
    assert.ok(clusters.some((c) => c.type === "cloud_region" && c.key === "aws:ca-central-1"));

    const ispByAsn = new Map<number, IspGeoObservation>([
      [812, { asn: 812, name: "Rogers", tier: "national", status: "major_outage", provinces: ["ON"] }],
    ]);

    assert.equal(
      attributeSuspectedCause({
        slug: "x",
        probeStatus: "operational",
        probePhase: "held",
        failureClass: "vantage_hold",
        httpStatus: null,
        vendorReported: false,
        dnsSignalState: "unknown",
        serviceAsns: [],
        ispByAsn,
        memberClusters: [],
      })?.type,
      "probe_vantage",
    );

    assert.equal(
      attributeSuspectedCause({
        slug: "x",
        probeStatus: "operational",
        probePhase: "ok",
        failureClass: "none",
        httpStatus: 200,
        vendorReported: true,
        dnsSignalState: "ok",
        serviceAsns: [],
        ispByAsn,
        memberClusters: [],
      })?.type,
      "vendor_reported",
    );

    assert.equal(
      attributeSuspectedCause({
        slug: "x",
        probeStatus: "major_outage",
        probePhase: "outage",
        failureClass: "dns",
        httpStatus: 530,
        vendorReported: false,
        dnsSignalState: "impaired",
        dnsHost: "api.example.ca",
        serviceAsns: [],
        ispByAsn,
        memberClusters: [],
      })?.type,
      "dns",
    );

    assert.equal(
      attributeSuspectedCause({
        slug: "rogers",
        probeStatus: "major_outage",
        probePhase: "outage",
        failureClass: "timeout",
        httpStatus: null,
        vendorReported: false,
        dnsSignalState: "unknown",
        serviceAsns: [{ asn: 812, holder: "Rogers", role: "backbone" }],
        ispByAsn,
        memberClusters: [],
      })?.type,
      "isp_asn",
    );

    // Cloud region takes precedence over broad shared_provider cluster.
    assert.equal(
      attributeSuspectedCause({
        slug: "slack",
        probeStatus: "major_outage",
        probePhase: "outage",
        failureClass: "http_5xx",
        httpStatus: 503,
        vendorReported: false,
        dnsSignalState: "ok",
        serviceAsns: [{ asn: 16509, holder: "Amazon.com, Inc.", role: "origin" }],
        ispByAsn,
        memberClusters: clusters,
      })?.type,
      "cloud_region",
    );

    assert.equal(
      attributeSuspectedCause({
        slug: "github",
        probeStatus: "major_outage",
        probePhase: "outage",
        failureClass: "http_5xx",
        httpStatus: 503,
        vendorReported: false,
        dnsSignalState: "ok",
        serviceAsns: [{ asn: 36459, holder: "GitHub, Inc.", role: "origin" }],
        ispByAsn,
        memberClusters: [],
      })?.type,
      "application",
    );
  });

  it("classifies all 12 FailureClass variants and parses protocol/check/DNS JSON safely", () => {
    const seen = new Set<string>([
      classifyProbeFailure({ ok: true }),
      classifyProbeFailure({ ok: false, errorCode: "TIMEOUT" }),
      classifyProbeFailure({ ok: false, httpStatus: 530, reason: "error 1016" }),
      classifyProbeFailure({ ok: false, httpStatus: 525, reason: "TLS handshake failed" }),
      classifyProbeFailure({ ok: false, errorCode: "NETWORK_ERROR", reason: "ECONNRESET" }),
      classifyProbeFailure({ ok: false, httpStatus: 503 }),
      classifyProbeFailure({ ok: false, httpStatus: 404 }),
      classifyProbeFailure({ ok: false, assertionFailed: true, httpStatus: 200 }),
      classifyProbeFailure({ ok: false, errorCode: "TOO_MANY_REDIRECTS" }),
      classifyProbeFailure({ ok: false, errorCode: "RESPONSE_TOO_LARGE" }),
      classifyProbeFailure({ ok: false, httpStatus: 429 }),
      classifyProbeFailure({ ok: false, errorCode: "VANTAGE_HOLD" }),
    ]);
    assert.equal(seen.size, FAILURE_CLASSES.length);

    const proto = extractProbeProtoInfo(
      {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "alt-svc": 'h3=":443"; ma=86400',
        "cf-cache-status": "STALE",
        date: "Tue, 22 Dec 2026 18:00:05 GMT",
      },
      NOW_MS,
    );
    assert.deepEqual(proto, { hsts: true, h3: true, cdn_cache: "STALE", date_skew_s: 5 });

    assert.equal(parseChecksJson("not-json").length, 0);
    assert.equal(parseDnsCheckJson("not-json"), null);
  });

  it("builds end-to-end AccuracySnapshot keeping healthy services operational during national ISP outage", () => {
    const services: SnapshotServiceInput[] = [
      {
        slug: "rogers",
        display_name: "Rogers",
        adapter: "platform_probe",
        has_advisory_feed: false,
        asns: [{ asn: 812, holder: "Rogers", role: "backbone" }],
      },
      {
        slug: "shopify",
        display_name: "Shopify",
        adapter: "platform_probe",
        has_advisory_feed: true,
        asns: [{ asn: 396982, holder: "Google Cloud", role: "edge" }],
      },
    ];
    const states = new Map<string, EnrichedServiceStateRow>([
      [
        "rogers",
        makeStateRow("rogers", {
          status: "major_outage",
          probe_phase: "outage",
          failure_class: "timeout",
          consecutive_failures: 3,
          probe_attempts: 2,
        }),
      ],
      ["shopify", makeStateRow("shopify", { status: "operational" })],
    ]);
    const isps: IspGeoObservation[] = [
      {
        asn: 812,
        name: "Rogers",
        tier: "national",
        status: "major_outage",
        provinces: ["ON", "NB", "NS", "NL"],
        updated_at_ms: NOW_MS - 120_000,
      },
      {
        asn: 577,
        name: "Bell",
        tier: "national",
        status: "operational",
        provinces: ["ON", "QC"],
        updated_at_ms: NOW_MS - 120_000,
      },
    ];

    const snap = buildAccuracySnapshot({
      nowMs: NOW_MS,
      services,
      states,
      networkIsps: isps,
    });

    assert.equal(snap.accuracy_model, ACCURACY_MODEL_VERSION);
    assert.equal(snap.ca_access.status, "major_outage");
    assert.equal(snap.ca_access.provinces.length, 13);
    assert.equal(
      snap.confidenceSummary.high + snap.confidenceSummary.medium + snap.confidenceSummary.low,
      services.length,
    );

    const shopify = snap.assessmentsBySlug.get("shopify")!;
    // Edge-probed Shopify stays operational; Canadian eyeball reachability flags impaired.
    assert.equal(shopify.status, "operational");
    assert.equal(shopify.ca_reachability, "impaired");
    assert.equal(shopify.suspected_cause, null);

    const rogers = snap.assessmentsBySlug.get("rogers")!;
    assert.equal(rogers.status, "major_outage");
    assert.equal(rogers.suspected_cause?.type, "isp_asn");
    assert.equal(rogers.suspected_cause?.key, "AS812");

    // Empty ISP input returns no_data nationally and unknown ca_reachability.
    const emptyAccess = computeCaAccessSummary([]);
    assert.equal(emptyAccess.status, "no_data");
  });

  it("correlates impaired Canadian DoH resolvers with DNS-failing probes in buildAccuracySnapshot", () => {
    const services: SnapshotServiceInput[] = [
      {
        slug: "cra",
        display_name: "CRA",
        adapter: "platform_probe",
        has_advisory_feed: false,
        asns: [{ asn: 2675, holder: "Shared Services Canada", role: "origin" }],
      },
    ];
    const states = new Map<string, EnrichedServiceStateRow>([
      [
        "cra",
        makeStateRow("cra", {
          status: "major_outage",
          probe_phase: "outage",
          failure_class: "dns",
          last_http_status: 530,
          consecutive_failures: 2,
          probe_attempts: 2,
        }),
      ],
    ]);

    const snap = buildAccuracySnapshot({
      nowMs: NOW_MS,
      services,
      states,
      networkDns: [{ resolver_key: "cira_shield", status: "major_outage" }],
    });

    const cra = snap.assessmentsBySlug.get("cra")!;
    assert.equal(cra.suspected_cause?.type, "dns");
    assert.equal(cra.suspected_cause?.key, "resolver:cira_shield");
    assert.equal(cra.ca_reachability, "unknown");
  });
});
