/**
 * Direct platform/API/OIDC/gateway availability probe adapter for EyeEh Schema v3.
 *
 * Probes publicly documented company service endpoints directly (never status pages
 * or marketing homepages), verifies structured content-type/body assertions so
 * generic CDN WAF HTML 403/401 blocks fail loudly instead of passing falsely, and
 * applies a flap-resistant outage/incident ladder while keeping 429 rate limits
 * honest per E10.
 */

import {
  QuarantineError,
  computeBackoffMs,
  fetchQuarantined,
} from "../quarantine-fetch.ts";
import { MAX_SUMMARY_LEN, MAX_TITLE_LEN, stripHtmlAndControl } from "../sanitize.ts";
import { parseIodaSignalsJson } from "./network-health.ts";
import type {
  AdapterPollOptions,
  CanonicalStatus,
  FetchLike,
  NormalizedIncident,
  PollResult,
  ProbeConfig,
  ServiceConfig,
} from "../types.ts";

const PROBE_MAX_BYTES = 131_072;
const IODA_HOST = "api.ioda.inetintel.cc.gatech.edu";
const IODA_LOOKBACK_SEC = 6 * 3600;

interface TargetProbeOutcome {
  label: string;
  host: string;
  ok: boolean;
  errorCode: string | null;
  rateLimited: boolean;
  retryAfter: string | null;
  httpStatus: number | null;
  latencyMs: number | null;
  reason: string;
  contentSha256: string | null;
}

function getHostname(url: string): string {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return url;
  }
}

function extractAsnLabel(url: string): string {
  const match = url.match(/[?&]resource=(AS\d+)/i);
  return match ? match[1].toUpperCase() : "BGP";
}

function extractAsnNumber(url: string): number | null {
  const match = url.match(/[?&]resource=AS(\d+)/i);
  if (!match) return null;
  const num = Number.parseInt(match[1], 10);
  return Number.isInteger(num) && num > 0 ? num : null;
}

async function verifyAsnViaIoda(
  asn: number,
  allowedHosts: readonly string[],
  nowMs: number,
  fetchImpl: FetchLike | undefined,
): Promise<{ healthy: boolean; latencyMs: number | null; ratioPct: number | null }> {
  const nowSec = Math.floor(nowMs / 1000);
  const fromSec = nowSec - IODA_LOOKBACK_SEC;
  try {
    const res = await fetchQuarantined(
      `https://${IODA_HOST}/v2/signals/raw/asn/${asn}?from=${fromSec}&until=${nowSec}&datasource=bgp`,
      allowedHosts,
      {
        fetchImpl,
        maxRedirects: 0,
        maxBytes: 65_536,
      },
    );
    const sig = parseIodaSignalsJson(res.body).get(asn);
    if (!sig || sig.latest === null || sig.baseline === null || sig.baseline < 1) {
      return { healthy: false, latencyMs: res.latencyMs, ratioPct: null };
    }
    const ratio = sig.latest / sig.baseline;
    return {
      healthy: ratio >= 0.85,
      latencyMs: res.latencyMs,
      ratioPct: Math.round(ratio * 100),
    };
  } catch {
    return { healthy: false, latencyMs: null, ratioPct: null };
  }
}

function isThirdPartyTelemetryError(outcome: TargetProbeOutcome): boolean {
  return (
    !outcome.ok &&
    (outcome.rateLimited || outcome.httpStatus === null || outcome.httpStatus >= 500)
  );
}

function formatErrorReason(err: unknown): {
  reason: string;
  errorCode: string | null;
  status: number | null;
  rateLimited: boolean;
  retryAfter: string | null;
  latencyMs: number | null;
} {
  if (err instanceof QuarantineError) {
    const rateLimited = err.code === "RATE_LIMITED" || err.status === 429;
    return {
      reason: stripHtmlAndControl(err.message, 120) || err.code,
      errorCode: err.code,
      status: err.status ?? null,
      rateLimited,
      retryAfter: err.retryAfter,
      latencyMs: err.latencyMs > 0 ? err.latencyMs : null,
    };
  }
  const msg = err instanceof Error ? err.message : "Probe request failed";
  return {
    reason: stripHtmlAndControl(msg, 120) || "Probe request failed",
    errorCode: null,
    status: null,
    rateLimited: false,
    retryAfter: null,
    latencyMs: null,
  };
}

function resolveJsonPath(root: unknown, dotPath: string): { found: boolean; value: unknown } {
  const parts = dotPath.split(".");
  let cursor: unknown = root;
  for (const part of parts) {
    if (part.length === 0) {
      return { found: false, value: undefined };
    }
    if (Array.isArray(cursor)) {
      if (!/^\d+$/.test(part)) {
        return { found: false, value: undefined };
      }
      const idx = Number(part);
      if (idx < 0 || idx >= cursor.length) {
        return { found: false, value: undefined };
      }
      cursor = cursor[idx];
    } else if (typeof cursor === "object" && cursor !== null) {
      if (!Object.prototype.hasOwnProperty.call(cursor, part)) {
        return { found: false, value: undefined };
      }
      cursor = (cursor as Record<string, unknown>)[part];
    } else {
      return { found: false, value: undefined };
    }
  }
  return { found: true, value: cursor };
}

function matchesExpectedHeaders(
  headers: Readonly<Record<string, string>> | undefined,
  expected: Readonly<Record<string, string>> | undefined,
): string | null {
  if (!expected) {
    return null;
  }
  const actual = headers ?? {};
  for (const [rawKey, expectedSubstr] of Object.entries(expected)) {
    const key = rawKey.toLowerCase();
    const val = actual[key];
    if (typeof val !== "string" || val.trim().length === 0) {
      return `Missing expected header ${key}`;
    }
    if (expectedSubstr.length > 0 && !val.toLowerCase().includes(expectedSubstr.toLowerCase())) {
      return `Header ${key} missing expected token`;
    }
  }
  return null;
}

function matchesExpectedJson(
  body: string,
  config: ProbeConfig,
  probeType: ServiceConfig["probe_type"],
): string | null {
  const needsJson =
    probeType === "jwks_keys" ||
    Boolean(config.expect_json_keys?.length) ||
    Boolean(config.expect_json_nonempty?.length) ||
    Boolean(config.expect_json_equals && Object.keys(config.expect_json_equals).length > 0);
  if (!needsJson) {
    return null;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(body) as unknown;
  } catch {
    return probeType === "jwks_keys" ? "Invalid JWKS JSON payload" : "Response body is not valid JSON";
  }

  if (typeof parsed !== "object" || parsed === null) {
    return "JSON payload must be an object or array";
  }

  if (probeType === "jwks_keys") {
    const jwks = parsed as Record<string, unknown>;
    if (!Array.isArray(jwks.keys) || jwks.keys.length === 0) {
      return "JWKS keys array missing or empty";
    }
    const firstKey = jwks.keys[0];
    if (typeof firstKey !== "object" || firstKey === null || typeof (firstKey as Record<string, unknown>).kty !== "string") {
      return "JWKS key entry missing kty field";
    }
  }

  if (config.expect_json_keys) {
    for (const path of config.expect_json_keys) {
      const hit = resolveJsonPath(parsed, path);
      if (!hit.found || hit.value === null || hit.value === undefined) {
        return `Missing JSON key ${path}`;
      }
      if (typeof hit.value === "string" && hit.value.trim().length === 0) {
        return `Empty JSON key ${path}`;
      }
    }
  }

  if (config.expect_json_nonempty) {
    for (const path of config.expect_json_nonempty) {
      const hit = resolveJsonPath(parsed, path);
      if (!hit.found || !Array.isArray(hit.value) || hit.value.length === 0) {
        return `Empty or missing JSON array ${path}`;
      }
    }
  }

  if (config.expect_json_equals) {
    for (const [path, expectedVal] of Object.entries(config.expect_json_equals)) {
      const hit = resolveJsonPath(parsed, path);
      if (!hit.found || hit.value !== expectedVal) {
        return `JSON contract mismatch at ${path}`;
      }
    }
  }

  return null;
}

function matchesExpectedBody(
  body: string,
  marker: string,
  probeType: ServiceConfig["probe_type"],
): boolean {
  if (body.includes(marker)) {
    return true;
  }
  if (probeType === "bgp_as_overview" && marker === '"announced":true') {
    try {
      const parsed = JSON.parse(body) as { data?: { announced?: unknown } };
      return parsed?.data?.announced === true;
    } catch {
      return false;
    }
  }
  return false;
}

async function probeSingleTarget(
  url: string,
  label: string,
  config: ProbeConfig,
  probeType: ServiceConfig["probe_type"],
  allowedHosts: readonly string[],
  fetchImpl: AdapterPollOptions["fetchImpl"],
): Promise<TargetProbeOutcome> {
  const host = getHostname(url);
  try {
    const res = await fetchQuarantined(url, allowedHosts, {
      method: config.method ?? "GET",
      fetchImpl,
      acceptedStatuses: config.expect_status,
      maxRedirects: 0,
      maxBytes: PROBE_MAX_BYTES,
    });

    if (config.expect_content_type) {
      const expectedCt = config.expect_content_type.toLowerCase();
      if (!res.contentType.toLowerCase().includes(expectedCt)) {
        return {
          label,
          host,
          ok: false,
          errorCode: null,
          rateLimited: false,
          retryAfter: null,
          httpStatus: res.status,
          latencyMs: res.latencyMs,
          reason: `Unexpected Content-Type (got ${stripHtmlAndControl(res.contentType || "none", 48)})`,
          contentSha256: res.contentSha256,
        };
      }
    }

    const headerErr = matchesExpectedHeaders(res.headers, config.expect_headers);
    if (headerErr !== null) {
      return {
        label,
        host,
        ok: false,
        errorCode: null,
        rateLimited: false,
        retryAfter: null,
        httpStatus: res.status,
        latencyMs: res.latencyMs,
        reason: stripHtmlAndControl(headerErr, 96),
        contentSha256: res.contentSha256,
      };
    }

    if (config.expect_body_contains && !matchesExpectedBody(res.body, config.expect_body_contains, probeType)) {
      return {
        label,
        host,
        ok: false,
        errorCode: null,
        rateLimited: false,
        retryAfter: null,
        httpStatus: res.status,
        latencyMs: res.latencyMs,
        reason: `HTTP ${res.status} response missing expected vendor marker`,
        contentSha256: res.contentSha256,
      };
    }

    const jsonErr = matchesExpectedJson(res.body, config, probeType);
    if (jsonErr !== null) {
      return {
        label,
        host,
        ok: false,
        errorCode: null,
        rateLimited: false,
        retryAfter: null,
        httpStatus: res.status,
        latencyMs: res.latencyMs,
        reason: stripHtmlAndControl(jsonErr, 96),
        contentSha256: res.contentSha256,
      };
    }

    if (config.expect_location_contains && !(res.location ?? "").includes(config.expect_location_contains)) {
      return {
        label,
        host,
        ok: false,
        errorCode: null,
        rateLimited: false,
        retryAfter: null,
        httpStatus: res.status,
        latencyMs: res.latencyMs,
        reason: `HTTP ${res.status} redirect missing expected target`,
        contentSha256: res.contentSha256,
      };
    }

    return {
      label,
      host,
      ok: true,
      errorCode: null,
      rateLimited: false,
      retryAfter: null,
      httpStatus: res.status,
      latencyMs: res.latencyMs,
      reason: `HTTP ${res.status} (${res.latencyMs}ms)`,
      contentSha256: res.contentSha256,
    };
  } catch (err) {
    const info = formatErrorReason(err);
    return {
      label,
      host,
      ok: false,
      errorCode: info.errorCode,
      rateLimited: info.rateLimited,
      retryAfter: info.retryAfter,
      httpStatus: info.status,
      latencyMs: info.latencyMs,
      reason: info.reason,
      contentSha256: null,
    };
  }
}

function buildLinkOnlyResult(service: ServiceConfig): PollResult {
  return {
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
  };
}

/**
 * Probes a service's direct platform/API/OIDC endpoint(s) and synthesizes
 * canonical status + flap-resistant EyeEh-observed incident records.
 */
export async function pollPlatformProbe(
  service: ServiceConfig,
  options: AdapterPollOptions,
): Promise<PollResult> {
  const { prevState, nowMs, fetchImpl } = options;
  if (service.adapter === "official_link_only" || !service.probe_config) {
    return buildLinkOnlyResult(service);
  }

  const config = service.probe_config;
  const primaryLabel = config.primary_label ?? getHostname(config.url);
  const targets: Array<{ url: string; label: string }> = [
    { url: config.url, label: primaryLabel },
  ];
  if (config.secondary_url) {
    targets.push({
      url: config.secondary_url,
      label: config.secondary_label ?? getHostname(config.secondary_url),
    });
  }

  const outcomes: TargetProbeOutcome[] = [];
  for (const target of targets) {
    outcomes.push(
      await probeSingleTarget(
        target.url,
        target.label,
        config,
        service.probe_type,
        service.allowed_hosts,
        fetchImpl,
      ),
    );
  }

  const primary = outcomes[0];
  const regionSummary: Record<string, string> = {};
  for (const o of outcomes) {
    regionSummary[o.label] = o.ok ? `operational (${o.latencyMs ?? 0}ms)` : `failed: ${o.reason}`;
  }

  const latencies = outcomes
    .map((o) => o.latencyMs)
    .filter((v): v is number => typeof v === "number" && Number.isFinite(v));
  const maxLatencyMs = latencies.length > 0 ? Math.max(...latencies) : null;
  const primaryHttpStatus = primary.httpStatus;

  const rateLimitedOutcome = outcomes.find((o) => o.rateLimited);
  const healthyCount = outcomes.filter((o) => o.ok).length;
  const failedOutcomes = outcomes.filter((o) => !o.ok);

  // Third-party BGP telemetry fetch errors (timeout/429/5xx/network) never indicate a vendor outage.
  if (
    service.probe_type === "bgp_as_overview" &&
    healthyCount === 0 &&
    failedOutcomes.length > 0 &&
    failedOutcomes.every(isThirdPartyTelemetryError)
  ) {
    const firstFail = failedOutcomes[0];
    const asnLabel = extractAsnLabel(config.url);
    const asnNum = extractAsnNumber(config.url);
    const canIodaFallback =
      !firstFail.rateLimited &&
      asnNum !== null &&
      service.allowed_hosts.some((h) => h.toLowerCase() === IODA_HOST);
    const isTimeout =
      firstFail.errorCode === "TIMEOUT" || /timeout|abort/i.test(firstFail.reason);

    if (canIodaFallback) {
      const ioda = await verifyAsnViaIoda(asnNum, service.allowed_hosts, nowMs, fetchImpl);
      if (ioda.healthy) {
        const failKind = isTimeout
          ? "timeout"
          : firstFail.httpStatus !== null && firstFail.httpStatus >= 500
            ? `HTTP ${firstFail.httpStatus}`
            : "error";
        const fallbackSummary: Record<string, string> = {};
        for (const o of outcomes) {
          fallbackSummary[o.label] = `IODA verified (${ioda.ratioPct ?? 100}% BGP baseline; RIPEstat ${failKind})`;
        }
        return {
          slug: service.slug,
          shard: service.shard,
          status: "operational",
          status_detail: stripHtmlAndControl(
            `BGP ${asnLabel} verified via IODA fallback (${ioda.ratioPct ?? 100}% baseline; RIPEstat ${failKind})`,
            MAX_TITLE_LEN,
          ),
          region_summary: fallbackSummary,
          incidents: [],
          etag: null,
          last_modified: null,
          content_sha256: null,
          checked_at_ms: nowMs,
          latency_ms: ioda.latencyMs ?? firstFail.latencyMs,
          http_status: 200,
          not_modified: false,
          failed: false,
          consecutive_failures: 0,
          backoff_until_ms: 0,
          incidents_authoritative: true,
        };
      }
    }

    const telemetryRegionSummary: Record<string, string> = {};
    for (const o of outcomes) {
      telemetryRegionSummary[o.label] = `telemetry unavailable: ${o.reason}`;
    }

    let detail: string;
    let consecutiveFailures = 0;
    let backoffUntilMs = 0;
    if (firstFail.rateLimited) {
      consecutiveFailures = (prevState?.consecutive_failures ?? 0) + 1;
      backoffUntilMs = computeBackoffMs(consecutiveFailures, firstFail.retryAfter, nowMs);
      detail = `RIPEstat telemetry rate-limited (HTTP 429; ${asnLabel} route status unverified)`;
    } else if (isTimeout) {
      detail = `RIPEstat telemetry timeout (${asnLabel} route status unverified)`;
    } else if (firstFail.httpStatus !== null && firstFail.httpStatus >= 500) {
      detail = `RIPEstat telemetry HTTP ${firstFail.httpStatus} (${asnLabel} route status unverified)`;
    } else {
      detail = `RIPEstat telemetry unreachable (${asnLabel} route status unverified)`;
    }

    return {
      slug: service.slug,
      shard: service.shard,
      status: "unknown",
      status_detail: stripHtmlAndControl(detail, MAX_TITLE_LEN),
      region_summary: telemetryRegionSummary,
      incidents: [],
      etag: null,
      last_modified: null,
      content_sha256: null,
      checked_at_ms: nowMs,
      latency_ms: firstFail.latencyMs,
      http_status: firstFail.httpStatus,
      not_modified: false,
      failed: true,
      consecutive_failures: consecutiveFailures,
      backoff_until_ms: backoffUntilMs,
      incidents_authoritative: false,
    };
  }

  // Never treat 429 rate limits as outages (E10); back off and preserve prior status.
  if (
    rateLimitedOutcome &&
    failedOutcomes.length > 0 &&
    failedOutcomes.every((o) => o.rateLimited)
  ) {
    const consecutiveFailures = (prevState?.consecutive_failures ?? 0) + 1;
    const preservedStatus: CanonicalStatus =
      prevState && prevState.status !== "link_only" ? prevState.status : "unknown";
    return {
      slug: service.slug,
      shard: service.shard,
      status: preservedStatus,
      status_detail: `Probe rate-limited (HTTP 429) on ${rateLimitedOutcome.host}; backing off`,
      region_summary: regionSummary,
      incidents: [],
      etag: null,
      last_modified: null,
      content_sha256: null,
      checked_at_ms: nowMs,
      latency_ms: null,
      http_status: 429,
      not_modified: false,
      failed: true,
      consecutive_failures: consecutiveFailures,
      backoff_until_ms: computeBackoffMs(consecutiveFailures, rateLimitedOutcome.retryAfter, nowMs),
      incidents_authoritative: false,
    };
  }

  // All configured targets healthy.
  if (failedOutcomes.length === 0) {
    const threshold = Math.max(100, config.degraded_latency_ms || 2500);
    if (maxLatencyMs !== null && maxLatencyMs > threshold) {
      // Third-party BGP telemetry API latency does not indicate a vendor ISP outage.
      if (service.probe_type === "bgp_as_overview") {
        const asnLabel = extractAsnLabel(config.url);
        return {
          slug: service.slug,
          shard: service.shard,
          status: "operational",
          status_detail: `BGP ${asnLabel} announced (RIPEstat response slow: ${maxLatencyMs}ms)`,
          region_summary: regionSummary,
          incidents: [],
          etag: null,
          last_modified: null,
          content_sha256: primary.contentSha256,
          checked_at_ms: nowMs,
          latency_ms: maxLatencyMs,
          http_status: primaryHttpStatus,
          not_modified: false,
          failed: false,
          consecutive_failures: 0,
          backoff_until_ms: 0,
          incidents_authoritative: true,
        };
      }
      return {
        slug: service.slug,
        shard: service.shard,
        status: "degraded",
        status_detail: `Elevated API latency (${maxLatencyMs}ms > ${threshold}ms) on ${primary.host}`,
        region_summary: regionSummary,
        incidents: [],
        etag: null,
        last_modified: null,
        content_sha256: primary.contentSha256,
        checked_at_ms: nowMs,
        latency_ms: maxLatencyMs,
        http_status: primaryHttpStatus,
        not_modified: false,
        failed: false,
        consecutive_failures: 0,
        backoff_until_ms: 0,
        incidents_authoritative: true,
      };
    }
    return {
      slug: service.slug,
      shard: service.shard,
      status: "operational",
      status_detail: `Direct probe OK (HTTP ${primaryHttpStatus ?? 200}, ${maxLatencyMs ?? 0}ms)`,
      region_summary: regionSummary,
      incidents: [],
      etag: null,
      last_modified: null,
      content_sha256: primary.contentSha256,
      checked_at_ms: nowMs,
      latency_ms: maxLatencyMs,
      http_status: primaryHttpStatus,
      not_modified: false,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      incidents_authoritative: true,
    };
  }

  // Third-party BGP unannounced check: cross-check IODA before escalating to major_outage (H2).
  if (
    service.probe_type === "bgp_as_overview" &&
    healthyCount === 0 &&
    failedOutcomes.length > 0
  ) {
    const asnNum = extractAsnNumber(config.url);
    const asnLabel = extractAsnLabel(config.url);
    if (asnNum !== null && service.allowed_hosts.some((h) => h.toLowerCase() === IODA_HOST)) {
      const ioda = await verifyAsnViaIoda(asnNum, service.allowed_hosts, nowMs, fetchImpl);
      if (ioda.healthy) {
        return {
          slug: service.slug,
          shard: service.shard,
          status: "unknown",
          status_detail: stripHtmlAndControl(
            `RIPEstat reports ${asnLabel} unannounced, contradicted by IODA BGP (${ioda.ratioPct ?? 100}% baseline)`,
            MAX_TITLE_LEN,
          ),
          region_summary: regionSummary,
          incidents: [],
          etag: null,
          last_modified: null,
          content_sha256: null,
          checked_at_ms: nowMs,
          latency_ms: ioda.latencyMs ?? maxLatencyMs,
          http_status: primaryHttpStatus,
          not_modified: false,
          failed: true,
          consecutive_failures: 0,
          backoff_until_ms: 0,
          incidents_authoritative: false,
        };
      }
    }
  }

  // One or more targets failed: flap-resistant ladder.
  const consecutiveFailures = (prevState?.consecutive_failures ?? 0) + 1;
  const firstFail = failedOutcomes[0];
  const failSummary = failedOutcomes
    .map((o) => `${o.label}: ${o.reason}`)
    .join("; ");

  if (consecutiveFailures === 1) {
    return {
      slug: service.slug,
      shard: service.shard,
      status: "degraded",
      status_detail: stripHtmlAndControl(
        `Direct probe failed (1st consecutive): ${failSummary}`,
        MAX_TITLE_LEN,
      ),
      region_summary: regionSummary,
      incidents: [],
      etag: null,
      last_modified: null,
      content_sha256: null,
      checked_at_ms: nowMs,
      latency_ms: maxLatencyMs,
      http_status: firstFail.httpStatus,
      not_modified: false,
      failed: true,
      consecutive_failures: consecutiveFailures,
      backoff_until_ms: 0,
      incidents_authoritative: false,
    };
  }

  const outageStatus: "partial_outage" | "major_outage" =
    healthyCount > 0 ? "partial_outage" : "major_outage";
  const openInc = options.openProbeIncident ?? null;
  const outageAnchorMs = openInc
    ? Math.trunc(openInc.started_at_ms)
    : prevState &&
        (prevState.status === "major_outage" || prevState.status === "partial_outage") &&
        prevState.last_changed_at_ms > 0
      ? Math.trunc(prevState.last_changed_at_ms)
      : nowMs;
  const vendorIncidentId = openInc ? openInc.vendor_incident_id : `probe-${Math.trunc(outageAnchorMs / 60_000)}`;
  const incidentId = openInc ? openInc.incident_id : `${service.slug}:${vendorIncidentId}`;
  const incident: NormalizedIncident = {
    incident_id: incidentId,
    slug: service.slug,
    vendor_incident_id: vendorIncidentId,
    title: stripHtmlAndControl(
      `${service.display_name} direct platform probe failing`,
      MAX_TITLE_LEN,
    ),
    summary: stripHtmlAndControl(
      `EyeEh observed ${consecutiveFailures} consecutive probe failures on ${firstFail.host}: ${failSummary}. Check the official vendor status page for confirmation.`,
      MAX_SUMMARY_LEN,
    ),
    impact: outageStatus,
    status: "investigating",
    vendor_url: service.official_status_url,
    regions: [...service.region_filters],
    ca_impacted: true,
    started_at_ms: outageAnchorMs,
    updated_at_ms: nowMs,
    resolved_at_ms: null,
    source: "platform_probe",
  };

  return {
    slug: service.slug,
    shard: service.shard,
    status: outageStatus,
    status_detail: stripHtmlAndControl(
      `Direct probe failing (${consecutiveFailures} consecutive): ${failSummary}`,
      MAX_TITLE_LEN,
    ),
    region_summary: regionSummary,
    incidents: [incident],
    etag: null,
    last_modified: null,
    content_sha256: null,
    checked_at_ms: nowMs,
    latency_ms: maxLatencyMs,
    http_status: firstFail.httpStatus,
    not_modified: false,
    failed: true,
    consecutive_failures: consecutiveFailures,
    backoff_until_ms: 0,
    incidents_authoritative: false,
  };
}
