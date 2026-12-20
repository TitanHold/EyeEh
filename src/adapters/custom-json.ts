/**
 * Custom JSON status adapters for Slack (/api/v2.0.0/current) and Stripe (/current).
 * Never probes official_link_only services (E10).
 */

import { STATUS_RANK } from "../catalog.ts";
import { QuarantineError, computeBackoffMs, fetchQuarantined } from "../quarantine-fetch.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  safeRfc4151IdSync,
  stripHtmlAndControl,
  validateHttpsUrl,
} from "../sanitize.ts";
import type {
  AdapterPollOptions,
  CanonicalStatus,
  IncidentImpact,
  NormalizedIncident,
  PollResult,
  ServiceConfig,
} from "../types.ts";

const MAX_INCIDENTS = 20;
const MAX_STRIPE_COMPONENTS = 16;

interface SlackNote {
  body?: unknown;
  date_created?: unknown;
}

interface SlackIncident {
  id?: unknown;
  title?: unknown;
  type?: unknown;
  status?: unknown;
  url?: unknown;
  date_created?: unknown;
  date_updated?: unknown;
  services?: unknown;
  notes?: unknown;
}

interface SlackCurrentResponse {
  status?: unknown;
  active_incidents?: unknown;
}

interface StripeCurrentResponse {
  largestatus?: unknown;
  message?: unknown;
  time?: unknown;
  statuses?: unknown;
}

function parseTimestamp(raw: unknown, fallbackMs: number): number {
  if (typeof raw !== "string" || raw.trim().length === 0) {
    return fallbackMs;
  }
  const parsed = Date.parse(raw);
  return Number.isFinite(parsed) ? parsed : fallbackMs;
}

function parsePrevRegionSummary(json: string | undefined): Record<string, string> {
  if (!json) {
    return {};
  }
  try {
    const parsed = JSON.parse(json) as unknown;
    if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) {
      const out: Record<string, string> = {};
      for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
        if (typeof v === "string") {
          out[k] = v;
        }
      }
      return out;
    }
  } catch {
    // Ignore corrupt cache.
  }
  return {};
}

function buildLinkOnlyResult(service: ServiceConfig): PollResult {
  return {
    slug: service.slug,
    shard: service.shard,
    status: "link_only",
    status_detail: "See official status page",
    region_summary: {},
    incidents: [],
    etag: null,
    last_modified: null,
    content_sha256: null,
    checked_at_ms: 0,
    not_modified: false,
    failed: false,
    consecutive_failures: 0,
    backoff_until_ms: 0,
    incidents_authoritative: false,
  };
}

function buildFailureResult(
  service: ServiceConfig,
  opts: AdapterPollOptions,
  err: unknown,
): PollResult {
  const prev = opts.prevState ?? null;
  const consecutiveFailures = (prev?.consecutive_failures ?? 0) + 1;
  const retryAfter = err instanceof QuarantineError ? err.retryAfter : null;
  const backoffUntilMs = computeBackoffMs(consecutiveFailures, retryAfter, opts.nowMs);

  let detail = "Feed temporarily unavailable";
  if (err instanceof QuarantineError) {
    if (err.code === "RATE_LIMITED") {
      detail = "Rate limited by vendor feed";
    } else if (err.status !== undefined) {
      detail = `Feed temporarily unavailable (HTTP ${err.status})`;
    } else if (err.code === "RESPONSE_TOO_LARGE") {
      detail = "Feed response exceeded size cap";
    }
  }

  const safeStatus: CanonicalStatus =
    prev && prev.status !== "link_only" && consecutiveFailures < 3 ? prev.status : "unknown";

  return {
    slug: service.slug,
    shard: service.shard,
    status: safeStatus,
    status_detail: detail,
    region_summary: parsePrevRegionSummary(prev?.region_summary_json),
    incidents: [],
    etag: prev?.etag ?? null,
    last_modified: prev?.last_modified ?? null,
    content_sha256: prev?.content_sha256 ?? null,
    checked_at_ms: opts.nowMs,
    not_modified: false,
    failed: true,
    consecutive_failures: consecutiveFailures,
    backoff_until_ms: backoffUntilMs,
    incidents_authoritative: false,
  };
}

function mapSlackImpact(typeRaw: unknown, titleLower: string): IncidentImpact {
  const t = typeof typeRaw === "string" ? typeRaw.toLowerCase().trim() : "";
  if (t === "outage") {
    return "major_outage";
  }
  if (t === "incident") {
    return titleLower.includes("degraded") || titleLower.includes("minor")
      ? "degraded"
      : "partial_outage";
  }
  if (t === "notice") {
    return titleLower.includes("maintenance") ? "maintenance" : "degraded";
  }
  return "degraded";
}

function parseSlackPayload(
  service: ServiceConfig,
  raw: unknown,
  nowMs: number,
): {
  status: CanonicalStatus;
  statusDetail: string;
  regionSummary: Record<string, string>;
  incidents: NormalizedIncident[];
  incidentsAuthoritative: boolean;
} {
  if (typeof raw !== "object" || raw === null) {
    throw new Error("Slack payload must be a JSON object");
  }
  const data = raw as SlackCurrentResponse;
  const rawStatus = typeof data.status === "string" ? data.status.toLowerCase().trim() : "unknown";
  const hasIncidentArray = Array.isArray(data.active_incidents);
  const rawIncidents = hasIncidentArray
    ? (data.active_incidents as unknown[]).slice(0, MAX_INCIDENTS)
    : [];

  const incidents: NormalizedIncident[] = [];
  let overallStatus: CanonicalStatus = rawStatus === "ok" ? "operational" : rawStatus === "active" ? "degraded" : "unknown";
  let topDetail = "";

  for (const item of rawIncidents) {
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const inc = item as SlackIncident;
    const title = stripHtmlAndControl(typeof inc.title === "string" ? inc.title : "", MAX_TITLE_LEN);
    if (title.length === 0) {
      continue;
    }
    let summaryRaw = "";
    if (Array.isArray(inc.notes) && inc.notes.length > 0) {
      const latest = inc.notes[0] as SlackNote;
      if (typeof latest?.body === "string") {
        summaryRaw = latest.body;
      }
    }
    const summary = stripHtmlAndControl(summaryRaw, MAX_SUMMARY_LEN);
    const incStatus =
      stripHtmlAndControl(typeof inc.status === "string" ? inc.status : "active", 32)
        .toLowerCase() || "active";
    const resolved = incStatus === "resolved";
    const impact = resolved ? "operational" : mapSlackImpact(inc.type, title.toLowerCase());

    const vendorIdRaw =
      typeof inc.id === "string" || typeof inc.id === "number" ? String(inc.id) : title;
    const vendorIncidentId = stripHtmlAndControl(vendorIdRaw, 64) || safeRfc4151IdSync(title);
    const vendorUrl =
      validateHttpsUrl(typeof inc.url === "string" ? inc.url : "", service.allowed_hosts) ??
      service.official_status_url;

    const startedAtMs = parseTimestamp(inc.date_created, nowMs);
    const updatedAtMs = parseTimestamp(inc.date_updated, startedAtMs);

    incidents.push({
      incident_id: `${service.slug}:${safeRfc4151IdSync(vendorIncidentId)}`,
      slug: service.slug,
      vendor_incident_id: vendorIncidentId,
      title,
      summary,
      impact,
      status: incStatus,
      vendor_url: vendorUrl,
      regions: [],
      ca_impacted: true,
      started_at_ms: startedAtMs,
      updated_at_ms: updatedAtMs,
      resolved_at_ms: resolved ? updatedAtMs : null,
    });

    if (!resolved && STATUS_RANK[impact] > STATUS_RANK[overallStatus]) {
      overallStatus = impact;
      topDetail = title;
    }
  }

  const statusDetail =
    topDetail || (overallStatus === "operational" ? "Slack is up and running" : "Active Slack incident");

  return {
    status: overallStatus,
    statusDetail,
    regionSummary: {},
    incidents,
    incidentsAuthoritative: hasIncidentArray || rawStatus === "ok",
  };
}

function mapStripeStatus(raw: unknown): IncidentImpact {
  if (typeof raw !== "string") {
    return "unknown";
  }
  switch (raw.toLowerCase().trim()) {
    case "up":
      return "operational";
    case "degraded":
      return "degraded";
    case "partial":
    case "partial_outage":
      return "partial_outage";
    case "down":
    case "outage":
      return "major_outage";
    case "maintenance":
      return "maintenance";
    default:
      return "unknown";
  }
}

function parseStripePayload(
  service: ServiceConfig,
  raw: unknown,
  nowMs: number,
): {
  status: CanonicalStatus;
  statusDetail: string;
  regionSummary: Record<string, string>;
  incidents: NormalizedIncident[];
  incidentsAuthoritative: boolean;
} {
  if (typeof raw !== "object" || raw === null) {
    throw new Error("Stripe payload must be a JSON object");
  }
  const data = raw as StripeCurrentResponse;
  let overallStatus: CanonicalStatus = mapStripeStatus(data.largestatus);
  const regionSummary: Record<string, string> = {};

  if (typeof data.statuses === "object" && data.statuses !== null && !Array.isArray(data.statuses)) {
    const entries = Object.entries(data.statuses as Record<string, unknown>).slice(
      0,
      MAX_STRIPE_COMPONENTS,
    );
    for (const [key, value] of entries) {
      const cleanKey = stripHtmlAndControl(key, 48);
      if (cleanKey.length === 0) {
        continue;
      }
      const componentStatus = mapStripeStatus(value);
      regionSummary[cleanKey] = componentStatus;
      if (STATUS_RANK[componentStatus] > STATUS_RANK[overallStatus]) {
        overallStatus = componentStatus;
      }
    }
  }

  const message = stripHtmlAndControl(
    typeof data.message === "string" ? data.message : "",
    MAX_TITLE_LEN,
  );
  const statusDetail =
    message || (overallStatus === "operational" ? "All Stripe services operational" : "Stripe status change");

  const incidents: NormalizedIncident[] = [];
  if (overallStatus !== "operational" && overallStatus !== "unknown") {
    const eventTimeMs = parseTimestamp(data.time, nowMs);
    incidents.push({
      incident_id: `${service.slug}:stripe-current`,
      slug: service.slug,
      vendor_incident_id: "stripe-current",
      title: statusDetail,
      summary: "",
      impact: overallStatus,
      status: "investigating",
      vendor_url: service.official_status_url,
      regions: [],
      ca_impacted: true,
      started_at_ms: eventTimeMs,
      updated_at_ms: eventTimeMs,
      resolved_at_ms: null,
    });
  }

  return {
    status: overallStatus,
    statusDetail,
    regionSummary,
    incidents,
    incidentsAuthoritative: overallStatus !== "unknown",
  };
}

/**
 * Polls a custom_json status endpoint (Slack or Stripe).
 */
export async function pollCustomJson(
  service: ServiceConfig,
  opts: AdapterPollOptions,
): Promise<PollResult> {
  if (service.adapter === "official_link_only" || !service.feed_url) {
    return buildLinkOnlyResult(service);
  }

  let fetched;
  try {
    fetched = await fetchQuarantined(service.feed_url, service.allowed_hosts, {
      etag: opts.prevState?.etag,
      lastModified: opts.prevState?.last_modified,
      fetchImpl: opts.fetchImpl,
      accept: "application/json",
    });
  } catch (err) {
    return buildFailureResult(service, opts, err);
  }

  if (fetched.kind === "not_modified") {
    const prev = opts.prevState ?? null;
    return {
      slug: service.slug,
      shard: service.shard,
      status: prev?.status ?? "unknown",
      status_detail: prev?.status_detail ?? "",
      region_summary: parsePrevRegionSummary(prev?.region_summary_json),
      incidents: [],
      etag: fetched.etag ?? prev?.etag ?? null,
      last_modified: fetched.lastModified ?? prev?.last_modified ?? null,
      content_sha256: prev?.content_sha256 ?? null,
      checked_at_ms: opts.nowMs,
      not_modified: true,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      incidents_authoritative: false,
    };
  }

  try {
    const raw = JSON.parse(fetched.body) as unknown;
    const isSlack = service.slug === "slack" || service.feed_url.includes("slack-status.com");
    const isStripe = service.slug === "stripe" || service.feed_url.includes("status.stripe.com");

    if (!isSlack && !isStripe) {
      throw new Error(`Unsupported custom_json service: ${service.slug}`);
    }

    const parsed = isSlack
      ? parseSlackPayload(service, raw, opts.nowMs)
      : parseStripePayload(service, raw, opts.nowMs);

    return {
      slug: service.slug,
      shard: service.shard,
      status: parsed.status,
      status_detail: parsed.statusDetail,
      region_summary: parsed.regionSummary,
      incidents: parsed.incidents,
      etag: fetched.etag,
      last_modified: fetched.lastModified,
      content_sha256: fetched.contentSha256,
      checked_at_ms: opts.nowMs,
      not_modified: false,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      incidents_authoritative: parsed.incidentsAuthoritative,
    };
  } catch (err) {
    return buildFailureResult(service, opts, err);
  }
}
