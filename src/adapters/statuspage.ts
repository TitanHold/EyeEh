/**
 * Atlassian Statuspage v2 adapter (status.json + optional incidents/unresolved.json).
 * Never fetches summary.json (E3) and never probes official_link_only services (E10).
 */

import { STATUS_RANK } from "../catalog.ts";
import { QuarantineError, computeBackoffMs, fetchQuarantined } from "../quarantine-fetch.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  deriveCaImpacted,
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

interface StatuspageStatusResponse {
  status?: {
    indicator?: unknown;
    description?: unknown;
  };
}

interface StatuspageIncidentUpdate {
  body?: unknown;
  status?: unknown;
  created_at?: unknown;
  updated_at?: unknown;
}

interface StatuspageComponent {
  name?: unknown;
}

interface StatuspageIncident {
  id?: unknown;
  name?: unknown;
  impact?: unknown;
  status?: unknown;
  shortlink?: unknown;
  url?: unknown;
  created_at?: unknown;
  updated_at?: unknown;
  resolved_at?: unknown;
  incident_updates?: unknown;
  components?: unknown;
}

interface StatuspageIncidentsResponse {
  incidents?: unknown;
}

function mapIndicator(indicator: unknown): IncidentImpact {
  if (typeof indicator !== "string") {
    return "unknown";
  }
  switch (indicator.toLowerCase().trim()) {
    case "none":
      return "operational";
    case "minor":
      return "degraded";
    case "major":
      return "partial_outage";
    case "critical":
      return "major_outage";
    case "maintenance":
      return "maintenance";
    default:
      return "unknown";
  }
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
    // Ignore corrupt cached JSON.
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
    } else if (err.code === "DISALLOWED_URL" || err.code === "DISALLOWED_REDIRECT") {
      detail = "Feed URL blocked by allowlist";
    }
  }

  // Bot-blocked, 404, 429, or fetch failures are never reported as outages (E10).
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

function extractRegions(
  inc: StatuspageIncident,
  title: string,
  summary: string,
  regionFilters: readonly string[],
): string[] {
  const regions: string[] = [];
  const seen = new Set<string>();

  if (Array.isArray(inc.components)) {
    for (const comp of inc.components) {
      const obj = comp as StatuspageComponent;
      if (typeof obj?.name === "string") {
        const cleaned = stripHtmlAndControl(obj.name, 80);
        if (cleaned.length > 0 && !seen.has(cleaned.toLowerCase())) {
          seen.add(cleaned.toLowerCase());
          regions.push(cleaned);
        }
      }
    }
  }

  if (regionFilters.length > 0) {
    const haystack = `${title} ${summary}`.toLowerCase();
    for (const filter of regionFilters) {
      const lowerFilter = filter.toLowerCase();
      if (lowerFilter.length > 0 && haystack.includes(lowerFilter) && !seen.has(lowerFilter)) {
        seen.add(lowerFilter);
        regions.push(filter);
      }
    }
  }

  return regions;
}

function normalizeIncidents(
  service: ServiceConfig,
  raw: unknown,
  nowMs: number,
): NormalizedIncident[] {
  if (typeof raw !== "object" || raw === null) {
    return [];
  }
  const container = raw as StatuspageIncidentsResponse;
  if (!Array.isArray(container.incidents)) {
    return [];
  }

  const normalized: NormalizedIncident[] = [];
  const slice = container.incidents.slice(0, MAX_INCIDENTS);

  for (const item of slice) {
    if (typeof item !== "object" || item === null) {
      continue;
    }
    const inc = item as StatuspageIncident;
    const title = stripHtmlAndControl(typeof inc.name === "string" ? inc.name : "", MAX_TITLE_LEN);
    if (title.length === 0) {
      continue;
    }

    let summaryRaw = "";
    if (Array.isArray(inc.incident_updates) && inc.incident_updates.length > 0) {
      const firstUpdate = inc.incident_updates[0] as StatuspageIncidentUpdate;
      if (typeof firstUpdate?.body === "string") {
        summaryRaw = firstUpdate.body;
      }
    }
    const summary = stripHtmlAndControl(summaryRaw, MAX_SUMMARY_LEN);

    const statusStr =
      stripHtmlAndControl(typeof inc.status === "string" ? inc.status : "investigating", 40)
        .toLowerCase() || "investigating";

    let impact = mapIndicator(inc.impact);
    if (impact === "unknown" && (statusStr === "scheduled" || statusStr === "in_progress")) {
      impact = "maintenance";
    }

    const vendorIdRaw =
      typeof inc.id === "string" || typeof inc.id === "number" ? String(inc.id) : title;
    const vendorIncidentId = stripHtmlAndControl(vendorIdRaw, 64) || safeRfc4151IdSync(title);
    const incidentId = `${service.slug}:${safeRfc4151IdSync(vendorIncidentId)}`;

    const candidateUrl =
      typeof inc.shortlink === "string"
        ? inc.shortlink
        : typeof inc.url === "string"
          ? inc.url
          : "";
    const vendorUrl =
      validateHttpsUrl(candidateUrl, service.allowed_hosts) ?? service.official_status_url;

    const startedAtMs = parseTimestamp(inc.created_at, nowMs);
    const updatedAtMs = parseTimestamp(inc.updated_at, startedAtMs);
    const resolvedAtMs =
      typeof inc.resolved_at === "string" && inc.resolved_at.trim().length > 0
        ? parseTimestamp(inc.resolved_at, updatedAtMs)
        : statusStr === "resolved" || statusStr === "postmortem"
          ? updatedAtMs
          : null;

    const regions = extractRegions(inc, title, summary, service.region_filters);
    const caImpacted = deriveCaImpacted(service.region_filters, regions);

    normalized.push({
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorIncidentId,
      title,
      summary,
      impact,
      status: statusStr,
      vendor_url: vendorUrl,
      regions,
      ca_impacted: caImpacted,
      started_at_ms: startedAtMs,
      updated_at_ms: updatedAtMs,
      resolved_at_ms: resolvedAtMs,
    });
  }

  return normalized;
}

function buildRegionSummary(
  regionFilters: readonly string[],
  incidents: readonly NormalizedIncident[],
): Record<string, string> {
  if (regionFilters.length === 0) {
    return {};
  }
  const summary: Record<string, string> = {};
  for (const filter of regionFilters) {
    const lowerFilter = filter.toLowerCase();
    const impacted = incidents.some(
      (inc) =>
        inc.resolved_at_ms === null &&
        inc.regions.some((r) => r.toLowerCase().includes(lowerFilter)),
    );
    summary[filter] = impacted ? "impacted" : "operational";
  }
  return summary;
}

/**
 * Polls a Statuspage v2 endpoint (status.json + optional incidents_url).
 */
export async function pollStatuspage(
  service: ServiceConfig,
  opts: AdapterPollOptions,
): Promise<PollResult> {
  if (service.adapter === "official_link_only" || !service.feed_url) {
    return buildLinkOnlyResult(service);
  }
  if (service.feed_url.toLowerCase().includes("summary.json")) {
    return buildFailureResult(
      service,
      opts,
      new QuarantineError("DISALLOWED_URL", "Statuspage summary.json is disallowed by E3"),
    );
  }

  let statusFetch;
  try {
    statusFetch = await fetchQuarantined(service.feed_url, service.allowed_hosts, {
      etag: opts.prevState?.etag,
      lastModified: opts.prevState?.last_modified,
      fetchImpl: opts.fetchImpl,
      accept: "application/json",
    });
  } catch (err) {
    return buildFailureResult(service, opts, err);
  }

  if (statusFetch.kind === "not_modified") {
    const prev = opts.prevState ?? null;
    return {
      slug: service.slug,
      shard: service.shard,
      status: prev?.status ?? "unknown",
      status_detail: prev?.status_detail ?? "",
      region_summary: parsePrevRegionSummary(prev?.region_summary_json),
      incidents: [],
      etag: statusFetch.etag ?? prev?.etag ?? null,
      last_modified: statusFetch.lastModified ?? prev?.last_modified ?? null,
      content_sha256: prev?.content_sha256 ?? null,
      checked_at_ms: opts.nowMs,
      not_modified: true,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      incidents_authoritative: false,
    };
  }

  let parsedStatus: StatuspageStatusResponse;
  try {
    const raw = JSON.parse(statusFetch.body) as unknown;
    if (typeof raw !== "object" || raw === null) {
      throw new Error("Status JSON must be an object");
    }
    parsedStatus = raw as StatuspageStatusResponse;
  } catch (err) {
    return buildFailureResult(service, opts, err);
  }

  let status: CanonicalStatus = mapIndicator(parsedStatus.status?.indicator);
  let statusDetail = stripHtmlAndControl(
    typeof parsedStatus.status?.description === "string"
      ? parsedStatus.status.description
      : "",
    MAX_TITLE_LEN,
  );

  let incidents: NormalizedIncident[] = [];
  let incidentsAuthoritative = false;
  if (service.incidents_url !== null) {
    try {
      const incFetch = await fetchQuarantined(service.incidents_url, service.allowed_hosts, {
        fetchImpl: opts.fetchImpl,
        accept: "application/json",
      });
      if (incFetch.kind === "ok") {
        const rawInc = JSON.parse(incFetch.body) as unknown;
        if (
          typeof rawInc === "object" &&
          rawInc !== null &&
          Array.isArray((rawInc as StatuspageIncidentsResponse).incidents)
        ) {
          incidents = normalizeIncidents(service, rawInc, opts.nowMs);
          incidentsAuthoritative = true;
        }
      }
    } catch {
      // Keep valid status.json result if optional unresolved incidents feed transiently fails.
      if (statusDetail.length === 0) {
        statusDetail = "Status reported; incident details unavailable";
      }
    }
  }

  // Upgrade overall status only when an unresolved CA-impacted incident is more severe.
  for (const inc of incidents) {
    if (inc.resolved_at_ms === null && inc.ca_impacted) {
      if (STATUS_RANK[inc.impact] > STATUS_RANK[status]) {
        status = inc.impact;
        statusDetail = inc.title;
      }
    }
  }

  return {
    slug: service.slug,
    shard: service.shard,
    status,
    status_detail: statusDetail || "Status reported",
    region_summary: buildRegionSummary(service.region_filters, incidents),
    incidents,
    etag: statusFetch.etag,
    last_modified: statusFetch.lastModified,
    content_sha256: statusFetch.contentSha256,
    checked_at_ms: opts.nowMs,
    not_modified: false,
    failed: false,
    consecutive_failures: 0,
    backoff_until_ms: 0,
    incidents_authoritative: incidentsAuthoritative,
  };
}
