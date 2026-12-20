/**
 * RSS 2.0 / Atom 1.0 adapter for AWS, Azure, Google Cloud, and Google Workspace feeds.
 * Uses linear non-DTD parseFeedXml (E6) and lightweight substring matching (E3).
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
import { parseFeedXml } from "../xml-tokens.ts";
import type {
  AdapterPollOptions,
  CanonicalStatus,
  IncidentImpact,
  NormalizedIncident,
  PollResult,
  ServiceConfig,
} from "../types.ts";

const LOOKBACK_WINDOW_MS = 24 * 60 * 60 * 1000;

const GLOBAL_SCOPE_TOKENS = ["global", "all regions", "multiple regions", "worldwide"] as const;

const NON_CA_REGION_HINTS = [
  "us-east",
  "us-west",
  "us-central",
  "us-south",
  "us-gov-",
  "eu-west",
  "eu-central",
  "eu-north",
  "eu-south",
  "europe-",
  "ap-south",
  "ap-northeast",
  "ap-southeast",
  "ap-east",
  "asia-",
  "sa-east",
  "southamerica-",
  "me-south",
  "me-central",
  "me-west",
  "af-south",
  "africa-",
  "australia-",
  "east us",
  "west us",
  "central us",
  "south central us",
  "north europe",
  "west europe",
  "uk south",
  "uk west",
  "japan east",
  "japan west",
  "brazil south",
  "central india",
  "east asia",
  "southeast asia",
  "korea central",
] as const;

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

function isResolvedEntry(titleLower: string, summaryLower: string): boolean {
  const combined = `${titleLower} ${summaryLower}`;
  if (
    combined.includes("not resolved") ||
    combined.includes("not yet resolved") ||
    combined.includes("partially resolved")
  ) {
    return false;
  }
  if (
    titleLower.includes("[resolved]") ||
    titleLower.includes("resolved:") ||
    titleLower.includes("resolved -") ||
    titleLower.includes("service is operating normally") ||
    titleLower.includes("mitigated") ||
    titleLower.includes("restored") ||
    titleLower.includes("completed")
  ) {
    return true;
  }
  if (
    summaryLower.startsWith("resolved") ||
    summaryLower.includes("has been resolved") ||
    summaryLower.includes("issue is resolved") ||
    summaryLower.includes("incident is resolved") ||
    summaryLower.includes("operating normally")
  ) {
    return true;
  }
  return false;
}

function inferImpact(titleLower: string, summaryLower: string, resolved: boolean): IncidentImpact {
  if (resolved) {
    return "operational";
  }
  const combined = `${titleLower} ${summaryLower}`;
  if (
    combined.includes("major outage") ||
    combined.includes("service outage") ||
    combined.includes("service unavailable") ||
    combined.includes("outage") ||
    combined.includes("service disruption")
  ) {
    return "major_outage";
  }
  if (
    combined.includes("partial outage") ||
    combined.includes("service interruption") ||
    combined.includes("elevated error") ||
    combined.includes("high error") ||
    combined.includes("increased error")
  ) {
    return "partial_outage";
  }
  if (combined.includes("scheduled maintenance") || combined.includes("maintenance")) {
    return "maintenance";
  }
  return "degraded";
}

function extractEntryRegions(
  service: ServiceConfig,
  haystackLower: string,
): string[] {
  if (service.region_filters.length === 0) {
    return [];
  }
  const matched: string[] = [];
  for (const filter of service.region_filters) {
    const lowerFilter = filter.toLowerCase();
    if (lowerFilter.length > 0 && haystackLower.includes(lowerFilter)) {
      matched.push(filter);
    }
  }
  if (matched.length > 0) {
    return matched;
  }
  for (const token of GLOBAL_SCOPE_TOKENS) {
    if (haystackLower.includes(token)) {
      return [];
    }
  }
  for (const hint of NON_CA_REGION_HINTS) {
    if (haystackLower.includes(hint)) {
      return [hint.endsWith("-") ? hint.slice(0, -1) : hint];
    }
  }
  return [];
}

/**
 * Polls an RSS 2.0 or Atom 1.0 status feed and filters recent entries (24h window)
 * against the service's Canadian region_filters.
 */
export async function pollRssAtom(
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
      accept: "application/atom+xml, application/rss+xml, application/xml, text/xml;q=0.9",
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

  let parsed;
  try {
    parsed = parseFeedXml(fetched.body);
  } catch (err) {
    return buildFailureResult(service, opts, err);
  }

  const incidents: NormalizedIncident[] = [];
  let overallStatus: CanonicalStatus = "operational";
  let topDetail = "";

  for (const entry of parsed.entries) {
    const title = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    const summary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    if (title.length === 0) {
      continue;
    }

    const parsedUpdated = entry.updated.length > 0 ? Date.parse(entry.updated) : Number.NaN;
    if (Number.isFinite(parsedUpdated) && opts.nowMs - parsedUpdated > LOOKBACK_WINDOW_MS) {
      continue;
    }
    const updatedAtMs = Number.isFinite(parsedUpdated) ? parsedUpdated : opts.nowMs;

    const titleLower = title.toLowerCase();
    const summaryLower = summary.toLowerCase();
    const resolved = isResolvedEntry(titleLower, summaryLower);
    const impact = inferImpact(titleLower, summaryLower, resolved);
    const regions = extractEntryRegions(
      service,
      `${titleLower} ${summaryLower} ${entry.id.toLowerCase()}`,
    );
    const caImpacted = deriveCaImpacted(service.region_filters, regions);

    const vendorIdSource = entry.id || `${title}:${entry.updated}`;
    const vendorIncidentId = stripHtmlAndControl(vendorIdSource, 96) || safeRfc4151IdSync(title);
    const incidentId = `${service.slug}:${safeRfc4151IdSync(vendorIncidentId)}`;
    const vendorUrl =
      validateHttpsUrl(entry.link, service.allowed_hosts) ?? service.official_status_url;

    incidents.push({
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorIncidentId,
      title,
      summary,
      impact,
      status: resolved ? "resolved" : "investigating",
      vendor_url: vendorUrl,
      regions,
      ca_impacted: caImpacted,
      started_at_ms: updatedAtMs,
      updated_at_ms: updatedAtMs,
      resolved_at_ms: resolved ? updatedAtMs : null,
    });

    if (!resolved && caImpacted && STATUS_RANK[impact] > STATUS_RANK[overallStatus]) {
      overallStatus = impact;
      topDetail = title;
    }
  }

  const regionSummary: Record<string, string> = {};
  for (const filter of service.region_filters) {
    const lowerFilter = filter.toLowerCase();
    const impacted = incidents.some(
      (inc) =>
        inc.resolved_at_ms === null &&
        inc.regions.some((r) => r.toLowerCase().includes(lowerFilter)),
    );
    regionSummary[filter] = impacted ? "impacted" : "operational";
  }

  const statusDetail =
    topDetail ||
    (service.region_filters.length > 0
      ? "No active Canadian region incidents"
      : "No active incidents in last 24h");

  return {
    slug: service.slug,
    shard: service.shard,
    status: overallStatus,
    status_detail: statusDetail,
    region_summary: regionSummary,
    incidents,
    etag: fetched.etag,
    last_modified: fetched.lastModified,
    content_sha256: fetched.contentSha256,
    checked_at_ms: opts.nowMs,
    not_modified: false,
    failed: false,
    consecutive_failures: 0,
    backoff_until_ms: 0,
  };
}
