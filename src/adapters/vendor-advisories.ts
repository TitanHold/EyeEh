/**
 * Dual-signal official vendor status-page advisory adapter for EyeEh Schema v4.
 *
 * Fetches official vendor status feeds (Statuspage v2 unresolved incidents / status.json,
 * Azure/GCP/Workspace/AWS RSS & Atom, Slack JSON, Stripe JSON) strictly to populate
 * side-by-side advisories (source: "vendor_advisory"). Never overrides direct
 * platform_probe reachability or latency status.
 */

import { fetchQuarantined } from "../quarantine-fetch.ts";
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
  FetchLike,
  IncidentImpact,
  NormalizedIncident,
  ServiceConfig,
} from "../types.ts";

const RSS_LOOKBACK_WINDOW_MS = 24 * 3_600_000;

export interface AdvisoryPollResult {
  slug: string;
  fetched: boolean;
  notModified: boolean;
  failed: boolean;
  authoritative: boolean;
  isRssWindowed: boolean;
  incidents: NormalizedIncident[];
  etag: string | null;
  lastModified: string | null;
  contentSha256?: string | null;
  httpStatus?: number | null;
}

export interface AdvisoryPollOptions {
  etag?: string | null;
  lastModified?: string | null;
  contentSha256?: string | null;
  nowMs: number;
  fetchImpl?: FetchLike;
}

function mapImpact(raw: unknown): IncidentImpact {
  const s = typeof raw === "string" ? raw.toLowerCase() : "";
  if (s === "critical" || s === "major_outage") return "major_outage";
  if (s === "major" || s === "partial_outage") return "partial_outage";
  if (s === "minor" || s === "degraded") return "degraded";
  if (s === "maintenance" || s === "scheduled") return "maintenance";
  return "degraded";
}

function makeIncidentId(slug: string, rawId: string): { vendorId: string; incidentId: string } {
  const safe = safeRfc4151IdSync(rawId);
  return {
    vendorId: `adv-${safe}`,
    incidentId: `${slug}:adv:${safe}`,
  };
}

function parseTimestampMs(raw: unknown, fallbackMs: number): number {
  if (typeof raw === "string" && raw.trim().length > 0) {
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return Math.trunc(fallbackMs);
}

function extractRegionsFromText(filters: readonly string[], text: string): string[] {
  if (filters.length === 0) return [];
  const lower = text.toLowerCase();
  return filters.filter((token) => lower.includes(token.toLowerCase()));
}

function asString(val: unknown): string {
  return typeof val === "string" ? val : typeof val === "number" && Number.isFinite(val) ? String(val) : "";
}

function asPlainObject(raw: unknown): Record<string, unknown> | null {
  return typeof raw === "object" && raw !== null && !Array.isArray(raw)
    ? (raw as Record<string, unknown>)
    : null;
}

function parseStatuspageIncidents(service: ServiceConfig, body: string, nowMs: number): NormalizedIncident[] {
  const parsed = asPlainObject(JSON.parse(body));
  const rawList = parsed && Array.isArray(parsed.incidents) ? parsed.incidents : [];
  const out: NormalizedIncident[] = [];
  for (const item of rawList.slice(0, 20)) {
    const obj = asPlainObject(item);
    if (!obj) continue;
    const statusStr = typeof obj.status === "string" ? obj.status.toLowerCase() : "investigating";
    if (statusStr === "resolved" || statusStr === "postmortem" || statusStr === "completed") continue;
    const rawId = typeof obj.id === "string" && obj.id ? obj.id : asString(obj.name) || "inc";
    const { vendorId, incidentId } = makeIncidentId(service.slug, rawId);
    const title = stripHtmlAndControl(asString(obj.name) || "Service advisory", MAX_TITLE_LEN) || "Service advisory";
    const updates = Array.isArray(obj.incident_updates) ? obj.incident_updates : [];
    const latestUpdateObj = asPlainObject(updates[0]);
    const latestUpdate = latestUpdateObj ? asString(latestUpdateObj.body) : "";
    const summary = stripHtmlAndControl(latestUpdate, MAX_SUMMARY_LEN);
    const comps = Array.isArray(obj.components)
      ? obj.components
          .map((c) => {
            const co = asPlainObject(c);
            return co ? asString(co.name) : "";
          })
          .filter(Boolean)
      : [];
    const regions = comps.length > 0 ? comps : extractRegionsFromText(service.region_filters, `${title} ${summary}`);
    const shortlink = typeof obj.shortlink === "string" ? obj.shortlink : "";
    const vendorUrl = validateHttpsUrl(shortlink, service.allowed_hosts) ?? service.official_status_url;
    out.push({
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorId,
      title,
      summary,
      impact: mapImpact(obj.impact),
      status: stripHtmlAndControl(statusStr, 40) || "investigating",
      vendor_url: vendorUrl,
      regions,
      ca_impacted: deriveCaImpacted(service.region_filters, regions),
      started_at_ms: parseTimestampMs(obj.created_at, nowMs),
      updated_at_ms: parseTimestampMs(obj.updated_at, nowMs),
      resolved_at_ms: null,
      source: "vendor_advisory",
    });
  }
  return out;
}

function parseStatuspageStatus(service: ServiceConfig, body: string, nowMs: number): NormalizedIncident[] {
  const parsed = asPlainObject(JSON.parse(body));
  const statusObj = parsed ? asPlainObject(parsed.status) : null;
  const pageObj = parsed ? asPlainObject(parsed.page) : null;
  const indicator = statusObj && typeof statusObj.indicator === "string" ? statusObj.indicator.toLowerCase() : "none";
  if (indicator === "none" || indicator === "") return [];
  const desc = stripHtmlAndControl(statusObj ? asString(statusObj.description) || "Service advisory" : "Service advisory", MAX_TITLE_LEN);
  const { vendorId, incidentId } = makeIncidentId(service.slug, `status-${indicator}`);
  const pageUpdatedMs = parseTimestampMs(pageObj?.updated_at, 0);
  return [
    {
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorId,
      title: desc || `${service.display_name} advisory (${indicator})`,
      summary: `Official vendor status indicator reports ${indicator}: ${desc}`,
      impact: mapImpact(indicator),
      status: "investigating",
      vendor_url: service.official_status_url,
      regions: [...service.region_filters],
      ca_impacted: true,
      started_at_ms: pageUpdatedMs > 0 ? pageUpdatedMs : nowMs,
      updated_at_ms: pageUpdatedMs,
      resolved_at_ms: null,
      source: "vendor_advisory",
    },
  ];
}

const RSS_RESOLVED_RE = /^(?:\[?resolved\]?\s*:?|service is operating normally)/i;
const RSS_HEALTHY_PLACEHOLDER_RE =
  /this site is updated when service issues are|everything is up and running|no active incidents|all services are operating normally/i;
const RSS_GLOBAL_OR_CA_RE = /\b(canada|canadian|global|all regions|worldwide)\b/i;

function parseRssAtomAdvisories(service: ServiceConfig, body: string, nowMs: number): NormalizedIncident[] {
  const feed = parseFeedXml(body);
  const cutoff = nowMs - RSS_LOOKBACK_WINDOW_MS;
  const out: NormalizedIncident[] = [];
  for (const entry of feed.entries) {
    const updatedMs = parseTimestampMs(entry.updated, 0);
    if (updatedMs === 0 || updatedMs < cutoff) continue;
    const title = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    if (!title || RSS_RESOLVED_RE.test(title)) continue;
    const summary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    if (RSS_HEALTHY_PLACEHOLDER_RE.test(`${title} ${summary}`)) continue;
    const regions = extractRegionsFromText(service.region_filters, `${title} ${summary}`);
    if (service.region_filters.length > 0 && regions.length === 0 && !RSS_GLOBAL_OR_CA_RE.test(`${title} ${summary}`)) {
      continue;
    }
    const rawId = entry.id || `${title}-${entry.updated}`;
    const { vendorId, incidentId } = makeIncidentId(service.slug, rawId);
    const vendorUrl = validateHttpsUrl(entry.link, service.allowed_hosts) ?? service.official_status_url;
    const impact: IncidentImpact = /outage|disruption|unavailable/i.test(title)
      ? "partial_outage"
      : /maintenance|scheduled/i.test(title)
        ? "maintenance"
        : "degraded";
    out.push({
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorId,
      title,
      summary,
      impact,
      status: "investigating",
      vendor_url: vendorUrl,
      regions,
      ca_impacted: true,
      started_at_ms: updatedMs,
      updated_at_ms: updatedMs,
      resolved_at_ms: null,
      source: "vendor_advisory",
    });
  }
  return out;
}

function parseSlackJson(service: ServiceConfig, body: string, nowMs: number): NormalizedIncident[] {
  const parsed = asPlainObject(JSON.parse(body));
  const list = parsed && Array.isArray(parsed.active_incidents) ? parsed.active_incidents : [];
  const out: NormalizedIncident[] = [];
  for (const item of list.slice(0, 20)) {
    const obj = asPlainObject(item);
    if (!obj) continue;
    const statusStr = asString(obj.status).toLowerCase() || "active";
    if (statusStr === "resolved" || statusStr === "completed" || statusStr === "ok") continue;
    const rawId = asString(obj.id) || asString(obj.title) || "slack";
    const { vendorId, incidentId } = makeIncidentId(service.slug, rawId);
    const title = stripHtmlAndControl(asString(obj.title) || "Slack advisory", MAX_TITLE_LEN) || "Slack advisory";
    const notes = Array.isArray(obj.notes) ? obj.notes : [];
    const latestNoteObj = asPlainObject(notes[0]);
    const latestNote = latestNoteObj ? asString(latestNoteObj.body) : "";
    const summary = stripHtmlAndControl(latestNote, MAX_SUMMARY_LEN);
    const vendorUrl = validateHttpsUrl(asString(obj.url), service.allowed_hosts) ?? service.official_status_url;
    out.push({
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorId,
      title,
      summary,
      impact: asString(obj.type).toLowerCase() === "outage" ? "partial_outage" : "degraded",
      status: stripHtmlAndControl(statusStr, 40) || "active",
      vendor_url: vendorUrl,
      regions: [],
      ca_impacted: true,
      started_at_ms: parseTimestampMs(obj.date_created, nowMs),
      updated_at_ms: parseTimestampMs(obj.date_updated, nowMs),
      resolved_at_ms: null,
      source: "vendor_advisory",
    });
  }
  return out;
}

function parseStripeJson(service: ServiceConfig, body: string, nowMs: number): NormalizedIncident[] {
  const parsed = asPlainObject(JSON.parse(body));
  if (!parsed) return [];
  const large = typeof parsed.largestatus === "string" ? parsed.largestatus.toLowerCase() : "up";
  const statuses = asPlainObject(parsed.statuses) ?? {};
  const impacted = Object.entries(statuses).filter(([, v]) => typeof v === "string" && v.toLowerCase() !== "up");
  if (large === "up" && impacted.length === 0) return [];
  const msg = stripHtmlAndControl(asString(parsed.message) || "Stripe service advisory", MAX_SUMMARY_LEN);
  const compList = impacted.map(([k, v]) => `${k}: ${asString(v)}`).join(", ");
  const { vendorId, incidentId } = makeIncidentId(service.slug, `stripe-${large}-${impacted.map(([k]) => k).sort().join("-") || "global"}`);
  const impact: IncidentImpact = large === "down" ? "major_outage" : "degraded";
  const ts = parseTimestampMs(parsed.time, nowMs);
  return [
    {
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorId,
      title: stripHtmlAndControl(`Stripe advisory${compList ? ` (${compList})` : ""}`, MAX_TITLE_LEN),
      summary: msg,
      impact,
      status: "investigating",
      vendor_url: service.official_status_url,
      regions: impacted.map(([k]) => k),
      ca_impacted: true,
      started_at_ms: ts,
      updated_at_ms: ts,
      resolved_at_ms: null,
      source: "vendor_advisory",
    },
  ];
}

/**
 * Fetches and parses an official vendor status advisory feed (never affects direct probe status).
 */
export async function pollVendorAdvisory(
  service: ServiceConfig,
  options: AdvisoryPollOptions,
): Promise<AdvisoryPollResult> {
  const cfg = service.advisory_config;
  if (!cfg) {
    return {
      slug: service.slug,
      fetched: false,
      notModified: false,
      failed: false,
      authoritative: false,
      isRssWindowed: false,
      incidents: [],
      etag: null,
      lastModified: null,
      contentSha256: null,
      httpStatus: null,
    };
  }

  try {
    const res = await fetchQuarantined(cfg.url, service.allowed_hosts, {
      etag: options.etag,
      lastModified: options.lastModified,
      fetchImpl: options.fetchImpl,
      maxRedirects: 1,
    });
    if (res.kind === "not_modified") {
      return {
        slug: service.slug,
        fetched: true,
        notModified: true,
        failed: false,
        authoritative: false,
        isRssWindowed: cfg.adapter === "rss_atom",
        incidents: [],
        etag: res.etag ?? options.etag ?? null,
        lastModified: res.lastModified ?? options.lastModified ?? null,
        contentSha256: options.contentSha256 ?? null,
        httpStatus: 304,
      };
    }

    if (
      options.contentSha256 &&
      res.contentSha256 &&
      res.contentSha256 === options.contentSha256
    ) {
      return {
        slug: service.slug,
        fetched: true,
        notModified: true,
        failed: false,
        authoritative: false,
        isRssWindowed: cfg.adapter === "rss_atom",
        incidents: [],
        etag: res.etag ?? options.etag ?? null,
        lastModified: res.lastModified ?? options.lastModified ?? null,
        contentSha256: res.contentSha256,
        httpStatus: res.status,
      };
    }

    let incidents: NormalizedIncident[] = [];
    switch (cfg.adapter) {
      case "statuspage_incidents":
        incidents = parseStatuspageIncidents(service, res.body, options.nowMs);
        break;
      case "statuspage_status":
        incidents = parseStatuspageStatus(service, res.body, options.nowMs);
        break;
      case "rss_atom":
        incidents = parseRssAtomAdvisories(service, res.body, options.nowMs);
        break;
      case "slack_json":
        incidents = parseSlackJson(service, res.body, options.nowMs);
        break;
      case "stripe_json":
        incidents = parseStripeJson(service, res.body, options.nowMs);
        break;
    }

    return {
      slug: service.slug,
      fetched: true,
      notModified: false,
      failed: false,
      authoritative: cfg.adapter !== "rss_atom",
      isRssWindowed: cfg.adapter === "rss_atom",
      incidents,
      etag: res.etag,
      lastModified: res.lastModified,
      contentSha256: res.contentSha256,
      httpStatus: res.status,
    };
  } catch {
    return {
      slug: service.slug,
      fetched: true,
      notModified: false,
      failed: true,
      authoritative: false,
      isRssWindowed: cfg.adapter === "rss_atom",
      incidents: [],
      etag: options.etag ?? null,
      lastModified: options.lastModified ?? null,
      contentSha256: options.contentSha256 ?? null,
      httpStatus: null,
    };
  }
}
