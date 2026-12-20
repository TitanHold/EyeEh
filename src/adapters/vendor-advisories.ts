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
}

export interface AdvisoryPollOptions {
  etag?: string | null;
  lastModified?: string | null;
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

function parseStatuspageIncidents(service: ServiceConfig, body: string, nowMs: number): NormalizedIncident[] {
  const parsed = JSON.parse(body) as { incidents?: unknown[] };
  const rawList = Array.isArray(parsed.incidents) ? parsed.incidents : [];
  const out: NormalizedIncident[] = [];
  for (const item of rawList.slice(0, 20)) {
    if (typeof item !== "object" || item === null) continue;
    const obj = item as Record<string, unknown>;
    const statusStr = typeof obj.status === "string" ? obj.status.toLowerCase() : "investigating";
    if (statusStr === "resolved" || statusStr === "postmortem" || statusStr === "completed") continue;
    const rawId = typeof obj.id === "string" && obj.id ? obj.id : String(obj.name ?? "inc");
    const { vendorId, incidentId } = makeIncidentId(service.slug, rawId);
    const title = stripHtmlAndControl(String(obj.name ?? "Service advisory"), MAX_TITLE_LEN) || "Service advisory";
    const updates = Array.isArray(obj.incident_updates) ? obj.incident_updates : [];
    const latestUpdate = updates[0] && typeof updates[0] === "object"
      ? (updates[0] as Record<string, unknown>).body
      : "";
    const summary = stripHtmlAndControl(String(latestUpdate ?? ""), MAX_SUMMARY_LEN);
    const comps = Array.isArray(obj.components)
      ? obj.components
          .map((c) => (c && typeof c === "object" ? String((c as Record<string, unknown>).name ?? "") : ""))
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
  const parsed = JSON.parse(body) as { status?: { indicator?: unknown; description?: unknown } };
  const indicator = typeof parsed.status?.indicator === "string" ? parsed.status.indicator.toLowerCase() : "none";
  if (indicator === "none" || indicator === "") return [];
  const desc = stripHtmlAndControl(String(parsed.status?.description ?? "Service advisory"), MAX_TITLE_LEN);
  const { vendorId, incidentId } = makeIncidentId(service.slug, `status-${indicator}`);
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
      started_at_ms: nowMs,
      updated_at_ms: nowMs,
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
  const parsed = JSON.parse(body) as { active_incidents?: unknown[] };
  const list = Array.isArray(parsed.active_incidents) ? parsed.active_incidents : [];
  const out: NormalizedIncident[] = [];
  for (const item of list.slice(0, 20)) {
    if (typeof item !== "object" || item === null) continue;
    const obj = item as Record<string, unknown>;
    const rawId = String(obj.id ?? obj.title ?? "slack");
    const { vendorId, incidentId } = makeIncidentId(service.slug, rawId);
    const title = stripHtmlAndControl(String(obj.title ?? "Slack advisory"), MAX_TITLE_LEN) || "Slack advisory";
    const notes = Array.isArray(obj.notes) ? obj.notes : [];
    const latestNote = notes[0] && typeof notes[0] === "object"
      ? String((notes[0] as Record<string, unknown>).body ?? "")
      : "";
    const summary = stripHtmlAndControl(latestNote, MAX_SUMMARY_LEN);
    const vendorUrl = validateHttpsUrl(String(obj.url ?? ""), service.allowed_hosts) ?? service.official_status_url;
    out.push({
      incident_id: incidentId,
      slug: service.slug,
      vendor_incident_id: vendorId,
      title,
      summary,
      impact: String(obj.type ?? "").toLowerCase() === "outage" ? "partial_outage" : "degraded",
      status: stripHtmlAndControl(String(obj.status ?? "active"), 40) || "active",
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
  const parsed = JSON.parse(body) as {
    largestatus?: unknown;
    message?: unknown;
    time?: unknown;
    statuses?: Record<string, unknown>;
  };
  const large = typeof parsed.largestatus === "string" ? parsed.largestatus.toLowerCase() : "up";
  const statuses = parsed.statuses && typeof parsed.statuses === "object" ? parsed.statuses : {};
  const impacted = Object.entries(statuses).filter(([, v]) => typeof v === "string" && v.toLowerCase() !== "up");
  if (large === "up" && impacted.length === 0) return [];
  const msg = stripHtmlAndControl(String(parsed.message ?? "Stripe service advisory"), MAX_SUMMARY_LEN);
  const compList = impacted.map(([k, v]) => `${k}: ${String(v)}`).join(", ");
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
    };
  }
}
