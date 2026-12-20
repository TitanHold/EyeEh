/**
 * JSON snapshot builders for EyeEh's zero-Worker R2 static artifacts.
 * Enforces RFC 9111 Cache-Control headers (E4), 0-to-null link_only sentinels (E10),
 * and public-only catalog projection without internal polling metadata.
 */

import { BREACH_SOURCES } from "../adapters/breach-feeds.ts";
import { STATUS_RANK } from "../catalog.ts";
import { toHourBucketMs } from "../d1-ledger.ts";
import { deriveCaImpacted, validateHttpsUrl } from "../sanitize.ts";
import type {
  AiOutageAnalysis,
  BreachRow,
  CanonicalStatus,
  DailyRollupRow,
  FeedHealthEntry,
  FeedSyncStateRow,
  HourlyRollupRow,
  IncidentImpact,
  IncidentRow,
  IncidentSource,
  ServiceConfig,
  ServiceStateRow,
  ServicesCatalog,
} from "../types.ts";

/** RFC 9111 Cache-Control for fast-changing artifacts (/v1/status.json, /feed.xml). */
export const CACHE_CONTROL_FAST =
  "public, max-age=60, stale-while-revalidate=300, stale-if-error=86400";

/** RFC 9111 Cache-Control for slower artifacts (history, incidents, catalog, badges). */
export const CACHE_CONTROL_SLOW =
  "public, max-age=300, stale-while-revalidate=900, stale-if-error=86400";

const HOUR_MS = 3_600_000;
const HOURS_24 = 24;
const MAX_INCIDENTS_ARTIFACT = 200;
const STABLE_EMPTY_ISO = "2026-01-01T00:00:00.000Z";
const STABLE_CATALOG_ISO = "2026-12-19T00:00:00.000Z";

export interface PublicIncident {
  incident_id: string;
  slug: string;
  vendor_incident_id: string;
  title: string;
  summary: string;
  impact: IncidentImpact;
  status: string;
  source: IncidentSource;
  vendor_url: string;
  regions: string[];
  ca_impacted: boolean;
  started_at: string;
  updated_at: string;
  resolved_at: string | null;
  ai_analysis: AiOutageAnalysis | null;
}

export interface BreachesJsonInput {
  breaches: readonly BreachRow[];
  generatedAtMs?: number;
  feedSyncStates?: readonly FeedSyncStateRow[];
}

export interface HourlyBar {
  hour: string;
  status: CanonicalStatus | "no_data";
  checks_total: number;
  checks_operational: number;
  checks_degraded: number;
  checks_outage: number;
  checks_maintenance: number;
  checks_unknown: number;
  uptime_pct: number | null;
}

export interface StatusJsonInput {
  catalog: ServicesCatalog;
  states: ReadonlyMap<string, ServiceStateRow>;
  incidents: readonly IncidentRow[];
  hourly24h: readonly HourlyRollupRow[];
  generatedAtMs: number;
}

export interface History24hJsonInput {
  catalog: ServicesCatalog;
  hourly24h: readonly HourlyRollupRow[];
  generatedAtMs: number;
}

export interface History90dJsonInput {
  catalog: ServicesCatalog;
  daily90d: readonly DailyRollupRow[];
  generatedAtMs: number;
}

export interface IncidentsJsonInput {
  catalog: ServicesCatalog;
  incidents: readonly IncidentRow[];
  generatedAtMs?: number;
}

export interface CatalogJsonInput {
  catalog: ServicesCatalog;
  generatedAtMs?: number;
}

function parseJsonStringArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter((item): item is string => typeof item === "string");
    }
  } catch {
    // Ignore malformed JSON.
  }
  return [];
}

function parseRegionSummary(raw: string): Record<string, string> {
  try {
    const parsed = JSON.parse(raw) as unknown;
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
    // Ignore malformed JSON.
  }
  return {};
}

function computeUptimePct(
  checksTotal: number,
  checksOperational: number,
  checksMaintenance: number,
): number | null {
  if (checksTotal <= 0) {
    return null;
  }
  const healthy = Math.min(checksTotal, Math.max(0, checksOperational + checksMaintenance));
  return Math.round((healthy / checksTotal) * 10_000) / 100;
}

function toIsoOrNull(epochMs: number): string | null {
  if (!Number.isFinite(epochMs) || epochMs <= 0) {
    return null;
  }
  return new Date(epochMs).toISOString();
}

function parseAiAnalysis(raw: string | null | undefined): AiOutageAnalysis | null {
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as unknown;
    return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
      ? (parsed as AiOutageAnalysis)
      : null;
  } catch {
    return null;
  }
}

function toPublicIncident(
  inc: IncidentRow,
  svc: ServiceConfig | undefined,
): PublicIncident {
  const regions = parseJsonStringArray(inc.regions_json);
  const caImpacted = svc ? deriveCaImpacted(svc.region_filters, regions) : true;
  const fallbackUrl = svc?.official_status_url ?? "https://eyeeh.titanhold.ca/";
  const vendorUrl = svc
    ? (validateHttpsUrl(inc.vendor_url, svc.allowed_hosts) ?? fallbackUrl)
    : fallbackUrl;

  return {
    incident_id: inc.incident_id,
    slug: inc.slug,
    vendor_incident_id: inc.vendor_incident_id,
    title: inc.title,
    summary: inc.summary,
    impact: inc.impact,
    status: inc.status,
    source: inc.source === "vendor_advisory" ? "vendor_advisory" : "platform_probe",
    vendor_url: vendorUrl,
    regions,
    ca_impacted: caImpacted,
    started_at: new Date(inc.started_at_ms).toISOString(),
    updated_at: new Date(inc.updated_at_ms).toISOString(),
    resolved_at: inc.resolved_at_ms === null ? null : new Date(inc.resolved_at_ms).toISOString(),
    ai_analysis: parseAiAnalysis(inc.ai_analysis_json),
  };
}

function indexHourlyBySlug(
  hourly24h: readonly HourlyRollupRow[],
): Map<string, Map<number, HourlyRollupRow>> {
  const map = new Map<string, Map<number, HourlyRollupRow>>();
  for (const row of hourly24h) {
    let byHour = map.get(row.slug);
    if (!byHour) {
      byHour = new Map<number, HourlyRollupRow>();
      map.set(row.slug, byHour);
    }
    byHour.set(row.hour_bucket_ms, row);
  }
  return map;
}

function buildBars24h(
  isLinkOnly: boolean,
  byHour: ReadonlyMap<number, HourlyRollupRow> | undefined,
  endBucketMs: number,
): { bars: HourlyBar[]; uptime24hPct: number | null } {
  const bars: HourlyBar[] = [];
  let sumTotal = 0;
  let sumOp = 0;
  let sumMaint = 0;

  for (let i = HOURS_24 - 1; i >= 0; i -= 1) {
    const bucketMs = endBucketMs - i * HOUR_MS;
    const row = byHour?.get(bucketMs);
    if (isLinkOnly) {
      bars.push({
        hour: new Date(bucketMs).toISOString(),
        status: "link_only",
        checks_total: 0,
        checks_operational: 0,
        checks_degraded: 0,
        checks_outage: 0,
        checks_maintenance: 0,
        checks_unknown: 0,
        uptime_pct: null,
      });
      continue;
    }
    if (!row || row.checks_total <= 0) {
      bars.push({
        hour: new Date(bucketMs).toISOString(),
        status: "no_data",
        checks_total: 0,
        checks_operational: 0,
        checks_degraded: 0,
        checks_outage: 0,
        checks_maintenance: 0,
        checks_unknown: 0,
        uptime_pct: null,
      });
      continue;
    }
    sumTotal += row.checks_total;
    sumOp += row.checks_operational;
    sumMaint += row.checks_maintenance;
    bars.push({
      hour: new Date(bucketMs).toISOString(),
      status: row.worst_status,
      checks_total: row.checks_total,
      checks_operational: row.checks_operational,
      checks_degraded: row.checks_degraded,
      checks_outage: row.checks_outage,
      checks_maintenance: row.checks_maintenance,
      checks_unknown: row.checks_unknown,
      uptime_pct: computeUptimePct(
        row.checks_total,
        row.checks_operational,
        row.checks_maintenance,
      ),
    });
  }

  return {
    bars,
    uptime24hPct: isLinkOnly ? null : computeUptimePct(sumTotal, sumOp, sumMaint),
  };
}

/** Builds self-contained primary snapshot (/v1/status.json). */
export function buildStatusJson(input: StatusJsonInput): Record<string, unknown> {
  const { catalog, states, incidents, hourly24h, generatedAtMs } = input;
  const serviceMap = new Map<string, ServiceConfig>(
    catalog.services.map((svc) => [svc.slug, svc]),
  );
  const hourlyIndex = indexHourlyBySlug(hourly24h);
  const endBucketMs = toHourBucketMs(generatedAtMs);

  const activeBySlug = new Map<string, PublicIncident[]>();
  let totalActiveIncidents = 0;
  let activeVendorAdvisories = 0;
  let caImpactedIncidents = 0;
  const caImpactedSlugs = new Set<string>();

  for (const inc of incidents) {
    if (inc.resolved_at_ms !== null) {
      continue;
    }
    const pub = toPublicIncident(inc, serviceMap.get(inc.slug));
    let list = activeBySlug.get(inc.slug);
    if (!list) {
      list = [];
      activeBySlug.set(inc.slug, list);
    }
    list.push(pub);
    totalActiveIncidents += 1;
    if (pub.source === "vendor_advisory") {
      activeVendorAdvisories += 1;
    }
    if (pub.ca_impacted) {
      caImpactedIncidents += 1;
      caImpactedSlugs.add(inc.slug);
    }
  }

  const summary = {
    total: catalog.services.length,
    operational: 0,
    degraded: 0,
    partial_outage: 0,
    major_outage: 0,
    maintenance: 0,
    unknown: 0,
    link_only: 0,
    active_incidents: totalActiveIncidents,
    active_vendor_advisories: activeVendorAdvisories,
    ca_impacted_incidents: caImpactedIncidents,
  };

  let globalStatus: CanonicalStatus = "operational";
  let polledCount = 0;

  const servicesOut = catalog.services.map((svc) => {
    const isLinkOnly = svc.adapter === "official_link_only";
    const row = states.get(svc.slug);
    const status: CanonicalStatus = isLinkOnly ? "link_only" : (row?.status ?? "unknown");
    const statusDetail = isLinkOnly
      ? "See official vendor portal (BGP/network metadata tracked)"
      : (row?.status_detail || "Awaiting first check");

    summary[status] += 1;
    if (!isLinkOnly) {
      polledCount += 1;
      if (STATUS_RANK[status] > STATUS_RANK[globalStatus]) {
        globalStatus = status;
      }
    }

    const lastCheckedAt = isLinkOnly ? null : toIsoOrNull(row?.last_checked_at_ms ?? 0);
    const lastChangedAt = isLinkOnly ? null : toIsoOrNull(row?.last_changed_at_ms ?? 0);
    const { bars, uptime24hPct } = buildBars24h(
      isLinkOnly,
      hourlyIndex.get(svc.slug),
      endBucketMs,
    );

    return {
      slug: svc.slug,
      display_name: svc.display_name,
      category: svc.category,
      status,
      status_detail: statusDetail,
      canadian_focus: svc.canadian_focus,
      official_status_url: svc.official_status_url,
      adapter: svc.adapter,
      probe_endpoint: svc.probe_endpoint,
      probe_type: svc.probe_type,
      probe_docs_url: svc.probe_docs_url,
      has_vendor_advisory_feed: svc.advisory_config !== null,
      active_advisories_count: (activeBySlug.get(svc.slug) ?? []).filter(
        (i) => i.source === "vendor_advisory",
      ).length,
      latency_ms: isLinkOnly ? null : (row?.last_latency_ms ?? null),
      http_status: isLinkOnly ? null : (row?.last_http_status ?? null),
      network: svc.network,
      region_filters: [...svc.region_filters],
      region_summary: isLinkOnly ? {} : parseRegionSummary(row?.region_summary_json ?? "{}"),
      last_checked_at: lastCheckedAt,
      last_changed_at: lastChangedAt,
      uptime_24h_pct: uptime24hPct,
      bars_24h: bars,
      active_incidents: activeBySlug.get(svc.slug) ?? [],
    };
  });

  if (polledCount === 0) {
    globalStatus = "unknown";
  }

  return {
    schema_version: 4,
    generated_at: new Date(generatedAtMs).toISOString(),
    global_status: globalStatus,
    ca_impacted_count: caImpactedSlugs.size,
    summary,
    services: servicesOut,
  };
}

/** Builds rolling 24-hour per-service hourly rollup snapshot (/v1/history-24h.json). */
export function buildHistory24hJson(input: History24hJsonInput): Record<string, unknown> {
  const { catalog, hourly24h, generatedAtMs } = input;
  const hourlyIndex = indexHourlyBySlug(hourly24h);
  const endBucketMs = toHourBucketMs(generatedAtMs);
  const services: Record<string, { uptime_24h_pct: number | null; bars_24h: HourlyBar[] }> = {};

  for (const svc of catalog.services) {
    const isLinkOnly = svc.adapter === "official_link_only";
    const { bars, uptime24hPct } = buildBars24h(
      isLinkOnly,
      hourlyIndex.get(svc.slug),
      endBucketMs,
    );
    services[svc.slug] = {
      uptime_24h_pct: uptime24hPct,
      bars_24h: bars,
    };
  }

  return {
    schema_version: 4,
    generated_at: new Date(generatedAtMs).toISOString(),
    window_hours: HOURS_24,
    services,
  };
}

/** Builds 90-day daily rollup snapshot (/v1/history-90d.json). */
export function buildHistory90dJson(input: History90dJsonInput): Record<string, unknown> {
  const { catalog, daily90d, generatedAtMs } = input;
  const bySlug = new Map<string, DailyRollupRow[]>();
  for (const row of daily90d) {
    let list = bySlug.get(row.slug);
    if (!list) {
      list = [];
      bySlug.set(row.slug, list);
    }
    list.push(row);
  }

  const services: Record<
    string,
    {
      uptime_90d_pct: number | null;
      days: Array<{
        utc_day: string;
        status: CanonicalStatus;
        checks_total: number;
        checks_operational: number;
        checks_degraded: number;
        checks_outage: number;
        checks_maintenance: number;
        checks_unknown: number;
        uptime_pct: number | null;
      }>;
    }
  > = {};

  for (const svc of catalog.services) {
    const rows = bySlug.get(svc.slug) ?? [];
    rows.sort((a, b) => a.utc_day.localeCompare(b.utc_day));
    let sumTotal = 0;
    let sumOp = 0;
    let sumMaint = 0;
    const days = rows.map((row) => {
      sumTotal += row.checks_total;
      sumOp += row.checks_operational;
      sumMaint += row.checks_maintenance;
      return {
        utc_day: row.utc_day,
        status: row.worst_status,
        checks_total: row.checks_total,
        checks_operational: row.checks_operational,
        checks_degraded: row.checks_degraded,
        checks_outage: row.checks_outage,
        checks_maintenance: row.checks_maintenance,
        checks_unknown: row.checks_unknown,
        uptime_pct: computeUptimePct(
          row.checks_total,
          row.checks_operational,
          row.checks_maintenance,
        ),
      };
    });
    services[svc.slug] = {
      uptime_90d_pct:
        svc.adapter === "official_link_only"
          ? null
          : computeUptimePct(sumTotal, sumOp, sumMaint),
      days,
    };
  }

  return {
    schema_version: 4,
    generated_at: new Date(generatedAtMs).toISOString(),
    window_days: 90,
    services,
  };
}

/**
 * Builds public incident archive (/v1/incidents.json), capped at 200 items.
 * Uses deterministic max(updated_at_ms) when generatedAtMs is omitted so unchanged
 * archives keep identical SHA-256 digests and skip R2 PUTs.
 */
export function buildIncidentsJson(input: IncidentsJsonInput): Record<string, unknown> {
  const { catalog, incidents, generatedAtMs } = input;
  const serviceMap = new Map<string, ServiceConfig>(
    catalog.services.map((svc) => [svc.slug, svc]),
  );

  const sorted = [...incidents]
    .sort((a, b) => {
      if (b.updated_at_ms !== a.updated_at_ms) {
        return b.updated_at_ms - a.updated_at_ms;
      }
      return a.incident_id.localeCompare(b.incident_id);
    })
    .slice(0, MAX_INCIDENTS_ARTIFACT);

  const maxUpdatedMs = sorted.reduce(
    (max, inc) => (inc.updated_at_ms > max ? inc.updated_at_ms : max),
    0,
  );
  const generatedAt =
    generatedAtMs !== undefined
      ? new Date(generatedAtMs).toISOString()
      : maxUpdatedMs > 0
        ? new Date(maxUpdatedMs).toISOString()
        : STABLE_EMPTY_ISO;

  return {
    schema_version: 4,
    generated_at: generatedAt,
    count: sorted.length,
    incidents: sorted.map((inc) => toPublicIncident(inc, serviceMap.get(inc.slug))),
  };
}

const BREACH_DEDUP_PRIORITY: Readonly<Record<string, number>> = {
  hibp: 3,
  xposedornot: 2,
  ransomlook_leaks: 1,
  ransomfeed: 2,
  ransomware_live: 1,
};

function normalizeEntityKey(raw: string): string {
  return raw
    .toLowerCase()
    .replace(/\([^)]*\)/g, " ")
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .replace(/\s+(inc|ltd|corp|corporation|llc|llp|group|co|company)$/i, "")
    .replace(/\s+/g, "");
}

function normalizeDomainKey(raw: string | null | undefined): string {
  if (!raw) return "";
  return raw.trim().toLowerCase().replace(/^www\./, "").replace(/\/.*$/, "");
}

/**
 * Builds public Canadian entity breaches & cyber advisories feed (/v1/breaches.json).
 * Deduplicates overlapping incidents across sources while recording corroborated_by.
 * Includes mandatory CC BY 4.0 attribution for Have I Been Pwned.
 */
export function buildBreachesJson(input: BreachesJsonInput): Record<string, unknown> {
  const { breaches, generatedAtMs, feedSyncStates } = input;
  const maxUpdatedMs = breaches.reduce(
    (max, b) => (b.reported_at_ms > max ? b.reported_at_ms : max),
    0,
  );
  const generatedAt =
    generatedAtMs !== undefined
      ? new Date(generatedAtMs).toISOString()
      : maxUpdatedMs > 0
        ? new Date(maxUpdatedMs).toISOString()
        : STABLE_EMPTY_ISO;

  // First pass: merge overlapping entries across sources, tracking corroborated_by.
  interface MergedBreach {
    row: BreachRow;
    corroboratedBy: Set<string>;
  }
  const mergedList: MergedBreach[] = [];
  const keyToMerged = new Map<string, MergedBreach>();
  const domainOnlyToMerged = new Map<string, MergedBreach>();

  const isBreachOrLeakSource = (s: string): boolean =>
    s === "hibp" || s === "xposedornot" || s === "ransomlook_leaks";

  const sortOrder = [...breaches].sort((a, b) => {
    const pa = BREACH_DEDUP_PRIORITY[a.source] ?? 0;
    const pb = BREACH_DEDUP_PRIORITY[b.source] ?? 0;
    if (pb !== pa) return pb - pa;
    return b.reported_at_ms - a.reported_at_ms;
  });

  for (const b of sortOrder) {
    const isoDate = new Date(b.reported_at_ms).toISOString();
    const dateStr = b.breach_date || isoDate.slice(0, 10);
    let dedupKey: string | null = null;
    const domKey = normalizeDomainKey(b.domain);

    if (b.verification === "ransomware_claim") {
      const entityKey = normalizeEntityKey(b.entity_name);
      if (entityKey) {
        dedupKey = `rc:${entityKey}:${dateStr.slice(0, 7)}`;
      }
    } else if (isBreachOrLeakSource(b.source) && domKey) {
      if (b.source === "ransomlook_leaks" && b.breach_date === null) {
        const existingByDomain = domainOnlyToMerged.get(domKey);
        if (existingByDomain) {
          if (existingByDomain.row.source !== b.source) {
            existingByDomain.corroboratedBy.add(b.source);
          }
          if (!existingByDomain.row.ai_summary && b.ai_summary) {
            existingByDomain.row = { ...existingByDomain.row, ai_summary: b.ai_summary };
          }
          continue;
        }
      } else {
        dedupKey = `bd:${domKey}:${dateStr.slice(0, 4)}`;
      }
    }

    if (dedupKey && keyToMerged.has(dedupKey)) {
      const existing = keyToMerged.get(dedupKey)!;
      if (existing.row.source !== b.source) {
        existing.corroboratedBy.add(b.source);
      }
      if (!existing.row.ai_summary && b.ai_summary) {
        existing.row = { ...existing.row, ai_summary: b.ai_summary };
      }
      continue;
    }

    const entry: MergedBreach = { row: b, corroboratedBy: new Set<string>() };
    mergedList.push(entry);
    if (dedupKey) {
      keyToMerged.set(dedupKey, entry);
    }
    if (isBreachOrLeakSource(b.source) && domKey && !domainOnlyToMerged.has(domKey)) {
      domainOnlyToMerged.set(domKey, entry);
    }
  }

  mergedList.sort((a, b) => b.row.reported_at_ms - a.row.reported_at_ms);

  let canadianTotal = 0;
  let confirmedBreaches = 0;
  let dataLeaks = 0;
  let ransomwareClaims = 0;
  let newsReports = 0;
  let cyberAdvisories = 0;
  let exploitedCves = 0;
  const entryCountsBySource = new Map<string, number>();
  const out = mergedList.map(({ row: b, corroboratedBy }) => {
    const isCanadian = Boolean(b.is_canadian);
    if (isCanadian) canadianTotal += 1;
    if (b.verification === "confirmed_breach") confirmedBreaches += 1;
    else if (b.verification === "data_leak") dataLeaks += 1;
    else if (b.verification === "ransomware_claim") ransomwareClaims += 1;
    else if (b.verification === "news_report") newsReports += 1;
    else if (b.verification === "exploited_cve") exploitedCves += 1;
    else cyberAdvisories += 1;
    entryCountsBySource.set(b.source, (entryCountsBySource.get(b.source) ?? 0) + 1);
    return {
      breach_id: b.breach_id,
      source: b.source,
      corroborated_by: [...corroboratedBy].sort(),
      entity_name: b.entity_name,
      domain: b.domain,
      title: b.title,
      summary: b.summary,
      breach_date: b.breach_date,
      reported_at: new Date(b.reported_at_ms).toISOString(),
      pwn_count: b.pwn_count,
      data_classes: parseJsonStringArray(b.data_classes_json),
      sector: b.sector,
      severity: b.severity,
      verification: b.verification,
      is_canadian: isCanadian,
      reference_url: b.reference_url,
      attribution: b.attribution,
      ai_summary: b.ai_summary,
    };
  });

  const syncByKey = new Map<string, FeedSyncStateRow>();
  if (feedSyncStates) {
    for (const s of feedSyncStates) {
      syncByKey.set(s.feed_key, s);
    }
  }
  const feedHealth: FeedHealthEntry[] = BREACH_SOURCES.map((s) => {
    const sync = syncByKey.get(s.key);
    return {
      key: s.key,
      source: s.source,
      name: s.name,
      last_synced_at: sync ? toIsoOrNull(sync.last_synced_at_ms) : null,
      last_status: sync ? sync.last_status : null,
      entry_count: entryCountsBySource.get(s.source) ?? 0,
    };
  });

  return {
    schema_version: 4,
    generated_at: generatedAt,
    attribution_notice:
      "Breach, leak, and advisory data includes Have I Been Pwned (https://haveibeenpwned.com, CC BY 4.0), XposedOrNot (xposedornot.com), Ransomfeed (ransomfeed.it, unverified threat-actor claims), Ransomware.live (unverified threat-actor claims), CIRCL RansomLook (ransomlook.io), DataBreaches.net, The Record, Canadian Centre for Cyber Security (cyber.gc.ca), OIPC Alberta (oipc.ab.ca), and CISA KEV (cisa.gov).",
    sources: BREACH_SOURCES.map((s) => ({
      key: s.key,
      source: s.source,
      name: s.name,
      homepage: s.homepage,
      license: s.license,
    })),
    feed_health: feedHealth,
    counts: {
      total: out.length,
      canadian_total: canadianTotal,
      confirmed_breaches: confirmedBreaches,
      data_leaks: dataLeaks,
      ransomware_claims: ransomwareClaims,
      news_reports: newsReports,
      cyber_advisories: cyberAdvisories,
      exploited_cves: exploitedCves,
    },
    breaches: out,
  };
}

/**
 * Builds public catalog projection (/v1/catalog.json).
 * Strictly omits internal fields: shard, allowed_hosts, probe_config, advisory_config, notes.
 */
export function buildCatalogJson(input: CatalogJsonInput): Record<string, unknown> {
  const { catalog, generatedAtMs } = input;
  return {
    schema_version: catalog.schema_version,
    generated_at:
      generatedAtMs !== undefined
        ? new Date(generatedAtMs).toISOString()
        : STABLE_CATALOG_ISO,
    published_artifacts: [...catalog.published_artifacts],
    link_only_policy: catalog.link_only_policy,
    services: catalog.services.map((svc) => ({
      slug: svc.slug,
      display_name: svc.display_name,
      category: svc.category,
      canadian_focus: svc.canadian_focus,
      official_status_url: svc.official_status_url,
      adapter: svc.adapter,
      probe_endpoint: svc.probe_endpoint,
      probe_type: svc.probe_type,
      probe_docs_url: svc.probe_docs_url,
      has_vendor_advisory_feed: svc.advisory_config !== null,
      network: svc.network,
      region_filters: [...svc.region_filters],
    })),
  };
}
