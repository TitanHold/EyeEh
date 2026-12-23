/**
 * Open Canadian network health collector (zero API keys required, zero bgp.he.net scraping).
 *
 * Pulls coalesced BGP, active probing, probe connectivity, IXP, and DNS/DNSSEC health
 * from open public APIs under strict E3/E6/E10 quarantine & pacing bounds:
 *  - DoH DNS/DNSSEC (15m): Cloudflare 1.1.1.1 JSON, Google 8.8.8.8 JSON, CIRA Canadian Shield & Quad9 9.9.9.9 RFC 8484 wireformat
 *  - IODA Georgia Tech (30m): batched BGP /24 + ping-slash24 signals & CA outage events
 *  - RIPE Atlas (60m): CA connected/disconnected probes & anchors per ASN
 *  - RIPEstat (6h country stats; rotating 2h/ASN as-overview + best-effort routing-status; sourceapp=eyeeh-titanhold)
 *  - PeeringDB (24h): Canadian Internet Exchange Points (TorIX, ONIX, YYCIX, CANIX, VANIX, MBIX, etc.)
 */

import {
  CANADIAN_NETWORKS,
  CANADIAN_NETWORKS_BY_ASN,
  DNS_RESOLVER_PROBES,
} from "../network-registry.ts";
import type { DnsResolverProbeEntry } from "../network-registry.ts";
import {
  QuarantineError,
  fetchQuarantined,
  fetchQuarantinedBytes,
} from "../quarantine-fetch.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  safeRfc4151IdSync,
  stripHtmlAndControl,
  validatePublicHttpsUrl,
} from "../sanitize.ts";
import type {
  BreachSeverity,
  FeedSyncStateRow,
  FetchLike,
  NetworkDnsStateRow,
  NetworkEventRow,
  NetworkHealthStatus,
  NetworkIspStateRow,
  NetworkMetaRow,
} from "../types.ts";

export const MAX_NETWORK_FETCHES_PER_TICK = 4;

const SOURCE_APP = "eyeeh-titanhold";
const CADENCE_DOH_MS = 15 * 60_000;
const CADENCE_IODA_MS = 45 * 60_000;
const CADENCE_ATLAS_MS = 60 * 60_000;
const CADENCE_RIPESTAT_COUNTRY_MS = 6 * 60 * 60_000;
const CADENCE_RIPESTAT_ASN_MS = 6 * 60 * 60_000;
const CADENCE_PEERINGDB_IX_MS = 24 * 60 * 60_000;
const IODA_LOOKBACK_SEC = 6 * 3600;
const IODA_EVENTS_LOOKBACK_SEC = 7 * 86_400;

const ALLOWED_DOH_HOSTS_MAP: ReadonlyMap<string, readonly string[]> = new Map(
  DNS_RESOLVER_PROBES.map((r) => [r.key, r.allowed_hosts]),
);
const IODA_HOSTS = ["api.ioda.inetintel.cc.gatech.edu"] as const;
const ATLAS_HOSTS = ["atlas.ripe.net"] as const;
const RIPESTAT_HOSTS = ["stat.ripe.net"] as const;
const PEERINGDB_HOSTS = ["www.peeringdb.com"] as const;

export const IODA_ATTRIBUTION =
  "IODA (Internet Outage Detection and Analysis, Georgia Tech) — This data is Copyright (c) 2021-2026 Georgia Tech Research Corporation. All Rights Reserved.";

export interface CaCountryStats {
  country: "CA";
  asns_ris: number | null;
  asns_stats: number | null;
  v4_prefixes_ris: number | null;
  v6_prefixes_ris: number | null;
  stats_date: string | null;
  history: Array<{
    date: string;
    asns_ris: number | null;
    v4_prefixes_ris: number | null;
    v6_prefixes_ris: number | null;
  }>;
}

export interface CaIxpEntry {
  id: number;
  name: string;
  city: string;
  net_count: number;
  website: string | null;
}

export interface AtlasCaSummary {
  connected_total: number;
  disconnected_total: number | null;
  anchors_connected: number;
  anchors_disconnected: number | null;
  top_asns: Array<{ asn: number; connected: number; disconnected: number; anchors: number }>;
}

export interface NetworkSyncResult {
  ispUpdates: NetworkIspStateRow[];
  dnsUpdates: NetworkDnsStateRow[];
  eventUpdates: NetworkEventRow[];
  metaUpdates: NetworkMetaRow[];
  syncUpdates: FeedSyncStateRow[];
  fetchedSources: string[];
  failedSources: string[];
  fetchCount: number;
}

function buildEmptyIspRow(asn: number, nowMs: number): NetworkIspStateRow {
  const entry = CANADIAN_NETWORKS_BY_ASN.get(asn);
  return {
    asn,
    slug: entry?.slug ?? `as${asn}`,
    name: entry?.name ?? `AS${asn}`,
    tier: entry?.tier ?? "independent",
    region: entry?.region ?? "Canada",
    announced: null,
    holder: null,
    v4_prefixes_ris: null,
    v6_prefixes_ris: null,
    v4_ips: null,
    v6_48s: null,
    ris_peers_v4_seeing: null,
    ris_peers_v4_total: null,
    ris_peers_v6_seeing: null,
    ris_peers_v6_total: null,
    observed_neighbours: null,
    ioda_bgp_latest: null,
    ioda_bgp_baseline: null,
    ioda_ping_latest: null,
    atlas_probes_connected: null,
    atlas_probes_disconnected: null,
    atlas_anchors: null,
    last_ripestat_at_ms: null,
    last_ioda_at_ms: null,
    last_atlas_at_ms: null,
    status: "unknown",
    status_detail: "Awaiting telemetry",
    updated_at_ms: nowMs,
  };
}

function computeMedian(values: readonly number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/**
 * Computes conservative ISP telemetry health from RIPEstat + IODA BGP visibility.
 * Never flags outages on trailing null pending buckets.
 */
export function deriveIspStatus(row: {
  announced: number | null;
  ioda_bgp_latest: number | null;
  ioda_bgp_baseline: number | null;
  ris_peers_v4_seeing: number | null;
  ris_peers_v4_total: number | null;
}): { status: NetworkHealthStatus; detail: string } {
  if (row.announced === 0) {
    const iodaHealthy =
      row.ioda_bgp_latest !== null &&
      row.ioda_bgp_baseline !== null &&
      row.ioda_bgp_baseline >= 1 &&
      row.ioda_bgp_latest / row.ioda_bgp_baseline >= 0.85;
    const risHealthy =
      row.ris_peers_v4_seeing !== null &&
      row.ris_peers_v4_total !== null &&
      row.ris_peers_v4_total >= 50 &&
      row.ris_peers_v4_seeing / row.ris_peers_v4_total >= 0.85;
    if (iodaHealthy || risHealthy) {
      const reason = iodaHealthy
        ? `IODA BGP /24 visibility (${Math.round(row.ioda_bgp_latest!)} vs ${Math.round(row.ioda_bgp_baseline!)})`
        : `RIS peer visibility (${row.ris_peers_v4_seeing}/${row.ris_peers_v4_total} v4 peers)`;
      return {
        status: "unknown",
        detail: `RIPEstat reports unannounced, contradicted by ${reason}`,
      };
    }
    return { status: "major_outage", detail: "Not announced in RIPEstat global RIS view" };
  }
  if (
    row.ioda_bgp_latest !== null &&
    row.ioda_bgp_baseline !== null &&
    row.ioda_bgp_baseline >= 10
  ) {
    const ratio = row.ioda_bgp_latest / row.ioda_bgp_baseline;
    const dropPct = Math.round((1 - ratio) * 100);
    if (ratio < 0.4) {
      return {
        status: "major_outage",
        detail: `IODA BGP /24 visibility ${dropPct}% below 6h baseline (${Math.round(row.ioda_bgp_latest)} vs ${Math.round(row.ioda_bgp_baseline)})`,
      };
    }
    if (ratio < 0.7) {
      return {
        status: "partial_outage",
        detail: `IODA BGP /24 visibility ${dropPct}% below 6h baseline (${Math.round(row.ioda_bgp_latest)} vs ${Math.round(row.ioda_bgp_baseline)})`,
      };
    }
    if (ratio < 0.85) {
      return {
        status: "degraded",
        detail: `IODA BGP /24 visibility down ${dropPct}% vs 6h baseline (${Math.round(row.ioda_bgp_latest)} vs ${Math.round(row.ioda_bgp_baseline)})`,
      };
    }
  }
  if (
    row.ris_peers_v4_seeing !== null &&
    row.ris_peers_v4_total !== null &&
    row.ris_peers_v4_total >= 50
  ) {
    const peerRatio = row.ris_peers_v4_seeing / row.ris_peers_v4_total;
    if (peerRatio < 0.6) {
      return {
        status: "partial_outage",
        detail: `Reduced RIS peer visibility (${row.ris_peers_v4_seeing}/${row.ris_peers_v4_total} v4 peers)`,
      };
    }
    if (peerRatio < 0.85) {
      return {
        status: "degraded",
        detail: `Partial RIS peer visibility (${row.ris_peers_v4_seeing}/${row.ris_peers_v4_total} v4 peers)`,
      };
    }
  }
  if (row.announced === 1 || row.ioda_bgp_latest !== null || row.ris_peers_v4_seeing !== null) {
    return { status: "operational", detail: "BGP routes announced and visible" };
  }
  return { status: "unknown", detail: "Awaiting telemetry" };
}

/** Parses an RFC 8484 binary DNS message header (12 bytes minimum) without any dependencies. */
export function parseDnsWireHeader(bytes: Uint8Array): {
  rcode: number;
  ad: boolean;
  truncated: boolean;
  answerCount: number;
} | null {
  if (bytes.byteLength < 12) return null;
  const flags = (bytes[2] << 8) | bytes[3];
  const isResponse = (flags & 0x8000) !== 0;
  if (!isResponse) return null;
  const rcode = flags & 0x000f;
  const ad = (flags & 0x0020) !== 0;
  const truncated = (flags & 0x0200) !== 0;
  const answerCount = (bytes[6] << 8) | bytes[7];
  return { rcode, ad, truncated, answerCount };
}

export function parseDohJsonResponse(
  resolver: DnsResolverProbeEntry,
  jsonBody: string,
  httpStatus: number,
  latencyMs: number,
  nowMs: number,
): NetworkDnsStateRow {
  try {
    const obj = JSON.parse(jsonBody) as Record<string, unknown>;
    const dnsStatus = typeof obj.Status === "number" ? Math.trunc(obj.Status) : -1;
    const ad = obj.AD === true ? 1 : 0;
    const answers = Array.isArray(obj.Answer) ? obj.Answer.length : 0;
    const ok = dnsStatus === 0 && answers > 0;
    const status: NetworkDnsStateRow["status"] = !ok
      ? "major_outage"
      : latencyMs > 1500
        ? "degraded"
        : "operational";
    return {
      resolver_key: resolver.key,
      label: resolver.label,
      provider: resolver.provider,
      endpoint_url: resolver.endpoint_url,
      protocol: resolver.protocol,
      target_qname: resolver.target_qname,
      target_qtype: resolver.target_qtype,
      status,
      latency_ms: Math.max(0, Math.round(latencyMs)),
      http_status: httpStatus,
      dns_status: dnsStatus,
      dnssec_ad: ad,
      answer_count: answers,
      status_detail: ok
        ? `NOERROR · ${answers} ${resolver.target_qtype} record(s)${ad ? " · DNSSEC AD" : ""} (${latencyMs}ms)`
        : `DNS RCODE ${dnsStatus} (${answers} answers)`,
      checked_at_ms: nowMs,
    };
  } catch {
    return {
      resolver_key: resolver.key,
      label: resolver.label,
      provider: resolver.provider,
      endpoint_url: resolver.endpoint_url,
      protocol: resolver.protocol,
      target_qname: resolver.target_qname,
      target_qtype: resolver.target_qtype,
      status: "degraded",
      latency_ms: Math.max(0, Math.round(latencyMs)),
      http_status: httpStatus,
      dns_status: null,
      dnssec_ad: null,
      answer_count: null,
      status_detail: "Malformed DoH JSON response",
      checked_at_ms: nowMs,
    };
  }
}

export function parseDohWireResponse(
  resolver: DnsResolverProbeEntry,
  bytes: Uint8Array,
  httpStatus: number,
  latencyMs: number,
  nowMs: number,
): NetworkDnsStateRow {
  const header = parseDnsWireHeader(bytes);
  if (!header) {
    return {
      resolver_key: resolver.key,
      label: resolver.label,
      provider: resolver.provider,
      endpoint_url: resolver.endpoint_url,
      protocol: resolver.protocol,
      target_qname: resolver.target_qname,
      target_qtype: resolver.target_qtype,
      status: "degraded",
      latency_ms: Math.max(0, Math.round(latencyMs)),
      http_status: httpStatus,
      dns_status: null,
      dnssec_ad: null,
      answer_count: null,
      status_detail: "Invalid DNS wireformat header",
      checked_at_ms: nowMs,
    };
  }
  const ok = header.rcode === 0 && header.answerCount > 0 && !header.truncated;
  const status: NetworkDnsStateRow["status"] = header.truncated
    ? "degraded"
    : !ok
      ? "major_outage"
      : latencyMs > 1500
        ? "degraded"
        : "operational";
  return {
    resolver_key: resolver.key,
    label: resolver.label,
    provider: resolver.provider,
    endpoint_url: resolver.endpoint_url,
    protocol: resolver.protocol,
    target_qname: resolver.target_qname,
    target_qtype: resolver.target_qtype,
    status,
    latency_ms: Math.max(0, Math.round(latencyMs)),
    http_status: httpStatus,
    dns_status: header.rcode,
    dnssec_ad: header.ad ? 1 : 0,
    answer_count: header.answerCount,
    status_detail: header.truncated
      ? `Truncated DNS wire response (TC=1, ${header.answerCount} answers)`
      : ok
        ? `NOERROR · ${header.answerCount} ${resolver.target_qtype} record(s)${header.ad ? " · DNSSEC AD" : ""} (${latencyMs}ms)`
        : `DNS RCODE ${header.rcode} (${header.answerCount} answers)`,
    checked_at_ms: nowMs,
  };
}

/** Parses batched IODA signals/raw/asn/... response into latest non-null & median baseline per ASN. */
export function parseIodaSignalsJson(
  jsonBody: string,
): Map<number, { latest: number | null; baseline: number | null }> {
  const out = new Map<number, { latest: number | null; baseline: number | null }>();
  const parsed = JSON.parse(jsonBody) as { data?: unknown };
  const groups = Array.isArray(parsed.data) ? parsed.data : [];
  for (const group of groups) {
    const seriesList = Array.isArray(group) ? group : [group];
    for (const s of seriesList) {
      if (typeof s !== "object" || s === null) continue;
      const obj = s as Record<string, unknown>;
      const asn = Number.parseInt(String(obj.entityCode ?? ""), 10);
      if (!Number.isInteger(asn) || asn <= 0) continue;
      const values = Array.isArray(obj.values)
        ? obj.values.filter((v): v is number => typeof v === "number" && Number.isFinite(v))
        : [];
      if (values.length === 0) {
        out.set(asn, { latest: null, baseline: null });
        continue;
      }
      // Use mean of last 2 non-null buckets to damp single partially-populated IODA bucket blips.
      const latest = values.length >= 2
        ? (values[values.length - 1] + values[values.length - 2]) / 2
        : values[values.length - 1];
      const baseline = computeMedian(values);
      out.set(asn, { latest, baseline });
    }
  }
  return out;
}

function classifyIodaSeverity(score: number | null): BreachSeverity {
  if (score === null || !Number.isFinite(score)) return "medium";
  if (score >= 100_000) return "critical";
  if (score >= 10_000) return "high";
  if (score >= 1_000) return "medium";
  return "low";
}

export function parseIodaEventsJson(jsonBody: string, nowMs: number): NetworkEventRow[] {
  const parsed = JSON.parse(jsonBody) as { data?: unknown };
  const list = Array.isArray(parsed.data) ? parsed.data : [];
  const out: NetworkEventRow[] = [];
  for (const raw of list) {
    if (typeof raw !== "object" || raw === null) continue;
    const item = raw as Record<string, unknown>;
    const location = String(item.location ?? "").trim();
    const locMatch = location.match(/^(country|asn)\/(.+)$/i);
    if (!locMatch) continue;
    const entityType = locMatch[1].toLowerCase() === "country" ? "country" : "asn";
    const entityCode = stripHtmlAndControl(locMatch[2], 32);
    const entityName =
      stripHtmlAndControl(String(item.location_name ?? ""), 120) ||
      (entityType === "asn" ? `AS${entityCode}` : entityCode);
    const datasource = stripHtmlAndControl(String(item.datasource ?? "bgp"), 32) || "bgp";
    const startSec = typeof item.start === "number" && Number.isFinite(item.start) ? item.start : 0;
    if (startSec <= 0) continue;
    const startedAtMs = Math.trunc(startSec * 1000);
    const durationSec =
      typeof item.duration === "number" && Number.isFinite(item.duration) && item.duration > 0
        ? item.duration
        : null;
    const statusFlag = typeof item.status === "number" ? item.status : 0;
    const rawEndMs =
      durationSec !== null && statusFlag === 0 ? Math.trunc((startSec + durationSec) * 1000) : null;
    // IODA aligns bucket edges up to +5m ahead; treat future/active ends as ongoing.
    const endedAtMs = rawEndMs !== null && rawEndMs <= nowMs ? rawEndMs : null;
    const deterministicUpdatedMs = endedAtMs ?? startedAtMs;
    const score =
      typeof item.score === "number" && Number.isFinite(item.score) ? Math.round(item.score * 100) / 100 : null;
    const method = stripHtmlAndControl(String(item.method ?? "anomaly"), 32);
    const refUrl =
      entityType === "asn" && /^\d+$/.test(entityCode)
        ? `https://ioda.inetintel.cc.gatech.edu/asn/${entityCode}`
        : "https://ioda.inetintel.cc.gatech.edu/country/CA";
    const eventId = `ioda:${safeRfc4151IdSync(`${entityType}:${entityCode}:${datasource}:${Math.trunc(startSec)}`)}`;
    const durationLabel =
      durationSec !== null ? `${Math.max(1, Math.round(durationSec / 60))}m` : "ongoing";
    out.push({
      event_id: eventId,
      source: "ioda",
      entity_type: entityType,
      entity_code: entityCode,
      entity_name: entityName,
      datasource,
      title: stripHtmlAndControl(
        `${entityName} — IODA ${datasource.toUpperCase()} anomaly (${durationLabel})`,
        MAX_TITLE_LEN,
      ),
      summary: stripHtmlAndControl(
        `Detected via IODA ${datasource} (${method})${score !== null ? `, score ${Math.round(score).toLocaleString("en-CA")}` : ""}. Telemetry anomaly is an indicator, not a confirmed ISP outage.`,
        MAX_SUMMARY_LEN,
      ),
      severity: classifyIodaSeverity(score),
      score,
      started_at_ms: startedAtMs,
      ended_at_ms: endedAtMs,
      reference_url: refUrl,
      updated_at_ms: deterministicUpdatedMs,
    });
    if (out.length >= 30) break;
  }
  return out;
}

export function parseRipeAtlasProbesJson(
  jsonBody: string,
): {
  total: number;
  anchors: number;
  byAsn: Map<number, { count: number; anchors: number }>;
  nextUrl: string | null;
} {
  const parsed = JSON.parse(jsonBody) as { count?: unknown; next?: unknown; results?: unknown };
  const results = Array.isArray(parsed.results) ? parsed.results : [];
  const total = typeof parsed.count === "number" && Number.isFinite(parsed.count)
    ? Math.trunc(parsed.count)
    : results.length;
  let nextUrl: string | null = null;
  if (typeof parsed.next === "string" && parsed.next.trim()) {
    const safeNext = validatePublicHttpsUrl(parsed.next.trim());
    if (safeNext) {
      try {
        if (new URL(safeNext).hostname.toLowerCase() === "atlas.ripe.net") {
          nextUrl = safeNext;
        }
      } catch {
        nextUrl = null;
      }
    }
  }
  let anchors = 0;
  const byAsn = new Map<number, { count: number; anchors: number }>();
  for (const item of results) {
    if (typeof item !== "object" || item === null) continue;
    const p = item as Record<string, unknown>;
    const isAnchor = p.is_anchor === true;
    if (isAnchor) anchors += 1;
    const asn4 = typeof p.asn_v4 === "number" && Number.isInteger(p.asn_v4) && p.asn_v4 > 0 ? p.asn_v4 : null;
    const asn6 = typeof p.asn_v6 === "number" && Number.isInteger(p.asn_v6) && p.asn_v6 > 0 ? p.asn_v6 : null;
    const asn = asn4 ?? asn6;
    if (asn !== null) {
      const prev = byAsn.get(asn) ?? { count: 0, anchors: 0 };
      prev.count += 1;
      if (isAnchor) prev.anchors += 1;
      byAsn.set(asn, prev);
    }
  }
  return { total, anchors, byAsn, nextUrl };
}

export function parseRipestatCountryStatsJson(jsonBody: string): CaCountryStats | null {
  const parsed = JSON.parse(jsonBody) as { data?: { stats?: unknown } };
  const stats = Array.isArray(parsed.data?.stats) ? parsed.data.stats : [];
  if (stats.length === 0) return null;
  const history = stats
    .filter((s): s is Record<string, unknown> => typeof s === "object" && s !== null)
    .slice(-14)
    .map((s) => {
      const tl = Array.isArray(s.timeline) && typeof s.timeline[0] === "object" && s.timeline[0] !== null
        ? (s.timeline[0] as Record<string, unknown>)
        : null;
      const dateRaw = typeof tl?.starttime === "string" ? tl.starttime.slice(0, 10) : (typeof s.stats_date === "string" ? s.stats_date.slice(0, 10) : "");
      return {
        date: dateRaw,
        asns_ris: typeof s.asns_ris === "number" ? Math.trunc(s.asns_ris) : null,
        v4_prefixes_ris: typeof s.v4_prefixes_ris === "number" ? Math.trunc(s.v4_prefixes_ris) : null,
        v6_prefixes_ris: typeof s.v6_prefixes_ris === "number" ? Math.trunc(s.v6_prefixes_ris) : null,
      };
    });
  const latest = stats[stats.length - 1] as Record<string, unknown>;
  return {
    country: "CA",
    asns_ris: typeof latest.asns_ris === "number" ? Math.trunc(latest.asns_ris) : null,
    asns_stats: typeof latest.asns_stats === "number" ? Math.trunc(latest.asns_stats) : null,
    v4_prefixes_ris: typeof latest.v4_prefixes_ris === "number" ? Math.trunc(latest.v4_prefixes_ris) : null,
    v6_prefixes_ris: typeof latest.v6_prefixes_ris === "number" ? Math.trunc(latest.v6_prefixes_ris) : null,
    stats_date: typeof latest.stats_date === "string" ? latest.stats_date.slice(0, 10) : null,
    history,
  };
}

export function parseRipestatAsOverviewJson(jsonBody: string): {
  announced: number | null;
  holder: string | null;
} {
  const parsed = JSON.parse(jsonBody) as { data?: Record<string, unknown> };
  const data = parsed.data;
  if (!data || typeof data !== "object") {
    return { announced: null, holder: null };
  }
  const announced = typeof data.announced === "boolean" ? (data.announced ? 1 : 0) : null;
  const holder = typeof data.holder === "string" && data.holder.trim()
    ? stripHtmlAndControl(data.holder, 120)
    : null;
  return { announced, holder };
}

export function parseRipestatRoutingStatusJson(jsonBody: string): {
  v4_prefixes_ris: number | null;
  v6_prefixes_ris: number | null;
  v4_ips: number | null;
  v6_48s: number | null;
  ris_peers_v4_seeing: number | null;
  ris_peers_v4_total: number | null;
  ris_peers_v6_seeing: number | null;
  ris_peers_v6_total: number | null;
  observed_neighbours: number | null;
} {
  const parsed = JSON.parse(jsonBody) as { data?: Record<string, unknown> };
  const data = parsed.data ?? {};
  const vis = (data.visibility ?? {}) as Record<string, Record<string, unknown> | undefined>;
  const space = (data.announced_space ?? {}) as Record<string, Record<string, unknown> | undefined>;
  const numOrNull = (val: unknown): number | null =>
    typeof val === "number" && Number.isFinite(val) ? Math.trunc(val) : null;
  return {
    v4_prefixes_ris: numOrNull(space.v4?.prefixes),
    v6_prefixes_ris: numOrNull(space.v6?.prefixes),
    v4_ips: numOrNull(space.v4?.ips),
    v6_48s: numOrNull(space.v6?.["48s"]),
    ris_peers_v4_seeing: numOrNull(vis.v4?.ris_peers_seeing),
    ris_peers_v4_total: numOrNull(vis.v4?.total_ris_peers),
    ris_peers_v6_seeing: numOrNull(vis.v6?.ris_peers_seeing),
    ris_peers_v6_total: numOrNull(vis.v6?.total_ris_peers),
    observed_neighbours: numOrNull(data.observed_neighbours),
  };
}

export function parsePeeringDbIxpsJson(jsonBody: string): CaIxpEntry[] {
  const parsed = JSON.parse(jsonBody) as { data?: unknown };
  const list = Array.isArray(parsed.data) ? parsed.data : [];
  const out: CaIxpEntry[] = [];
  for (const item of list) {
    if (typeof item !== "object" || item === null) continue;
    const obj = item as Record<string, unknown>;
    const id = typeof obj.id === "number" && Number.isInteger(obj.id) ? obj.id : 0;
    const name = stripHtmlAndControl(String(obj.name ?? ""), 80);
    if (!id || !name) continue;
    const city = stripHtmlAndControl(String(obj.city ?? ""), 60);
    const netCount = typeof obj.net_count === "number" && Number.isFinite(obj.net_count)
      ? Math.max(0, Math.trunc(obj.net_count))
      : 0;
    const rawSite = typeof obj.website === "string" ? obj.website.trim() : "";
    let safeSite: string | null = null;
    if (rawSite) {
      safeSite = validatePublicHttpsUrl(rawSite);
    }
    out.push({ id, name, city, net_count: netCount, website: safeSite });
  }
  out.sort((a, b) => b.net_count - a.net_count || a.name.localeCompare(b.name));
  return out.slice(0, 30);
}

/**
 * Runs at most one due open network health batch per invocation (capped at <= 4 subrequests)
 * so eyeeh-poller stays safely inside Cloudflare Workers Free CPU, subrequest, and D1 limits.
 */
export async function fetchDueCanadianNetworkHealth(
  existingSync: ReadonlyMap<string, FeedSyncStateRow>,
  existingIsps: ReadonlyMap<number, NetworkIspStateRow>,
  nowMs: number,
  fetchImpl?: FetchLike,
  existingMeta?: ReadonlyMap<string, NetworkMetaRow>,
): Promise<NetworkSyncResult> {
  const result: NetworkSyncResult = {
    ispUpdates: [],
    dnsUpdates: [],
    eventUpdates: [],
    metaUpdates: [],
    syncUpdates: [],
    fetchedSources: [],
    failedSources: [],
    fetchCount: 0,
  };

  const routingTsMap: Record<string, number> = {};
  const rawRsMeta = existingMeta?.get("ripestat_routing_status_ts")?.payload_json;
  if (rawRsMeta) {
    try {
      const parsed = JSON.parse(rawRsMeta) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          if (/^\d+$/.test(k) && typeof v === "number" && Number.isFinite(v) && v > 0) {
            routingTsMap[k] = Math.trunc(v);
          }
        }
      }
    } catch {
      // Ignore corrupt cached cursor map; reconstruct cleanly from ISP rows.
    }
  }

  const getRoutingStatusTs = (asn: number): number => {
    const recorded = routingTsMap[String(asn)];
    if (typeof recorded === "number" && Number.isFinite(recorded) && recorded > 0) {
      return recorded;
    }
    const prev = existingIsps.get(asn);
    if (
      prev &&
      ((prev.v4_prefixes_ris !== null && prev.v4_prefixes_ris !== undefined) ||
        (prev.ris_peers_v4_total !== null && prev.ris_peers_v4_total !== undefined))
    ) {
      return prev.last_ripestat_at_ms ?? 0;
    }
    return 0;
  };

  const isDue = (key: string, cadenceMs: number): boolean => {
    const prev = existingSync.get(key);
    return !prev || nowMs - prev.last_synced_at_ms >= cadenceMs;
  };

  const getOrInitIsp = (asn: number): NetworkIspStateRow => {
    const existing = existingIsps.get(asn);
    return existing ? { ...existing } : buildEmptyIspRow(asn, nowMs);
  };

  const pushSync = (key: string, status: number | null) => {
    result.syncUpdates.push({
      feed_key: key,
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_synced_at_ms: nowMs,
      last_status: status,
    });
  };

  const errorStatus = (err: unknown): number =>
    err instanceof QuarantineError && typeof err.status === "number" ? err.status : 0;

  // Priority order (one collector group per tick, <= 4 outbound fetches total):
  // 1. DoH DNS & DNSSEC checks (3 fetches, every 15m)
  if (isDue("net_doh_ca", CADENCE_DOH_MS)) {
    result.fetchedSources.push("net_doh_ca");
    let lastStatus = 200;
    let anyFail = false;
    for (const resolver of DNS_RESOLVER_PROBES) {
      if (result.fetchCount >= MAX_NETWORK_FETCHES_PER_TICK) break;
      result.fetchCount += 1;
      const hosts = ALLOWED_DOH_HOSTS_MAP.get(resolver.key) ?? resolver.allowed_hosts;
      try {
        if (resolver.protocol === "doh_wire") {
          const res = await fetchQuarantinedBytes(resolver.endpoint_url, hosts, {
            fetchImpl,
            accept: "application/dns-message",
            maxBytes: 16_384,
          });
          if (!res.contentType.toLowerCase().includes("dns-message")) {
            anyFail = true;
            lastStatus = res.status;
            result.dnsUpdates.push({
              resolver_key: resolver.key,
              label: resolver.label,
              provider: resolver.provider,
              endpoint_url: resolver.endpoint_url,
              protocol: resolver.protocol,
              target_qname: resolver.target_qname,
              target_qtype: resolver.target_qtype,
              status: "degraded",
              latency_ms: res.latencyMs,
              http_status: res.status,
              dns_status: null,
              dnssec_ad: null,
              answer_count: null,
              status_detail: `Unexpected DoH Content-Type (${stripHtmlAndControl(res.contentType || "none", 40)})`,
              checked_at_ms: nowMs,
            });
          } else {
            lastStatus = res.status;
            result.dnsUpdates.push(
              parseDohWireResponse(resolver, res.bytes, res.status, res.latencyMs, nowMs),
            );
          }
        } else {
          const res = await fetchQuarantined(resolver.endpoint_url, hosts, {
            fetchImpl,
            accept: "application/dns-json",
            maxRedirects: 0,
            maxBytes: 32_768,
          });
          lastStatus = res.status;
          result.dnsUpdates.push(
            parseDohJsonResponse(resolver, res.body, res.status, res.latencyMs, nowMs),
          );
        }
      } catch (err) {
        anyFail = true;
        lastStatus = errorStatus(err);
        result.dnsUpdates.push({
          resolver_key: resolver.key,
          label: resolver.label,
          provider: resolver.provider,
          endpoint_url: resolver.endpoint_url,
          protocol: resolver.protocol,
          target_qname: resolver.target_qname,
          target_qtype: resolver.target_qtype,
          status: "unknown",
          latency_ms: err instanceof QuarantineError && err.latencyMs > 0 ? err.latencyMs : null,
          http_status: lastStatus || null,
          dns_status: null,
          dnssec_ad: null,
          answer_count: null,
          status_detail: err instanceof QuarantineError ? stripHtmlAndControl(err.message, 120) : "Resolver unreachable",
          checked_at_ms: nowMs,
        });
      }
    }
    if (anyFail) result.failedSources.push("net_doh_ca");
    pushSync("net_doh_ca", anyFail && lastStatus >= 200 && lastStatus < 400 ? 207 : lastStatus);
    return result;
  }

  // 2. IODA Georgia Tech batched BGP + ping-slash24 + CA events (4 fetches, every 30m)
  if (isDue("net_ioda_ca", CADENCE_IODA_MS)) {
    result.fetchedSources.push("net_ioda_ca");
    const nowSec = Math.floor(nowMs / 1000);
    const fromSig = nowSec - IODA_LOOKBACK_SEC;
    const fromEv = nowSec - IODA_EVENTS_LOOKBACK_SEC;
    const asnCsv = CANADIAN_NETWORKS.map((n) => n.asn).join(",");
    const updatedMap = new Map<number, NetworkIspStateRow>();
    let anyFail = false;
    let lastStatus = 200;

    try {
      result.fetchCount += 1;
      const bgpRes = await fetchQuarantined(
        `https://api.ioda.inetintel.cc.gatech.edu/v2/signals/raw/asn/${asnCsv}?from=${fromSig}&until=${nowSec}&datasource=bgp`,
        IODA_HOSTS,
        { fetchImpl, maxRedirects: 0, maxBytes: 262_144 },
      );
      lastStatus = bgpRes.status;
      const bgpSignals = parseIodaSignalsJson(bgpRes.body);
      for (const n of CANADIAN_NETWORKS) {
        const sig = bgpSignals.get(n.asn);
        if (!sig || (sig.latest === null && sig.baseline === null)) continue;
        const row = updatedMap.get(n.asn) ?? getOrInitIsp(n.asn);
        if (sig.latest !== null) row.ioda_bgp_latest = sig.latest;
        if (sig.baseline !== null) row.ioda_bgp_baseline = sig.baseline;
        row.last_ioda_at_ms = nowMs;
        updatedMap.set(n.asn, row);
      }
    } catch (err) {
      anyFail = true;
      lastStatus = errorStatus(err);
    }

    try {
      result.fetchCount += 1;
      const pingRes = await fetchQuarantined(
        `https://api.ioda.inetintel.cc.gatech.edu/v2/signals/raw/asn/${asnCsv}?from=${fromSig}&until=${nowSec}&datasource=ping-slash24`,
        IODA_HOSTS,
        { fetchImpl, maxRedirects: 0, maxBytes: 262_144 },
      );
      const pingSignals = parseIodaSignalsJson(pingRes.body);
      for (const n of CANADIAN_NETWORKS) {
        const sig = pingSignals.get(n.asn);
        if (!sig || sig.latest === null) continue;
        const row = updatedMap.get(n.asn) ?? getOrInitIsp(n.asn);
        row.ioda_ping_latest = sig.latest;
        row.last_ioda_at_ms = nowMs;
        updatedMap.set(n.asn, row);
      }
    } catch {
      anyFail = true;
    }

    for (const [label, url] of [
      [
        "country",
        `https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?entityType=country&entityCode=CA&from=${fromEv}&until=${nowSec}&limit=20`,
      ],
      [
        "asn",
        `https://api.ioda.inetintel.cc.gatech.edu/v2/outages/events?relatedTo=country/CA&entityType=asn&from=${fromEv}&until=${nowSec}&limit=30`,
      ],
    ] as const) {
      if (result.fetchCount >= MAX_NETWORK_FETCHES_PER_TICK) break;
      try {
        result.fetchCount += 1;
        const evRes = await fetchQuarantined(url, IODA_HOSTS, {
          fetchImpl,
          maxRedirects: 0,
          maxBytes: 131_072,
        });
        result.eventUpdates.push(...parseIodaEventsJson(evRes.body, nowMs));
      } catch (err) {
        anyFail = true;
        if (label === "asn") lastStatus = errorStatus(err) || lastStatus;
      }
    }

    for (const row of updatedMap.values()) {
      const derived = deriveIspStatus(row);
      row.status = derived.status;
      row.status_detail = derived.detail;
      row.updated_at_ms = nowMs;
      result.ispUpdates.push(row);
    }

    if (anyFail) result.failedSources.push("net_ioda_ca");
    pushSync("net_ioda_ca", anyFail && lastStatus >= 200 && lastStatus < 400 ? 207 : lastStatus);
    return result;
  }

  // 3. RIPE Atlas Canadian Probes & Anchors (2 fetches, every 60m)
  if (isDue("net_atlas_ca", CADENCE_ATLAS_MS)) {
    result.fetchedSources.push("net_atlas_ca");
    let anyFail = false;
    let lastStatus = 200;
    try {
      const mergeProbePages = async (
        firstPage: ReturnType<typeof parseRipeAtlasProbesJson>,
        maxBytes: number,
      ): Promise<ReturnType<typeof parseRipeAtlasProbesJson>> => {
        const mergedByAsn = new Map(firstPage.byAsn);
        let anchors = firstPage.anchors;
        let next = firstPage.nextUrl;
        let pages = 0;
        while (next && pages < 2 && result.fetchCount < MAX_NETWORK_FETCHES_PER_TICK) {
          pages += 1;
          result.fetchCount += 1;
          const pageRes = await fetchQuarantined(next, ATLAS_HOSTS, {
            fetchImpl,
            maxRedirects: 0,
            maxBytes,
          });
          const parsedPage = parseRipeAtlasProbesJson(pageRes.body);
          anchors += parsedPage.anchors;
          for (const [asn, counts] of parsedPage.byAsn.entries()) {
            const prev = mergedByAsn.get(asn) ?? { count: 0, anchors: 0 };
            mergedByAsn.set(asn, {
              count: prev.count + counts.count,
              anchors: prev.anchors + counts.anchors,
            });
          }
          next = parsedPage.nextUrl;
        }
        return {
          total: firstPage.total,
          anchors,
          byAsn: mergedByAsn,
          nextUrl: next,
        };
      };

      result.fetchCount += 1;
      const connRes = await fetchQuarantined(
        "https://atlas.ripe.net/api/v2/probes/?country_code=CA&status=1&page_size=500&fields=id,asn_v4,asn_v6,is_anchor",
        ATLAS_HOSTS,
        { fetchImpl, maxRedirects: 0, maxBytes: 262_144 },
      );
      lastStatus = connRes.status;
      const conn = await mergeProbePages(parseRipeAtlasProbesJson(connRes.body), 262_144);

      let discOk = false;
      let disc: ReturnType<typeof parseRipeAtlasProbesJson> = {
        total: 0,
        anchors: 0,
        byAsn: new Map<number, { count: number; anchors: number }>(),
        nextUrl: null,
      };
      if (result.fetchCount < MAX_NETWORK_FETCHES_PER_TICK) {
        try {
          result.fetchCount += 1;
          const discRes = await fetchQuarantined(
            "https://atlas.ripe.net/api/v2/probes/?country_code=CA&status=2&page_size=500&fields=id,asn_v4,asn_v6,is_anchor",
            ATLAS_HOSTS,
            { fetchImpl, maxRedirects: 0, maxBytes: 131_072 },
          );
          disc = await mergeProbePages(parseRipeAtlasProbesJson(discRes.body), 131_072);
          discOk = true;
        } catch {
          anyFail = true;
        }
      } else {
        anyFail = true;
      }

      const allAsns = new Set<number>([...conn.byAsn.keys(), ...disc.byAsn.keys()]);
      const topAsns = [...allAsns]
        .map((asn) => ({
          asn,
          connected: conn.byAsn.get(asn)?.count ?? 0,
          disconnected: discOk ? (disc.byAsn.get(asn)?.count ?? 0) : (existingIsps.get(asn)?.atlas_probes_disconnected ?? 0),
          anchors: (conn.byAsn.get(asn)?.anchors ?? 0) + (discOk ? (disc.byAsn.get(asn)?.anchors ?? 0) : 0),
        }))
        .sort((a, b) => b.connected - a.connected)
        .slice(0, 15);

      const summary: AtlasCaSummary = {
        connected_total: conn.total,
        disconnected_total: discOk ? disc.total : null,
        anchors_connected: conn.anchors,
        anchors_disconnected: discOk ? disc.anchors : null,
        top_asns: topAsns,
      };
      result.metaUpdates.push({
        meta_key: "atlas_ca_summary",
        payload_json: JSON.stringify(summary),
        updated_at_ms: nowMs,
      });

      for (const n of CANADIAN_NETWORKS) {
        const cEntry = conn.byAsn.get(n.asn);
        const dEntry = disc.byAsn.get(n.asn);
        const row = getOrInitIsp(n.asn);
        row.atlas_probes_connected = cEntry?.count ?? 0;
        if (discOk) {
          row.atlas_probes_disconnected = dEntry?.count ?? 0;
          row.atlas_anchors = (cEntry?.anchors ?? 0) + (dEntry?.anchors ?? 0);
        } else {
          row.atlas_anchors = Math.max(row.atlas_anchors ?? 0, cEntry?.anchors ?? 0);
        }
        row.last_atlas_at_ms = nowMs;
        row.updated_at_ms = nowMs;
        result.ispUpdates.push(row);
      }
    } catch (err) {
      anyFail = true;
      lastStatus = errorStatus(err);
    }

    if (anyFail) result.failedSources.push("net_atlas_ca");
    pushSync("net_atlas_ca", anyFail && lastStatus >= 200 && lastStatus < 400 ? 207 : lastStatus);
    return result;
  }

  // 4. RIPEstat Country Resource Stats for Canada (1 fetch, every 6h)
  if (isDue("net_ripestat_ca", CADENCE_RIPESTAT_COUNTRY_MS)) {
    result.fetchedSources.push("net_ripestat_ca");
    const startIso = new Date(nowMs - 14 * 86_400_000).toISOString().slice(0, 10) + "T00:00:00Z";
    try {
      result.fetchCount += 1;
      const res = await fetchQuarantined(
        `https://stat.ripe.net/data/country-resource-stats/data.json?resource=CA&starttime=${encodeURIComponent(startIso)}&resolution=1d&sourceapp=${SOURCE_APP}`,
        RIPESTAT_HOSTS,
        { fetchImpl, maxRedirects: 0, maxBytes: 131_072 },
      );
      const stats = parseRipestatCountryStatsJson(res.body);
      if (stats) {
        result.metaUpdates.push({
          meta_key: "ca_country_stats",
          payload_json: JSON.stringify(stats),
          updated_at_ms: nowMs,
        });
      }
      pushSync("net_ripestat_ca", res.status);
    } catch (err) {
      result.failedSources.push("net_ripestat_ca");
      pushSync("net_ripestat_ca", errorStatus(err));
    }
    return result;
  }

  // 5. PeeringDB Canadian IXPs (1 fetch, every 24h)
  if (isDue("net_peeringdb_ixps", CADENCE_PEERINGDB_IX_MS)) {
    result.fetchedSources.push("net_peeringdb_ixps");
    try {
      result.fetchCount += 1;
      const res = await fetchQuarantined(
        "https://www.peeringdb.com/api/ix?country=CA&fields=id,name,city,net_count,website&limit=50",
        PEERINGDB_HOSTS,
        { fetchImpl, maxRedirects: 0, maxBytes: 65_536 },
      );
      const ixps = parsePeeringDbIxpsJson(res.body);
      if (ixps.length > 0) {
        result.metaUpdates.push({
          meta_key: "ca_ixps",
          payload_json: JSON.stringify(ixps),
          updated_at_ms: nowMs,
        });
      }
      pushSync("net_peeringdb_ixps", res.status);
    } catch (err) {
      result.failedSources.push("net_peeringdb_ixps");
      pushSync("net_peeringdb_ixps", errorStatus(err));
    }
    return result;
  }

  // 6. RIPEstat rotating per-ASN refresh (3x as-overview + 1x routing-status = 4 fetches, >= 2h/ASN)
  const staleAsns = CANADIAN_NETWORKS.filter((n) => {
    const prev = existingIsps.get(n.asn);
    return !prev?.last_ripestat_at_ms || nowMs - prev.last_ripestat_at_ms >= CADENCE_RIPESTAT_ASN_MS;
  }).sort((a, b) => {
    const ta = existingIsps.get(a.asn)?.last_ripestat_at_ms ?? 0;
    const tb = existingIsps.get(b.asn)?.last_ripestat_at_ms ?? 0;
    if (ta !== tb) return ta - tb;
    return getRoutingStatusTs(a.asn) - getRoutingStatusTs(b.asn);
  });

  if (staleAsns.length > 0) {
    result.fetchedSources.push("net_ripestat_asns");
    const batch = staleAsns.slice(0, 3);
    let rsTargetAsn = batch[0].asn;
    let targetMissingV4 = existingIsps.get(rsTargetAsn)?.v4_prefixes_ris == null;
    let oldestRsTs = getRoutingStatusTs(rsTargetAsn);
    for (const candidate of batch) {
      const candidateMissingV4 = existingIsps.get(candidate.asn)?.v4_prefixes_ris == null;
      const candidateTs = getRoutingStatusTs(candidate.asn);
      if (
        (candidateMissingV4 && !targetMissingV4) ||
        (candidateMissingV4 === targetMissingV4 && candidateTs < oldestRsTs)
      ) {
        targetMissingV4 = candidateMissingV4;
        oldestRsTs = candidateTs;
        rsTargetAsn = candidate.asn;
      }
    }
    let rsMetaUpdated = false;
    let anyOk = false;
    let anyFail = false;
    let lastStatus = 200;

    for (const entry of batch) {
      if (result.fetchCount >= MAX_NETWORK_FETCHES_PER_TICK) break;
      const row = getOrInitIsp(entry.asn);
      let overviewOk = false;
      try {
        result.fetchCount += 1;
        const ovRes = await fetchQuarantined(
          `https://stat.ripe.net/data/as-overview/data.json?resource=AS${entry.asn}&sourceapp=${SOURCE_APP}`,
          RIPESTAT_HOSTS,
          { fetchImpl, maxRedirects: 0, maxBytes: 65_536 },
        );
        lastStatus = ovRes.status;
        anyOk = true;
        const ov = parseRipestatAsOverviewJson(ovRes.body);
        if (ov.announced !== null) row.announced = ov.announced;
        if (ov.holder) row.holder = ov.holder;
        row.last_ripestat_at_ms = nowMs;
        overviewOk = true;
      } catch (err) {
        anyFail = true;
        lastStatus = errorStatus(err);
        // Advance timestamp even on failure so one slow ASN never starves the queue or Radar.
        row.last_ripestat_at_ms = nowMs;
      }

      // Enrich the ASN in the batch with the stalest/missing routing-status (best-effort; skip if as-overview just failed).
      if (overviewOk && entry.asn === rsTargetAsn && result.fetchCount < MAX_NETWORK_FETCHES_PER_TICK) {
        routingTsMap[String(entry.asn)] = nowMs;
        rsMetaUpdated = true;
        try {
          result.fetchCount += 1;
          const rsRes = await fetchQuarantined(
            `https://stat.ripe.net/data/routing-status/data.json?resource=AS${entry.asn}&sourceapp=${SOURCE_APP}`,
            RIPESTAT_HOSTS,
            { fetchImpl, maxRedirects: 0, maxBytes: 65_536 },
          );
          const rs = parseRipestatRoutingStatusJson(rsRes.body);
          if (rs.v4_prefixes_ris !== null) row.v4_prefixes_ris = rs.v4_prefixes_ris;
          if (rs.v6_prefixes_ris !== null) row.v6_prefixes_ris = rs.v6_prefixes_ris;
          if (rs.v4_ips !== null) row.v4_ips = rs.v4_ips;
          if (rs.v6_48s !== null) row.v6_48s = rs.v6_48s;
          if (rs.ris_peers_v4_seeing !== null) row.ris_peers_v4_seeing = rs.ris_peers_v4_seeing;
          if (rs.ris_peers_v4_total !== null) row.ris_peers_v4_total = rs.ris_peers_v4_total;
          if (rs.ris_peers_v6_seeing !== null) row.ris_peers_v6_seeing = rs.ris_peers_v6_seeing;
          if (rs.ris_peers_v6_total !== null) row.ris_peers_v6_total = rs.ris_peers_v6_total;
          if (rs.observed_neighbours !== null) row.observed_neighbours = rs.observed_neighbours;
        } catch {
          // RIPEstat routing-status can exceed 4s on huge transit ASNs; retain prior values.
        }
      }

      const derived = deriveIspStatus(row);
      row.status = derived.status;
      row.status_detail = derived.detail;
      row.updated_at_ms = nowMs;
      result.ispUpdates.push(row);
    }

    if (rsMetaUpdated) {
      result.metaUpdates.push({
        meta_key: "ripestat_routing_status_ts",
        payload_json: JSON.stringify(routingTsMap),
        updated_at_ms: nowMs,
      });
    }

    if (anyFail) result.failedSources.push("net_ripestat_asns");
    pushSync("net_ripestat_asns", anyFail && anyOk ? 207 : lastStatus);
  }

  return result;
}
