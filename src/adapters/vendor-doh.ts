/**
 * Staggered idle-window DoH resolution & DNSSEC checks across each monitored
 * service's primary hostname (config/services.json network.dns_cert_targets[0]).
 *
 * Runs strictly during idle minutes (:06-:11) in small batches (<= 4 fetches/tick)
 * rotating between Cloudflare 1.1.1.1 DoH JSON and Google 8.8.8.8 DoH JSON,
 * coalescing all 33 service results into a single network_meta row ("vendor_dns_health").
 */

import { SERVICES } from "../catalog.ts";
import { fetchQuarantined, mapWithConcurrency } from "../quarantine-fetch.ts";
import type {
  FetchLike,
  NetworkMetaRow,
  ServiceConfig,
  VendorDnsHealthEntry,
  VendorDnsHealthSnapshot,
} from "../types.ts";

export const VENDOR_DNS_META_KEY = "vendor_dns_health";
export const VENDOR_DOH_BATCH_SIZE = 4;
const VENDOR_DOH_CADENCE_MS = 2 * 60 * 60_000;
const DNS_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

const CF_DOH_HOST = "cloudflare-dns.com";
const GOOGLE_DOH_HOST = "dns.google";

export interface VendorDohBatchResult {
  fetchedCount: number;
  updatedMeta: NetworkMetaRow | null;
  snapshot: VendorDnsHealthSnapshot;
}

export function normalizeSafeHostname(raw: string | undefined): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const clean = raw.trim().toLowerCase();
  if (clean.length === 0 || clean.length > 253 || !DNS_HOST_RE.test(clean)) {
    return null;
  }
  return clean;
}

export function parseVendorDnsSnapshot(rawJson: string | null | undefined): VendorDnsHealthSnapshot {
  const empty: VendorDnsHealthSnapshot = { updated_at_ms: 0, cursor: 0, entries: {} };
  if (!rawJson) {
    return empty;
  }
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return empty;
    }
    const obj = parsed as Record<string, unknown>;
    const updatedAt = typeof obj.updated_at_ms === "number" && Number.isFinite(obj.updated_at_ms)
      ? Math.max(0, Math.trunc(obj.updated_at_ms))
      : 0;
    const cursor = typeof obj.cursor === "number" && Number.isFinite(obj.cursor)
      ? Math.max(0, Math.trunc(obj.cursor))
      : 0;
    const rawEntries = typeof obj.entries === "object" && obj.entries !== null && !Array.isArray(obj.entries)
      ? (obj.entries as Record<string, unknown>)
      : {};
    const cleanEntries: Record<string, VendorDnsHealthEntry> = {};
    for (const [slug, val] of Object.entries(rawEntries)) {
      if (typeof val !== "object" || val === null || Array.isArray(val)) continue;
      const e = val as Record<string, unknown>;
      const host = normalizeSafeHostname(typeof e.host === "string" ? e.host : undefined);
      if (!host) continue;
      const status =
        e.status === "operational" ||
        e.status === "degraded" ||
        e.status === "major_outage" ||
        e.status === "unknown"
          ? e.status
          : "unknown";
      const resolver = e.resolver === "google_8888" ? "google_8888" : "cf_1111";
      cleanEntries[slug] = {
        slug,
        host,
        resolver,
        status,
        dns_status: typeof e.dns_status === "number" && Number.isFinite(e.dns_status) ? Math.trunc(e.dns_status) : null,
        dnssec_ad: typeof e.dnssec_ad === "boolean" ? e.dnssec_ad : null,
        answer_count: typeof e.answer_count === "number" && Number.isFinite(e.answer_count) ? Math.trunc(e.answer_count) : null,
        ttl_min: typeof e.ttl_min === "number" && Number.isFinite(e.ttl_min) ? Math.trunc(e.ttl_min) : null,
        latency_ms: typeof e.latency_ms === "number" && Number.isFinite(e.latency_ms) ? Math.max(0, Math.round(e.latency_ms)) : null,
        checked_at_ms: typeof e.checked_at_ms === "number" && Number.isFinite(e.checked_at_ms) ? Math.max(0, Math.trunc(e.checked_at_ms)) : 0,
      };
    }
    return { updated_at_ms: updatedAt, cursor, entries: cleanEntries };
  } catch {
    return empty;
  }
}

export function parseVendorDohJson(
  slug: string,
  host: string,
  resolver: "cf_1111" | "google_8888",
  body: string,
  latencyMs: number,
  nowMs: number,
): VendorDnsHealthEntry {
  try {
    const obj = JSON.parse(body) as Record<string, unknown>;
    const dnsStatus = typeof obj.Status === "number" && Number.isFinite(obj.Status) ? Math.trunc(obj.Status) : -1;
    const dnssecAd = obj.AD === true;
    const rawAnswers = Array.isArray(obj.Answer) ? obj.Answer : [];
    const aOrCname = rawAnswers.filter(
      (item): item is Record<string, unknown> =>
        typeof item === "object" &&
        item !== null &&
        (item as Record<string, unknown>).type !== 46, // exclude RRSIG metadata records from answer count
    );
    const answerCount = aOrCname.length > 0 ? aOrCname.length : rawAnswers.length;
    let ttlMin: number | null = null;
    for (const ans of aOrCname) {
      if (typeof ans.TTL === "number" && Number.isFinite(ans.TTL) && ans.TTL >= 0) {
        const ttl = Math.trunc(ans.TTL);
        ttlMin = ttlMin === null ? ttl : Math.min(ttlMin, ttl);
      }
    }
    const ok = dnsStatus === 0 && answerCount > 0;
    const status: VendorDnsHealthEntry["status"] = !ok
      ? "major_outage"
      : latencyMs > 1500
        ? "degraded"
        : "operational";
    return {
      slug,
      host,
      resolver,
      status,
      dns_status: dnsStatus,
      dnssec_ad: dnssecAd,
      answer_count: answerCount,
      ttl_min: ttlMin,
      latency_ms: Math.max(0, Math.round(latencyMs)),
      checked_at_ms: Math.trunc(nowMs),
    };
  } catch {
    return {
      slug,
      host,
      resolver,
      status: "degraded",
      dns_status: null,
      dnssec_ad: null,
      answer_count: null,
      ttl_min: null,
      latency_ms: Math.max(0, Math.round(latencyMs)),
      checked_at_ms: Math.trunc(nowMs),
    };
  }
}

function selectDueServices(
  services: readonly ServiceConfig[],
  snapshot: VendorDnsHealthSnapshot,
  nowMs: number,
  batchSize: number,
): Array<{ service: ServiceConfig; host: string }> {
  const candidates: Array<{ service: ServiceConfig; host: string; checkedAtMs: number; idx: number }> = [];
  for (let i = 0; i < services.length; i += 1) {
    const svc = services[i];
    const host = normalizeSafeHostname(svc.network.dns_cert_targets[0]);
    if (!host) continue;
    const prev = snapshot.entries[svc.slug];
    const checkedAtMs = prev?.checked_at_ms ?? 0;
    if (checkedAtMs === 0 || nowMs - checkedAtMs >= VENDOR_DOH_CADENCE_MS) {
      candidates.push({ service: svc, host, checkedAtMs, idx: i });
    }
  }
  if (candidates.length === 0) {
    return [];
  }
  candidates.sort((a, b) => {
    if (a.checkedAtMs !== b.checkedAtMs) {
      return a.checkedAtMs - b.checkedAtMs;
    }
    const orderA = (a.idx - snapshot.cursor + services.length) % services.length;
    const orderB = (b.idx - snapshot.cursor + services.length) % services.length;
    return orderA - orderB;
  });
  return candidates.slice(0, batchSize).map(({ service, host }) => ({ service, host }));
}

/**
 * Probes up to VENDOR_DOH_BATCH_SIZE overdue vendor primary hostnames over DoH JSON
 * (alternating Cloudflare 1.1.1.1 and Google 8.8.8.8) and returns a single coalesced
 * network_meta update row if any probes executed.
 */
export async function probeDueVendorDnsBatch(
  existingMetaRow: NetworkMetaRow | undefined,
  nowMs: number,
  fetchImpl?: FetchLike,
  services: readonly ServiceConfig[] = SERVICES,
  batchSize = VENDOR_DOH_BATCH_SIZE,
): Promise<VendorDohBatchResult> {
  const prevSnapshot = parseVendorDnsSnapshot(existingMetaRow?.payload_json);
  const due = selectDueServices(services, prevSnapshot, nowMs, Math.max(1, Math.min(VENDOR_DOH_BATCH_SIZE, batchSize)));
  if (due.length === 0) {
    return { fetchedCount: 0, updatedMeta: null, snapshot: prevSnapshot };
  }

  const results = await mapWithConcurrency(due, due.length, async ({ service, host }, idx) => {
    const useGoogle = (prevSnapshot.cursor + idx) % 2 === 1;
    const resolver: "cf_1111" | "google_8888" = useGoogle ? "google_8888" : "cf_1111";
    const allowedHost = useGoogle ? GOOGLE_DOH_HOST : CF_DOH_HOST;
    const url = useGoogle
      ? `https://${GOOGLE_DOH_HOST}/resolve?name=${encodeURIComponent(host)}&type=A&do=true`
      : `https://${CF_DOH_HOST}/dns-query?name=${encodeURIComponent(host)}&type=A&do=1`;

    try {
      const res = await fetchQuarantined(url, [allowedHost], {
        method: "GET",
        accept: "application/dns-json, application/json",
        maxRedirects: 0,
        maxBytes: 16_384,
        timeoutMs: 3_500,
        fetchImpl,
      });
      return parseVendorDohJson(service.slug, host, resolver, res.body, res.latencyMs, nowMs);
    } catch {
      return {
        slug: service.slug,
        host,
        resolver,
        status: "unknown" as const,
        dns_status: null,
        dnssec_ad: null,
        answer_count: null,
        ttl_min: null,
        latency_ms: null,
        checked_at_ms: Math.trunc(nowMs),
      };
    }
  });

  const nextEntries: Record<string, VendorDnsHealthEntry> = { ...prevSnapshot.entries };
  for (const entry of results) {
    nextEntries[entry.slug] = entry;
  }

  const nextSnapshot: VendorDnsHealthSnapshot = {
    updated_at_ms: Math.trunc(nowMs),
    cursor: (prevSnapshot.cursor + results.length) % Math.max(1, services.length),
    entries: nextEntries,
  };

  return {
    fetchedCount: due.length,
    updatedMeta: {
      meta_key: VENDOR_DNS_META_KEY,
      payload_json: JSON.stringify(nextSnapshot),
      updated_at_ms: Math.trunc(nowMs),
    },
    snapshot: nextSnapshot,
  };
}
