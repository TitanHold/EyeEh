/**
 * Optional Cloudflare Radar API collector for Canadian Internet health (CC BY-NC 4.0).
 *
 * Respects E2 strictly: NO token binding is declared in wrangler.jsonc or cloudflare.config.ts
 * until the owner explicitly approves an E2 exception for a read-only Account:Radar token.
 * When env.RADAR_API_TOKEN is absent, returns status="token_required" cleanly with zero outbound calls.
 */

import { USER_AGENT } from "../quarantine-fetch.ts";
import { MAX_SUMMARY_LEN, MAX_TITLE_LEN, safeRfc4151IdSync, stripHtmlAndControl } from "../sanitize.ts";
import type { BreachSeverity, FetchLike, NetworkEventRow } from "../types.ts";

const RADAR_BASE = "https://api.cloudflare.com/client/v4/radar";
const RADAR_TIMEOUT_MS = 4_000;
const MAX_RADAR_BYTES = 131_072;

export const RADAR_ATTRIBUTION = "Cloudflare Radar (CC BY-NC 4.0) — https://radar.cloudflare.com/ca";

export interface RadarCaSummary {
  status: "active" | "token_required" | "error";
  license: "CC BY-NC 4.0";
  dashboard_url: string;
  checked_at: string | null;
  dnssec_pct: number | null;
  dns_noerror_pct: number | null;
  dns_nxdomain_pct: number | null;
  outage_count_7d: number | null;
  hijack_events_7d: number | null;
  leak_events_7d: number | null;
  note: string;
}

export interface RadarSyncResult {
  summary: RadarCaSummary;
  events: NetworkEventRow[];
}

function buildTokenRequiredSummary(): RadarCaSummary {
  return {
    status: "token_required",
    license: "CC BY-NC 4.0",
    dashboard_url: "https://radar.cloudflare.com/ca",
    checked_at: null,
    dnssec_pct: null,
    dns_noerror_pct: null,
    dns_nxdomain_pct: null,
    outage_count_7d: null,
    hijack_events_7d: null,
    leak_events_7d: null,
    note: "Live Radar API polling is not yet enabled; direct Radar dashboard links remain active.",
  };
}

function parsePct(raw: unknown): number | null {
  if (typeof raw === "number" && Number.isFinite(raw)) {
    return Math.round(raw * 100) / 100;
  }
  if (typeof raw === "string") {
    const num = Number.parseFloat(raw);
    if (Number.isFinite(num)) {
      return Math.round(num * 100) / 100;
    }
  }
  return null;
}

async function radarGetJson(
  url: string,
  token: string,
  fetchImpl: FetchLike,
): Promise<Record<string, unknown>> {
  const res = await fetchImpl(url, {
    method: "GET",
    headers: {
      Authorization: `Bearer ${token}`,
      "User-Agent": USER_AGENT,
      Accept: "application/json",
    },
    redirect: "manual",
    signal: AbortSignal.timeout(RADAR_TIMEOUT_MS),
  });
  if (!res.ok) {
    await res.body?.cancel();
    throw new Error(`Radar HTTP ${res.status}`);
  }
  const declaredLen = Number.parseInt(res.headers.get("content-length") ?? "", 10);
  if (Number.isFinite(declaredLen) && declaredLen > MAX_RADAR_BYTES) {
    await res.body?.cancel();
    throw new Error("Radar response exceeded size cap");
  }
  const reader = res.body?.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  if (reader) {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > MAX_RADAR_BYTES) {
          await reader.cancel("Response exceeded byte cap");
          throw new Error("Radar response exceeded size cap");
        }
        chunks.push(value);
      }
    } finally {
      reader.releaseLock();
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder("utf-8", { fatal: false }).decode(merged);
  const parsed = JSON.parse(text) as Record<string, unknown>;
  if (parsed.success !== true) {
    throw new Error("Radar API returned success=false");
  }
  return (parsed.result ?? {}) as Record<string, unknown>;
}

export function parseRadarOutageEvents(result: Record<string, unknown>, nowMs: number): NetworkEventRow[] {
  const annotations = Array.isArray(result.annotations) ? result.annotations : [];
  const out: NetworkEventRow[] = [];
  for (const raw of annotations) {
    if (typeof raw !== "object" || raw === null) continue;
    const item = raw as Record<string, unknown>;
    const id = stripHtmlAndControl(String(item.id ?? ""), 64);
    const startRaw = typeof item.startDate === "string" ? item.startDate : "";
    const startMs = Date.parse(startRaw);
    if (!Number.isFinite(startMs) || startMs <= 0) continue;
    const endRaw = typeof item.endDate === "string" ? item.endDate : null;
    const endMs = endRaw && Number.isFinite(Date.parse(endRaw)) ? Math.trunc(Date.parse(endRaw)) : null;
    const asns = Array.isArray(item.asns)
      ? item.asns.filter((a): a is number => typeof a === "number" && Number.isInteger(a) && a > 0)
      : [];
    const outageObj = typeof item.outage === "object" && item.outage !== null
      ? (item.outage as Record<string, unknown>)
      : {};
    const cause = stripHtmlAndControl(String(outageObj.outageCause ?? "UNKNOWN"), 40);
    const oType = stripHtmlAndControl(String(outageObj.outageType ?? "REGIONAL"), 32);
    const desc = stripHtmlAndControl(String(item.description ?? ""), MAX_SUMMARY_LEN);
    const entityCode = asns.length > 0 ? String(asns[0]) : "CA";
    const entityType = asns.length > 0 ? "asn" : "country";
    const severity: BreachSeverity = oType === "NATIONWIDE" ? "critical" : "high";
    out.push({
      event_id: `radar:outage:${safeRfc4151IdSync(id || `${entityCode}:${startMs}`)}`,
      source: "radar",
      entity_type: entityType,
      entity_code: entityCode,
      entity_name: asns.length > 0 ? `AS${entityCode}` : "Canada (CA)",
      datasource: "radar_outage",
      title: stripHtmlAndControl(
        `Cloudflare Radar ${oType} outage${asns.length > 0 ? ` (AS${entityCode})` : " (Canada)"}: ${cause}`,
        MAX_TITLE_LEN,
      ),
      summary: desc || `Cloudflare Radar Outage Center annotation (${oType}, cause: ${cause}).`,
      severity,
      score: null,
      started_at_ms: Math.trunc(startMs),
      ended_at_ms: endMs,
      reference_url: "https://radar.cloudflare.com/ca",
      updated_at_ms: nowMs,
    });
    if (out.length >= 10) break;
  }
  return out;
}

export async function fetchRadarCaSummary(
  radarApiToken: string | undefined,
  nowMs: number,
  fetchImpl?: FetchLike,
): Promise<RadarSyncResult> {
  const token = (radarApiToken ?? "").trim();
  if (!token) {
    return { summary: buildTokenRequiredSummary(), events: [] };
  }
  const fetchFn: FetchLike = fetchImpl ?? ((input, init) => fetch(input, init));
  const events: NetworkEventRow[] = [];
  let outageCount: number | null = null;
  let hijackCount: number | null = null;
  let leakCount: number | null = null;
  let dnssecPct: number | null = null;
  let noerrorPct: number | null = null;
  let nxdomainPct: number | null = null;
  let succeededCount = 0;

  const [outagesS, dnssecS, rcodeS, hijacksS, leaksS] = await Promise.allSettled([
    radarGetJson(`${RADAR_BASE}/annotations/outages?location=CA&dateRange=7d&limit=10&format=JSON`, token, fetchFn),
    radarGetJson(`${RADAR_BASE}/dns/summary/dnssec?location=CA&dateRange=1d&format=JSON`, token, fetchFn),
    radarGetJson(`${RADAR_BASE}/dns/summary/response_code?location=CA&dateRange=1d&format=JSON`, token, fetchFn),
    radarGetJson(`${RADAR_BASE}/bgp/hijacks/events?involvedCountry=CA&dateRange=7d&minConfidence=5&sortBy=TIME&sortOrder=DESC&per_page=10&format=JSON`, token, fetchFn),
    radarGetJson(`${RADAR_BASE}/bgp/leaks/events?involvedCountry=CA&dateRange=7d&per_page=10&format=JSON`, token, fetchFn),
  ]);

  if (outagesS.status === "fulfilled") {
    succeededCount += 1;
    const parsedOutages = parseRadarOutageEvents(outagesS.value, nowMs);
    events.push(...parsedOutages);
    outageCount = parsedOutages.length;
  }

  if (dnssecS.status === "fulfilled") {
    succeededCount += 1;
    const dnssecSummary = (dnssecS.value.summary_0 ?? {}) as Record<string, unknown>;
    dnssecPct = parsePct(dnssecSummary.SECURE ?? dnssecSummary.secure);
  }

  if (rcodeS.status === "fulfilled") {
    succeededCount += 1;
    const rcodeSummary = (rcodeS.value.summary_0 ?? {}) as Record<string, unknown>;
    noerrorPct = parsePct(rcodeSummary.NOERROR ?? rcodeSummary.noerror);
    nxdomainPct = parsePct(rcodeSummary.NXDOMAIN ?? rcodeSummary.nxdomain);
  }

  if (hijacksS.status === "fulfilled") {
    succeededCount += 1;
    const hijackList = Array.isArray(hijacksS.value.events) ? hijacksS.value.events : [];
    const resultInfo = (hijacksS.value.result_info ?? {}) as Record<string, unknown>;
    hijackCount =
      typeof resultInfo.total_count === "number" && Number.isFinite(resultInfo.total_count)
        ? Math.trunc(resultInfo.total_count)
        : hijackList.length;
    for (const raw of hijackList.slice(0, 5)) {
      if (typeof raw !== "object" || raw === null) continue;
      const h = raw as Record<string, unknown>;
      const id = typeof h.id === "string" || typeof h.id === "number" ? String(h.id) : "";
      const rawHijacker = Number(h.hijacker_asn);
      const hijacker = Number.isInteger(rawHijacker) && rawHijacker > 0 ? rawHijacker : 0;
      const startMs = Date.parse(typeof h.min_hijack_ts === "string" ? h.min_hijack_ts : "");
      if (!Number.isFinite(startMs) || startMs <= 0) continue;
      const conf =
        typeof h.confidence_score === "number" && Number.isFinite(h.confidence_score)
          ? h.confidence_score
          : 0;
      const entityLabel = hijacker > 0 ? `AS${hijacker}` : "Canada ASN";
      events.push({
        event_id: `radar:hijack:${safeRfc4151IdSync(id || `${hijacker || "CA"}:${startMs}`)}`,
        source: "radar",
        entity_type: hijacker > 0 ? "asn" : "country",
        entity_code: hijacker > 0 ? String(hijacker) : "CA",
        entity_name: entityLabel,
        datasource: "radar_bgp_hijack",
        title: stripHtmlAndControl(`Possible BGP origin hijack (confidence ${conf}) involving ${entityLabel}`, MAX_TITLE_LEN),
        summary: stripHtmlAndControl("Cloudflare Radar BGP anomaly detection event involving Canadian routing.", MAX_SUMMARY_LEN),
        severity: conf >= 8 ? "critical" : conf >= 5 ? "high" : "medium",
        score: conf,
        started_at_ms: Math.trunc(startMs),
        ended_at_ms: null,
        reference_url: hijacker > 0 ? `https://radar.cloudflare.com/as${hijacker}` : "https://radar.cloudflare.com/ca",
        updated_at_ms: Math.trunc(startMs),
      });
    }
  }

  if (leaksS.status === "fulfilled") {
    succeededCount += 1;
    const leakList = Array.isArray(leaksS.value.events) ? leaksS.value.events : [];
    const resultInfo = (leaksS.value.result_info ?? {}) as Record<string, unknown>;
    leakCount =
      typeof resultInfo.total_count === "number" && Number.isFinite(resultInfo.total_count)
        ? Math.trunc(resultInfo.total_count)
        : leakList.length;
    for (const raw of leakList.slice(0, 5)) {
      if (typeof raw !== "object" || raw === null) continue;
      const lk = raw as Record<string, unknown>;
      const id = typeof lk.id === "string" || typeof lk.id === "number" ? String(lk.id) : "";
      const rawLeaker = Number(lk.leak_asn);
      const leaker = Number.isInteger(rawLeaker) && rawLeaker > 0 ? rawLeaker : 0;
      const startMs = Date.parse(typeof lk.detected_ts === "string" ? lk.detected_ts : "");
      if (!Number.isFinite(startMs) || startMs <= 0) continue;
      const endMs =
        typeof lk.finished === "boolean" && lk.finished && typeof lk.max_ts === "string" && Number.isFinite(Date.parse(lk.max_ts))
          ? Math.trunc(Date.parse(lk.max_ts))
          : null;
      const entityLabel = leaker > 0 ? `AS${leaker}` : "Canada ASN";
      events.push({
        event_id: `radar:leak:${safeRfc4151IdSync(id || `${leaker || "CA"}:${startMs}`)}`,
        source: "radar",
        entity_type: leaker > 0 ? "asn" : "country",
        entity_code: leaker > 0 ? String(leaker) : "CA",
        entity_name: entityLabel,
        datasource: "radar_bgp_leak",
        title: stripHtmlAndControl(`Possible BGP route leak involving ${entityLabel}`, MAX_TITLE_LEN),
        summary: stripHtmlAndControl("Cloudflare Radar BGP route leak event involving Canadian routing.", MAX_SUMMARY_LEN),
        severity: "high",
        score: null,
        started_at_ms: Math.trunc(startMs),
        ended_at_ms: endMs,
        reference_url: leaker > 0 ? `https://radar.cloudflare.com/as${leaker}` : "https://radar.cloudflare.com/ca",
        updated_at_ms: Math.trunc(startMs),
      });
    }
  }

  if (succeededCount === 0) {
    return {
      summary: {
        status: "error",
        license: "CC BY-NC 4.0",
        dashboard_url: "https://radar.cloudflare.com/ca",
        checked_at: new Date(nowMs).toISOString(),
        dnssec_pct: null,
        dns_noerror_pct: null,
        dns_nxdomain_pct: null,
        outage_count_7d: null,
        hijack_events_7d: null,
        leak_events_7d: null,
        note: "All Cloudflare Radar API queries failed.",
      },
      events: [],
    };
  }

  return {
    summary: {
      status: "active",
      license: "CC BY-NC 4.0",
      dashboard_url: "https://radar.cloudflare.com/ca",
      checked_at: new Date(nowMs).toISOString(),
      dnssec_pct: dnssecPct,
      dns_noerror_pct: noerrorPct,
      dns_nxdomain_pct: nxdomainPct,
      outage_count_7d: outageCount,
      hijack_events_7d: hijackCount,
      leak_events_7d: leakCount,
      note:
        succeededCount === 5
          ? "Live Cloudflare Radar API data (CC BY-NC 4.0)."
          : `Partial Cloudflare Radar API data (${succeededCount}/5 endpoints succeeded, CC BY-NC 4.0).`,
    },
    events,
  };
}
