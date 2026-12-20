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
    note: "Live Radar API polling awaits an approved read-only Account:Radar token (invariant E2). Direct Radar dashboard links remain active.",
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
    const asns = Array.isArray(item.asns) ? item.asns.filter((a) => typeof a === "number") : [];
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

  try {
    const [outagesRes, dnssecRes, rcodeRes, hijacksRes] = await Promise.all([
      radarGetJson(`${RADAR_BASE}/annotations/outages?location=CA&dateRange=7d&limit=10&format=json`, token, fetchFn),
      radarGetJson(`${RADAR_BASE}/dns/summary/dnssec?location=CA&dateRange=1d&format=json`, token, fetchFn),
      radarGetJson(`${RADAR_BASE}/dns/summary/response_code?location=CA&dateRange=1d&format=json`, token, fetchFn),
      radarGetJson(`${RADAR_BASE}/bgp/hijacks/events?involvedCountry=CA&dateRange=7d&minConfidence=4&per_page=10&format=json`, token, fetchFn),
    ]);

    const parsedOutages = parseRadarOutageEvents(outagesRes, nowMs);
    events.push(...parsedOutages);
    outageCount = parsedOutages.length;

    const dnssecSummary = (dnssecRes.summary_0 ?? {}) as Record<string, unknown>;
    dnssecPct = parsePct(dnssecSummary.INSECURE !== undefined && dnssecSummary.SECURE !== undefined
      ? dnssecSummary.SECURE
      : dnssecSummary.secure);

    const rcodeSummary = (rcodeRes.summary_0 ?? {}) as Record<string, unknown>;
    noerrorPct = parsePct(rcodeSummary.NOERROR ?? rcodeSummary.noerror);
    nxdomainPct = parsePct(rcodeSummary.NXDOMAIN ?? rcodeSummary.nxdomain);

    const hijackList = Array.isArray(hijacksRes.events) ? hijacksRes.events : [];
    hijackCount = hijackList.length;
    for (const raw of hijackList.slice(0, 5)) {
      if (typeof raw !== "object" || raw === null) continue;
      const h = raw as Record<string, unknown>;
      const id = String(h.id ?? "");
      const hijacker = Number(h.hijacker_asn ?? 0);
      const startMs = Date.parse(String(h.min_hijack_ts ?? ""));
      if (!Number.isFinite(startMs) || startMs <= 0) continue;
      const conf = typeof h.confidence_score === "number" ? h.confidence_score : 0;
      events.push({
        event_id: `radar:hijack:${safeRfc4151IdSync(id || `${hijacker}:${startMs}`)}`,
        source: "radar",
        entity_type: "asn",
        entity_code: String(hijacker || "CA"),
        entity_name: hijacker > 0 ? `AS${hijacker}` : "Canada ASN",
        datasource: "radar_bgp_hijack",
        title: stripHtmlAndControl(`Possible BGP origin hijack (confidence ${conf}) involving AS${hijacker}`, MAX_TITLE_LEN),
        summary: stripHtmlAndControl("Cloudflare Radar BGP anomaly detection event involving Canadian routing.", MAX_SUMMARY_LEN),
        severity: conf >= 8 ? "critical" : "high",
        score: conf,
        started_at_ms: Math.trunc(startMs),
        ended_at_ms: null,
        reference_url: hijacker > 0 ? `https://radar.cloudflare.com/as${hijacker}` : "https://radar.cloudflare.com/ca",
        updated_at_ms: nowMs,
      });
    }

    leakCount = null;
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
        note: "Live Cloudflare Radar API data (CC BY-NC 4.0).",
      },
      events,
    };
  } catch (err) {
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
        note: stripHtmlAndControl(err instanceof Error ? err.message : "Radar API error", 120),
      },
      events: [],
    };
  }
}
