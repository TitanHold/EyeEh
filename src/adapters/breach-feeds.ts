/**
 * Canadian entity data breach & cyber advisory feed aggregator for EyeEh Schema v4.
 *
 * Sources:
 * - cyber.gc.ca: Canadian Centre for Cyber Security Alerts & Advisories RSS (60m cadence)
 * - oipc.ab.ca: Alberta OIPC Breach & Cyber Statements RSS (60m cadence)
 * - haveibeenpwned.com: HIBP public /api/v3/breaches catalog filtered to Canadian entities (6h cadence, CC BY 4.0)
 */

import { MAX_LARGE_CATALOG_BYTES, MAX_RESPONSE_BYTES, fetchQuarantined } from "../quarantine-fetch.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  safeRfc4151IdSync,
  stripHtmlAndControl,
  validateHttpsUrl,
} from "../sanitize.ts";
import { parseFeedXml } from "../xml-tokens.ts";
import type { BreachRow, BreachSeverity, FeedSyncStateRow, FetchLike } from "../types.ts";

export const BREACH_SOURCES = [
  {
    key: "cccs_alerts",
    name: "Canadian Centre for Cyber Security (CCCS)",
    url: "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
    homepage: "https://www.cyber.gc.ca/en/alerts-advisories",
    license: "Open Government Licence — Canada",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["www.cyber.gc.ca", "cyber.gc.ca"],
  },
  {
    key: "oipc_ab",
    name: "OIPC Alberta",
    url: "https://oipc.ab.ca/feed/",
    homepage: "https://oipc.ab.ca/",
    license: "Public regulator notices",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["oipc.ab.ca", "www.oipc.ab.ca"],
  },
  {
    key: "hibp_ca",
    name: "Have I Been Pwned (Canadian entities)",
    url: "https://haveibeenpwned.com/api/v3/breaches",
    homepage: "https://haveibeenpwned.com",
    license: "CC BY 4.0 — Attribution required: Have I Been Pwned (https://haveibeenpwned.com)",
    cadence_ms: 6 * 60 * 60_000,
    allowed_hosts: ["haveibeenpwned.com"],
  },
] as const;

const OIPC_BREACH_RE = /breach|cyber|ransomware|leak|unauthorized|compromise|privacy incident/i;
const CANADIAN_ENTITY_RE =
  /\b(canada|canadian|ontario|quebec|québec|alberta|british columbia|manitoba|saskatchewan|nova scotia|new brunswick|toronto|montreal|montréal|vancouver|ottawa|calgary|edmonton|winnipeg|halifax|desjardins|lifelabs|sobeys|london drugs|canadian tire|canada goose|canada life|golf canada|indigo books|sun life|manulife|westjet|air canada|bell canada|rogers|telus|cra)\b/i;

function parseDateMs(raw: unknown, fallbackMs: number): number {
  if (typeof raw === "string" && raw.trim().length > 0) {
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return Math.trunc(fallbackMs);
}

function classifyHibpSeverity(pwnCount: number, dataClasses: readonly string[]): BreachSeverity {
  const lowerClasses = dataClasses.map((c) => c.toLowerCase());
  const sensitive = lowerClasses.some((c) =>
    c.includes("password") || c.includes("social insurance") || c.includes("credit card") || c.includes("health") || c.includes("government"),
  );
  if (pwnCount >= 1_000_000 || (sensitive && pwnCount >= 250_000)) return "critical";
  if (pwnCount >= 100_000 || sensitive) return "high";
  if (pwnCount >= 10_000) return "medium";
  return "low";
}

export function parseCccsRss(xml: string, nowMs: number): BreachRow[] {
  const feed = parseFeedXml(xml);
  const src = BREACH_SOURCES[0];
  const out: BreachRow[] = [];
  for (const entry of feed.entries.slice(0, 20)) {
    const title = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    if (!title) continue;
    const summary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    const id = `cccs:${safeRfc4151IdSync(entry.id || title)}`;
    const refUrl = validateHttpsUrl(entry.link, src.allowed_hosts) ?? src.homepage;
    const ts = parseDateMs(entry.publishedAt, nowMs);
    const severity: BreachSeverity = /critical|active exploitation|alert/i.test(title)
      ? "high"
      : "medium";
    out.push({
      breach_id: id,
      source: "cccs",
      entity_name: "Canadian Centre for Cyber Security",
      domain: "cyber.gc.ca",
      title,
      summary,
      breach_date: new Date(ts).toISOString().slice(0, 10),
      reported_at_ms: ts,
      pwn_count: null,
      data_classes_json: "[]",
      sector: "Federal Cyber Advisory",
      severity,
      reference_url: refUrl,
      attribution: "Canadian Centre for Cyber Security (cyber.gc.ca)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
  }
  return out;
}

export function parseOipcAbRss(xml: string, nowMs: number): BreachRow[] {
  const feed = parseFeedXml(xml);
  const src = BREACH_SOURCES[1];
  const out: BreachRow[] = [];
  for (const entry of feed.entries) {
    const title = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    const summary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    if (!title || !OIPC_BREACH_RE.test(`${title} ${summary}`)) continue;
    const id = `oipc_ab:${safeRfc4151IdSync(entry.id || title)}`;
    const refUrl = validateHttpsUrl(entry.link, src.allowed_hosts) ?? src.homepage;
    const ts = parseDateMs(entry.publishedAt, nowMs);
    out.push({
      breach_id: id,
      source: "oipc_ab",
      entity_name: "OIPC Alberta",
      domain: "oipc.ab.ca",
      title,
      summary,
      breach_date: new Date(ts).toISOString().slice(0, 10),
      reported_at_ms: ts,
      pwn_count: null,
      data_classes_json: "[]",
      sector: "Canadian Privacy Regulator",
      severity: /cyberattack|ransomware|breach/i.test(title) ? "high" : "medium",
      reference_url: refUrl,
      attribution: "OIPC Alberta (oipc.ab.ca)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
  }
  return out;
}

export function parseHibpCanadianBreaches(jsonBody: string, nowMs: number): BreachRow[] {
  const raw = JSON.parse(jsonBody) as unknown;
  if (!Array.isArray(raw)) return [];
  const matched: Array<{ item: Record<string, unknown>; sortMs: number }> = [];
  for (const entry of raw) {
    if (typeof entry !== "object" || entry === null) continue;
    const obj = entry as Record<string, unknown>;
    if (obj.IsFabricated === true || obj.IsSpamList === true) continue;
    const name = String(obj.Name ?? "").trim();
    if (!name) continue;
    const domain = String(obj.Domain ?? "").trim().toLowerCase();
    const title = String(obj.Title ?? name);
    const desc = String(obj.Description ?? "");
    const isCanadian = domain.endsWith(".ca") || CANADIAN_ENTITY_RE.test(`${name} ${title} ${desc}`);
    if (!isCanadian) continue;
    const sortMs = parseDateMs(obj.AddedDate ?? obj.BreachDate, 0);
    matched.push({ item: obj, sortMs });
  }
  matched.sort((a, b) => b.sortMs - a.sortMs);

  const out: BreachRow[] = [];
  for (const { item } of matched.slice(0, 50)) {
    const name = stripHtmlAndControl(String(item.Name ?? ""), 80);
    const title = stripHtmlAndControl(String(item.Title ?? name), MAX_TITLE_LEN);
    const domainRaw = stripHtmlAndControl(String(item.Domain ?? "").toLowerCase(), 120);
    const summary = stripHtmlAndControl(String(item.Description ?? ""), MAX_SUMMARY_LEN);
    const breachDate = typeof item.BreachDate === "string" && /^\d{4}-\d{2}-\d{2}$/.test(item.BreachDate)
      ? item.BreachDate
      : null;
    const reportedAtMs = parseDateMs(item.AddedDate ?? breachDate, nowMs);
    const pwnCount = typeof item.PwnCount === "number" && Number.isFinite(item.PwnCount) && item.PwnCount >= 0
      ? Math.trunc(item.PwnCount)
      : null;
    const dataClasses = Array.isArray(item.DataClasses)
      ? item.DataClasses
          .map((c) => stripHtmlAndControl(String(c ?? ""), 60))
          .filter((c) => c.length > 0)
          .slice(0, 12)
      : [];
    const safeRef = `https://haveibeenpwned.com/PwnedWebsites#${encodeURIComponent(name)}`;
    out.push({
      breach_id: `hibp:${safeRfc4151IdSync(name.toLowerCase())}`,
      source: "hibp",
      entity_name: title || name,
      domain: domainRaw || null,
      title: `${title || name} data breach`,
      summary,
      breach_date: breachDate,
      reported_at_ms: reportedAtMs,
      pwn_count: pwnCount,
      data_classes_json: JSON.stringify(dataClasses),
      sector: "Canadian Entity Breach",
      severity: classifyHibpSeverity(pwnCount ?? 0, dataClasses),
      reference_url: safeRef,
      attribution: "Have I Been Pwned (CC BY 4.0 — https://haveibeenpwned.com)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
  }
  return out;
}

export interface BreachSyncResult {
  breaches: BreachRow[];
  syncUpdates: FeedSyncStateRow[];
  fetchedFeeds: string[];
  failedFeeds: string[];
}

/**
 * Fetches any Canadian breach/cyber feeds whose sync cadence has elapsed.
 * Never throws on individual feed failure; preserves existing rows in D1.
 */
export async function fetchDueCanadianBreachFeeds(
  existingSync: ReadonlyMap<string, FeedSyncStateRow>,
  nowMs: number,
  fetchImpl?: FetchLike,
): Promise<BreachSyncResult> {
  const breaches: BreachRow[] = [];
  const syncUpdates: FeedSyncStateRow[] = [];
  const fetchedFeeds: string[] = [];
  const failedFeeds: string[] = [];

  for (const src of BREACH_SOURCES) {
    const prev = existingSync.get(src.key);
    if (prev && nowMs - prev.last_synced_at_ms < src.cadence_ms) {
      continue;
    }
    fetchedFeeds.push(src.key);
    try {
      const res = await fetchQuarantined(src.url, src.allowed_hosts, {
        etag: prev?.etag ?? null,
        lastModified: prev?.last_modified ?? null,
        fetchImpl,
        maxRedirects: 1,
        maxBytes: src.key === "hibp_ca" ? MAX_LARGE_CATALOG_BYTES : MAX_RESPONSE_BYTES,
      });
      if (res.kind === "not_modified") {
        syncUpdates.push({
          feed_key: src.key,
          etag: res.etag ?? prev?.etag ?? null,
          last_modified: res.lastModified ?? prev?.last_modified ?? null,
          content_sha256: prev?.content_sha256 ?? null,
          last_synced_at_ms: nowMs,
          last_status: 304,
        });
        continue;
      }
      if (prev?.content_sha256 && res.contentSha256 && prev.content_sha256 === res.contentSha256) {
        syncUpdates.push({
          feed_key: src.key,
          etag: res.etag ?? prev.etag,
          last_modified: res.lastModified ?? prev.last_modified,
          content_sha256: res.contentSha256,
          last_synced_at_ms: nowMs,
          last_status: res.status,
        });
        continue;
      }
      let parsedRows: BreachRow[] = [];
      if (src.key === "cccs_alerts") parsedRows = parseCccsRss(res.body, nowMs);
      else if (src.key === "oipc_ab") parsedRows = parseOipcAbRss(res.body, nowMs);
      else if (src.key === "hibp_ca") parsedRows = parseHibpCanadianBreaches(res.body, nowMs);
      breaches.push(...parsedRows);
      syncUpdates.push({
        feed_key: src.key,
        etag: res.etag,
        last_modified: res.lastModified,
        content_sha256: res.contentSha256,
        last_synced_at_ms: nowMs,
        last_status: res.status,
      });
    } catch {
      failedFeeds.push(src.key);
      syncUpdates.push({
        feed_key: src.key,
        etag: prev?.etag ?? null,
        last_modified: prev?.last_modified ?? null,
        content_sha256: prev?.content_sha256 ?? null,
        last_synced_at_ms: nowMs,
        last_status: 0,
      });
    }
  }

  return { breaches, syncUpdates, fetchedFeeds, failedFeeds };
}
