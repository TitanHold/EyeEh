/**
 * Expanded real-time Canadian & global breach / cyber advisory feed aggregator for EyeEh.
 *
 * 8 live-verified public sources:
 * 1. cccs_alerts      - cyber.gc.ca RSS (60m, federal cyber advisory)
 * 2. oipc_ab          - oipc.ab.ca RSS (60m, Alberta PIPA regulator notice)
 * 3. hibp_ca          - haveibeenpwned.com /api/v3/breaches (6h, CC BY 4.0, Canadian entities)
 * 4. ransomware_live  - ransomware.live RSS (60m, unverified threat-actor claims, Canada)
 * 5. databreaches     - databreaches.net RSS (60m, breach disclosures)
 * 6. bleepingcomputer - bleepingcomputer.com RSS (60m, breach/ransomware news)
 * 7. therecord        - therecord.media RSS (60m, breach/cyberattack news)
 * 8. cisa_kev         - cisa.gov KEV JSON (6h, top 15 newest actively exploited CVEs)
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
import type {
  BreachRow,
  BreachSeverity,
  FeedSyncStateRow,
  FetchLike,
} from "../types.ts";

export const MAX_BREACH_FEEDS_PER_TICK = 4;

export const BREACH_SOURCES = [
  {
    key: "cccs_alerts",
    source: "cccs",
    name: "Canadian Centre for Cyber Security (CCCS)",
    url: "https://www.cyber.gc.ca/api/cccs/rss/v1/get?feed=alerts_advisories&lang=en",
    homepage: "https://www.cyber.gc.ca/en/alerts-advisories",
    license: "Open Government Licence — Canada",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["www.cyber.gc.ca", "cyber.gc.ca"],
  },
  {
    key: "oipc_ab",
    source: "oipc_ab",
    name: "OIPC Alberta",
    url: "https://oipc.ab.ca/feed/",
    homepage: "https://oipc.ab.ca/",
    license: "Public regulator notices",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["oipc.ab.ca", "www.oipc.ab.ca"],
  },
  {
    key: "hibp_ca",
    source: "hibp",
    name: "Have I Been Pwned (Canadian entities)",
    url: "https://haveibeenpwned.com/api/v3/breaches",
    homepage: "https://haveibeenpwned.com",
    license: "CC BY 4.0 — Attribution required: Have I Been Pwned (https://haveibeenpwned.com)",
    cadence_ms: 6 * 60 * 60_000,
    allowed_hosts: ["haveibeenpwned.com"],
  },
  {
    key: "ransomware_live",
    source: "ransomware_live",
    name: "Ransomware.live (Canada claims)",
    url: "https://www.ransomware.live/rss.xml",
    homepage: "https://www.ransomware.live/",
    license: "Public threat-actor leak claim tracker (unverified)",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["www.ransomware.live", "ransomware.live"],
  },
  {
    key: "databreaches",
    source: "databreaches",
    name: "DataBreaches.net",
    url: "https://databreaches.net/feed/",
    homepage: "https://databreaches.net/",
    license: "Independent breach reporting",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["databreaches.net", "www.databreaches.net"],
  },
  {
    key: "bleepingcomputer",
    source: "bleepingcomputer",
    name: "BleepingComputer",
    url: "https://www.bleepingcomputer.com/feed/",
    homepage: "https://www.bleepingcomputer.com/",
    license: "Public security journalism",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["www.bleepingcomputer.com", "bleepingcomputer.com"],
  },
  {
    key: "therecord",
    source: "therecord",
    name: "The Record (Recorded Future News)",
    url: "https://therecord.media/feed",
    homepage: "https://therecord.media/",
    license: "Public cybersecurity reporting",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["therecord.media", "www.therecord.media"],
  },
  {
    key: "cisa_kev",
    source: "cisa_kev",
    name: "CISA Known Exploited Vulnerabilities (KEV)",
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    homepage: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
    license: "U.S. Government Public Domain",
    cadence_ms: 6 * 60 * 60_000,
    allowed_hosts: ["www.cisa.gov", "cisa.gov"],
  },
] as const;

const OIPC_BREACH_RE = /breach|cyber|ransomware|leak|unauthorized|compromise|privacy incident/i;
const NEWS_BREACH_RE = /breach|ransomware|cyberattack|leak|data theft|exposes|exposed|hacked|stolen|compromis/i;
const CANADIAN_ENTITY_RE =
  /\b(canada|canadian|albertan?s?|ontario|quebec|québec|alberta|british columbia|manitoba|saskatchewan|nova scotia|new brunswick|newfoundland|prince edward island|yukon|nunavut|toronto|montreal|montréal|vancouver|ottawa|calgary|edmonton|winnipeg|halifax|desjardins|lifelabs|sobeys|london drugs|canadian tire|canada goose|canada life|golf canada|indigo books|sun life|manulife|westjet|air canada|bell canada|rogers|telus|cra)\b/i;

function parseDateMs(raw: unknown, fallbackMs: number): number {
  if (typeof raw === "string" && raw.trim().length > 0) {
    const parsed = Date.parse(raw);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return Math.trunc(fallbackMs);
}

function isCanadianText(text: string): boolean {
  return CANADIAN_ENTITY_RE.test(text) || /\b[a-z0-9-]+\.ca\b/i.test(text);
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
    const ts = parseDateMs(entry.updated, nowMs);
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
      verification: "cyber_advisory",
      is_canadian: 1,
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
    const ts = parseDateMs(entry.updated, nowMs);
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
      verification: "regulator_notice",
      is_canadian: 1,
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
      verification: "confirmed_breach",
      is_canadian: 1,
      reference_url: safeRef,
      attribution: "Have I Been Pwned (CC BY 4.0 — https://haveibeenpwned.com)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
  }
  return out;
}

export function parseRansomwareLiveRss(xml: string, nowMs: number): BreachRow[] {
  const feed = parseFeedXml(xml, 250);
  const src = BREACH_SOURCES[3];
  const out: BreachRow[] = [];
  for (const entry of feed.entries) {
    const rawTitle = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    const rawSummary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    if (!rawTitle || !isCanadianText(`${rawTitle} ${rawSummary}`)) continue;
    const match = rawTitle.match(/^(?:.*?)\s*([A-Za-z0-9._-]+)\s+has just published a new victim\s*:\s*(.+)$/i);
    const group = match ? match[1].trim() : "Ransomware actor";
    const victim = match ? match[2].trim() : rawTitle;
    const cleanSummary = rawSummary.replace(/^\[AI generated\]\s*/i, "").trim();
    const id = `rlive:${safeRfc4151IdSync(entry.link || entry.id || `${group}:${victim}`)}`;
    const refUrl = validateHttpsUrl(entry.link, src.allowed_hosts) ?? src.homepage;
    const ts = parseDateMs(entry.updated, nowMs);
    out.push({
      breach_id: id,
      source: "ransomware_live",
      entity_name: victim,
      domain: null,
      title: stripHtmlAndControl(`${victim} (claimed by ${group})`, MAX_TITLE_LEN),
      summary: cleanSummary || `Unverified ransomware leak-site claim attributed to ${group}.`,
      breach_date: new Date(ts).toISOString().slice(0, 10),
      reported_at_ms: ts,
      pwn_count: null,
      data_classes_json: "[]",
      sector: "Ransomware Leak Claim (Canada)",
      severity: "high",
      verification: "ransomware_claim",
      is_canadian: 1,
      reference_url: refUrl,
      attribution: "Ransomware.live (unverified threat-actor claim)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
    if (out.length >= 25) break;
  }
  return out;
}

function parseNewsBreachRss(
  xml: string,
  src: (typeof BREACH_SOURCES)[4] | (typeof BREACH_SOURCES)[5] | (typeof BREACH_SOURCES)[6],
  nowMs: number,
): BreachRow[] {
  const feed = parseFeedXml(xml);
  const out: BreachRow[] = [];
  for (const entry of feed.entries) {
    const title = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    const summary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    if (!title) continue;
    const canadian = isCanadianText(`${title} ${summary}`);
    if (!canadian && !NEWS_BREACH_RE.test(`${title} ${summary}`)) continue;
    const id = `${src.source}:${safeRfc4151IdSync(entry.id || entry.link || title)}`;
    const refUrl = validateHttpsUrl(entry.link, src.allowed_hosts) ?? src.homepage;
    const ts = parseDateMs(entry.updated, nowMs);
    const severity: BreachSeverity = /million|critical|cyberattack|ransomware|zero-day/i.test(title)
      ? "high"
      : "medium";
    out.push({
      breach_id: id,
      source: src.source,
      entity_name: src.name,
      domain: src.allowed_hosts[0],
      title,
      summary,
      breach_date: new Date(ts).toISOString().slice(0, 10),
      reported_at_ms: ts,
      pwn_count: null,
      data_classes_json: "[]",
      sector: canadian ? "Canadian Breach Reporting" : "Global Breach Reporting",
      severity,
      verification: "confirmed_breach",
      is_canadian: canadian ? 1 : 0,
      reference_url: refUrl,
      attribution: src.name,
      ai_summary: null,
      updated_at_ms: nowMs,
    });
    if (out.length >= 15) break;
  }
  return out;
}

export function parseDataBreachesRss(xml: string, nowMs: number): BreachRow[] {
  return parseNewsBreachRss(xml, BREACH_SOURCES[4], nowMs);
}

export function parseBleepingComputerRss(xml: string, nowMs: number): BreachRow[] {
  return parseNewsBreachRss(xml, BREACH_SOURCES[5], nowMs);
}

export function parseTheRecordRss(xml: string, nowMs: number): BreachRow[] {
  return parseNewsBreachRss(xml, BREACH_SOURCES[6], nowMs);
}

export function parseCisaKevJson(jsonBody: string, nowMs: number): BreachRow[] {
  const parsed = JSON.parse(jsonBody) as { vulnerabilities?: unknown[] };
  const list = Array.isArray(parsed.vulnerabilities) ? parsed.vulnerabilities : [];
  const sorted = [...list]
    .filter((item): item is Record<string, unknown> => typeof item === "object" && item !== null)
    .sort((a, b) => String(b.dateAdded ?? "").localeCompare(String(a.dateAdded ?? "")))
    .slice(0, 15);

  const out: BreachRow[] = [];
  for (const v of sorted) {
    const cve = stripHtmlAndControl(String(v.cveID ?? ""), 40);
    if (!cve) continue;
    const vendor = stripHtmlAndControl(String(v.vendorProject ?? ""), 60);
    const product = stripHtmlAndControl(String(v.product ?? ""), 60);
    const vName = stripHtmlAndControl(String(v.vulnerabilityName ?? cve), 120);
    const desc = stripHtmlAndControl(String(v.shortDescription ?? ""), 240);
    const action = stripHtmlAndControl(String(v.requiredAction ?? ""), 140);
    const dateAdded = typeof v.dateAdded === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v.dateAdded)
      ? v.dateAdded
      : null;
    const reportedAtMs = parseDateMs(dateAdded, nowMs);
    const ransomwareKnown = String(v.knownRansomwareCampaignUse ?? "").toLowerCase() === "known";
    out.push({
      breach_id: `cisa_kev:${safeRfc4151IdSync(cve.toLowerCase())}`,
      source: "cisa_kev",
      entity_name: `${vendor} ${product}`.trim() || cve,
      domain: null,
      title: stripHtmlAndControl(`${cve}: ${vName}`, MAX_TITLE_LEN),
      summary: stripHtmlAndControl(action ? `${desc} Required action: ${action}` : desc, MAX_SUMMARY_LEN),
      breach_date: dateAdded,
      reported_at_ms: reportedAtMs,
      pwn_count: null,
      data_classes_json: JSON.stringify(ransomwareKnown ? ["Ransomware Exploited", "Actively Exploited"] : ["Actively Exploited"]),
      sector: "Actively Exploited CVE (KEV)",
      severity: ransomwareKnown ? "critical" : "high",
      verification: "exploited_cve",
      is_canadian: 0,
      reference_url: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve)}`,
      attribution: "CISA Known Exploited Vulnerabilities (cisa.gov)",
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
 * Fetches up to maxFeedsPerTick due breach/cyber feeds (oldest-synced first) to stay
 * comfortably inside Cloudflare Workers Free subrequest and CPU limits.
 */
export async function fetchDueCanadianBreachFeeds(
  existingSync: ReadonlyMap<string, FeedSyncStateRow>,
  nowMs: number,
  fetchImpl?: FetchLike,
  maxFeedsPerTick = MAX_BREACH_FEEDS_PER_TICK,
): Promise<BreachSyncResult> {
  const due = BREACH_SOURCES.filter((src) => {
    const prev = existingSync.get(src.key);
    return !prev || nowMs - prev.last_synced_at_ms >= src.cadence_ms;
  }).sort((a, b) => {
    const ta = existingSync.get(a.key)?.last_synced_at_ms ?? 0;
    const tb = existingSync.get(b.key)?.last_synced_at_ms ?? 0;
    return ta - tb;
  });

  const batch = due.slice(0, Math.max(1, maxFeedsPerTick));
  const breaches: BreachRow[] = [];
  const syncUpdates: FeedSyncStateRow[] = [];
  const fetchedFeeds: string[] = [];
  const failedFeeds: string[] = [];

  for (const src of batch) {
    const prev = existingSync.get(src.key);
    fetchedFeeds.push(src.key);
    try {
      const isLarge = src.key === "hibp_ca" || src.key === "cisa_kev";
      const res = await fetchQuarantined(src.url, src.allowed_hosts, {
        etag: prev?.etag ?? null,
        lastModified: prev?.last_modified ?? null,
        fetchImpl,
        maxRedirects: 1,
        maxBytes: isLarge ? MAX_LARGE_CATALOG_BYTES : MAX_RESPONSE_BYTES,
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
      switch (src.key) {
        case "cccs_alerts":
          parsedRows = parseCccsRss(res.body, nowMs);
          break;
        case "oipc_ab":
          parsedRows = parseOipcAbRss(res.body, nowMs);
          break;
        case "hibp_ca":
          parsedRows = parseHibpCanadianBreaches(res.body, nowMs);
          break;
        case "ransomware_live":
          parsedRows = parseRansomwareLiveRss(res.body, nowMs);
          break;
        case "databreaches":
          parsedRows = parseDataBreachesRss(res.body, nowMs);
          break;
        case "bleepingcomputer":
          parsedRows = parseBleepingComputerRss(res.body, nowMs);
          break;
        case "therecord":
          parsedRows = parseTheRecordRss(res.body, nowMs);
          break;
        case "cisa_kev":
          parsedRows = parseCisaKevJson(res.body, nowMs);
          break;
      }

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
