/**
 * Expanded real-time Canadian & global data leak, ransomware, breach & cyber advisory aggregator.
 *
 * 10 structured public sources:
 *  1. cccs_alerts      - cyber.gc.ca RSS (60m, federal cyber advisory)
 *  2. oipc_ab          - oipc.ab.ca RSS (60m, Alberta PIPA regulator notice)
 *  3. hibp_ca          - haveibeenpwned.com /api/v3/breaches (6h, CC BY 4.0, Canadian entities)
 *  4. ransomfeed_ca    - api.ransomfeed.it/country/Canada (2h, JSON ransomware victim claims)
 *  5. ransomware_live  - api.ransomware.live /v2/recentvictims (60m, JSON unverified threat-actor claims, Canada)
 *  6. ransomlook_leaks - ransomlook.io /api/leaks/leaks (6h, CIRCL indexed data leak archives)
 *  7. xposedornot_ca   - api.xposedornot.com/v1/breaches (6h, JSON breach disclosures, Canada)
 *  8. databreaches     - databreaches.net RSS (60m, breach disclosures)
 *  9. therecord        - therecord.media RSS (60m, breach/cyberattack news)
 * 10. cisa_kev         - cisa.gov KEV JSON (6h, top 15 newest actively exploited CVEs)
 */

import {
  MAX_LARGE_CATALOG_BYTES,
  MAX_RESPONSE_BYTES,
  QuarantineError,
  fetchQuarantined,
} from "../quarantine-fetch.ts";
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
const MAX_RANSOMLOOK_DETAILS_PER_SYNC = 3;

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
    key: "ransomfeed_ca",
    source: "ransomfeed",
    name: "Ransomfeed (Canada victims)",
    url: "https://api.ransomfeed.it/country/Canada",
    homepage: "https://www.ransomfeed.it/",
    license: "Public ransomware & extortion tracker (unverified threat-actor claims)",
    cadence_ms: 2 * 60 * 60_000,
    allowed_hosts: ["api.ransomfeed.it", "www.ransomfeed.it", "ransomfeed.it"],
  },
  {
    key: "ransomware_live",
    source: "ransomware_live",
    name: "Ransomware.live (Canada claims)",
    url: "https://api.ransomware.live/v2/recentvictims",
    homepage: "https://www.ransomware.live/",
    license: "Public threat-actor leak claim tracker (unverified)",
    cadence_ms: 60 * 60_000,
    allowed_hosts: ["api.ransomware.live", "www.ransomware.live", "ransomware.live"],
  },
  {
    key: "ransomlook_leaks",
    source: "ransomlook_leaks",
    name: "CIRCL RansomLook (Canada leaks)",
    url: "https://www.ransomlook.io/api/leaks/leaks",
    homepage: "https://www.ransomlook.io/leaks",
    license: "CIRCL RansomLook open-source data leak index",
    cadence_ms: 6 * 60 * 60_000,
    allowed_hosts: ["www.ransomlook.io", "ransomlook.io"],
  },
  {
    key: "xposedornot_ca",
    source: "xposedornot",
    name: "XposedOrNot (Canadian entities)",
    url: "https://api.xposedornot.com/v1/breaches",
    homepage: "https://xposedornot.com/xposed",
    license: "Public open-source breach intelligence (XposedOrNot)",
    cadence_ms: 6 * 60 * 60_000,
    allowed_hosts: ["api.xposedornot.com", "xposedornot.com"],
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
const PLACEHOLDER_VICTIM_RE = /^Company\s*#\d+$/i;
const CRITICAL_SECTOR_RE = /health|hospital|government|administration|utility|energy|bank|financ/i;
const CA_DOMAIN_RE = /(?:^|\.)[a-z0-9-]+\.ca$/i;
const HOSTNAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$/i;

const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;

const CANADIAN_ENTITY_RE =
  /\b(canada|canadian|albertan?s?|ontario|quebec|québec|alberta|british columbia|manitoba|saskatchewan|nova scotia|new brunswick|newfoundland|prince edward island|yukon|nunavut|toronto|montreal|montréal|vancouver|ottawa|calgary|edmonton|winnipeg|halifax|desjardins|lifelabs|sobeys|loblaws|london drugs|canadian ?tire|canada ?goose|canada ?life|golf ?canada|indigo books|sun ?life|manulife|westjet|air ?canada|bell (?:canada|mts|media|mobility|aliant)|rogers (?:communications|wireless|media|bank)|rogers\.com|telus|canada revenue agency|cra-arc|agence du revenu du canada|shopify|wattpad|500px|ashley ?madison|giant ?tiger|scotiabank|rbc|cibc|bmo|td bank|wealthsimple|kijiji|cineplex|lululemon|aritzia|tim ?hortons|aldo|stantec|blackberry|ncix|hootsuite|canada post|purolator|icbc|saaq|metrolinx|translink|bc hydro|hydro-qu[eé]bec|enbridge|suncor|cenovus|bombardier|magna|opentext|postmillennial|levitt-safety|radiologie|shopperplus|fair ?vote canada|school district 42)\b/i;

function asString(val: unknown): string {
  return typeof val === "string"
    ? val
    : typeof val === "number" && Number.isFinite(val)
      ? String(val)
      : "";
}

function parseDateMs(raw: unknown, fallbackMs: number): number {
  if (typeof raw === "string" && raw.trim().length > 0) {
    let normalized = raw.trim();
    // Handle "YYYY-MM-DD HH:MM:SS" timestamps without an explicit timezone suffix.
    if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/.test(normalized)) {
      normalized = normalized.replace(" ", "T") + "Z";
    }
    const parsed = Date.parse(normalized);
    if (Number.isFinite(parsed) && parsed > 0) {
      return Math.trunc(parsed);
    }
  }
  return Math.trunc(fallbackMs);
}

function normalizeBareHostname(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  let cleaned = raw.trim().toLowerCase();
  if (!cleaned) return null;
  cleaned = cleaned.replace(/^https?:\/\//, "");
  cleaned = cleaned.replace(/[/?#].*$/, "");
  cleaned = cleaned.replace(/^www\./, "");
  if (HOSTNAME_RE.test(cleaned)) {
    return cleaned.slice(0, 120);
  }
  return null;
}

const NON_CANADIAN_FP_DOMAINS: ReadonlySet<string> = new Set([
  "goosecreek.com",
  "givesendgo.com",
  "eyeem.com",
  "pipingrock.com",
  "blackberryfans.org",
  "cannabis.com",
]);

const INCIDENTAL_CA_MENTION_RE =
  /\b(?:sold|shipped|ships|shipping|deliver(?:s|ed|ing)?|available|marketed)\s+(?:in|to)\s+canada\b|\bcanadian\s+donors?\b/gi;

function isTruthyFlag(val: unknown): boolean {
  return (
    val === true ||
    val === 1 ||
    (typeof val === "string" && ["1", "true", "yes"].includes(val.trim().toLowerCase()))
  );
}

function isExcludedFalsePositiveDomain(domain: string | null | undefined): boolean {
  return domain !== null && domain !== undefined && NON_CANADIAN_FP_DOMAINS.has(domain);
}

function isCanadianDomain(raw: string | null | undefined): boolean {
  if (!raw) return false;
  const host = normalizeBareHostname(raw);
  return host !== null && CA_DOMAIN_RE.test(host);
}

function isCanadianText(text: string): boolean {
  return CANADIAN_ENTITY_RE.test(text) || /\b[a-z0-9-]+\.ca(?:\b|$)/i.test(text);
}

function classifyHibpSeverity(pwnCount: number, dataClasses: readonly string[]): BreachSeverity {
  const lowerClasses = dataClasses.map((c) => c.toLowerCase());
  const sensitive = lowerClasses.some((c) =>
    c.includes("password") ||
    c.includes("social insurance") ||
    c.includes("credit card") ||
    c.includes("health") ||
    c.includes("government") ||
    c.includes("sin"),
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
    const domainNorm = normalizeBareHostname(obj.Domain);
    if (isExcludedFalsePositiveDomain(domainNorm)) continue;
    const title = String(obj.Title ?? name);
    const desc = String(obj.Description ?? "");
    const cleanedDesc = desc.replace(INCIDENTAL_CA_MENTION_RE, " ");
    const isCanadian = isCanadianDomain(domainNorm) || CANADIAN_ENTITY_RE.test(`${name} ${title} ${cleanedDesc}`);
    if (!isCanadian) continue;
    const sortMs = parseDateMs(obj.AddedDate ?? obj.BreachDate, 0);
    matched.push({ item: obj, sortMs });
  }
  matched.sort((a, b) => b.sortMs - a.sortMs);

  const out: BreachRow[] = [];
  for (const { item } of matched.slice(0, 50)) {
    const name = stripHtmlAndControl(String(item.Name ?? ""), 80);
    const title = stripHtmlAndControl(String(item.Title ?? name), MAX_TITLE_LEN);
    const domainNorm = normalizeBareHostname(item.Domain);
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
      domain: domainNorm,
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

export function parseRansomfeedCanadaJson(jsonBody: string, nowMs: number): BreachRow[] {
  const raw = JSON.parse(jsonBody) as unknown;
  if (!Array.isArray(raw)) return [];
  const out: BreachRow[] = [];
  for (const entry of raw) {
    if (typeof entry !== "object" || entry === null) continue;
    const item = entry as Record<string, unknown>;
    const victim = stripHtmlAndControl(asString(item.victim), 120);
    if (!victim || PLACEHOLDER_VICTIM_RE.test(victim)) continue;
    const gang = stripHtmlAndControl(asString(item.gang), 60) || "Ransomware actor";
    const domain = normalizeBareHostname(item.website);
    const idNum = Number(item.id);
    const hasNumericId = Number.isInteger(idNum) && idNum > 0;
    const idKey = hasNumericId
      ? String(Math.trunc(idNum))
      : asString(item.hash) || `${gang}:${victim}`;
    const refUrl = hasNumericId
      ? `https://www.ransomfeed.it/index.php?page=post_details&id_post=${Math.trunc(idNum)}`
      : "https://www.ransomfeed.it/";
    const ts = parseDateMs(item.date, nowMs);
    const breachDate = new Date(ts).toISOString().slice(0, 10);
    const workSectorRaw = stripHtmlAndControl(asString(item.work_sector), 80);
    const sector =
      workSectorRaw && workSectorRaw.toLowerCase() !== "unknown"
        ? workSectorRaw
        : "Ransomware Leak Claim (Canada)";
    const city = stripHtmlAndControl(asString(item.city), 60);
    const region = stripHtmlAndControl(asString(item.region), 60);
    const desc = stripHtmlAndControl(asString(item.description), 320);
    const locParts = [city, region].filter((p) => p.length > 0).join(", ");
    const summaryParts: string[] = [];
    if (desc) summaryParts.push(desc);
    if (locParts) summaryParts.push(`Location: ${locParts}.`);
    if (workSectorRaw && workSectorRaw.toLowerCase() !== "unknown") {
      summaryParts.push(`Sector: ${workSectorRaw}.`);
    }
    const summary =
      stripHtmlAndControl(summaryParts.join(" "), MAX_SUMMARY_LEN) ||
      `Unverified ransomware leak-site claim targeting Canadian organization attributed to ${gang}.`;
    const severity: BreachSeverity = CRITICAL_SECTOR_RE.test(workSectorRaw) ? "critical" : "high";
    const fortibleed = isTruthyFlag(item.fortibleed_leak);

    out.push({
      breach_id: `rfeed:${safeRfc4151IdSync(idKey)}`,
      source: "ransomfeed",
      entity_name: victim,
      domain,
      title: stripHtmlAndControl(`${victim} (claimed by ${gang})`, MAX_TITLE_LEN),
      summary,
      breach_date: breachDate,
      reported_at_ms: ts,
      pwn_count: null,
      data_classes_json: fortibleed ? JSON.stringify(["FortiBleed Leak"]) : "[]",
      sector,
      severity,
      verification: "ransomware_claim",
      is_canadian: 1,
      reference_url: refUrl,
      attribution: "Ransomfeed (unverified threat-actor claim)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
    if (out.length >= 100) break;
  }
  return out;
}

export function parseRansomwareLiveApiJson(jsonBody: string, nowMs: number): BreachRow[] {
  const raw = JSON.parse(jsonBody) as unknown;
  if (!Array.isArray(raw)) return [];
  const src = BREACH_SOURCES[4];
  const out: BreachRow[] = [];
  for (const entry of raw) {
    if (typeof entry !== "object" || entry === null) continue;
    const item = entry as Record<string, unknown>;
    const country = asString(item.country).trim().toUpperCase();
    const victim = stripHtmlAndControl(asString(item.victim), 120);
    if (!victim) continue;
    const domain = normalizeBareHostname(item.domain);
    const desc = stripHtmlAndControl(asString(item.description), MAX_SUMMARY_LEN);
    const isCa =
      country === "CA" ||
      country === "CANADA" ||
      isCanadianDomain(domain) ||
      isCanadianText(`${victim} ${desc}`);
    if (!isCa) continue;
    const group = stripHtmlAndControl(asString(item.group) || "Ransomware actor", 60);
    const rawUrl = asString(item.url);
    const refUrl = validateHttpsUrl(rawUrl, src.allowed_hosts) ?? src.homepage;
    const ts = parseDateMs(item.discovered ?? item.attackdate, nowMs);
    const breachDateRaw = asString(item.attackdate ?? item.discovered).trim();
    const breachDate = /^\d{4}-\d{2}-\d{2}/.test(breachDateRaw)
      ? breachDateRaw.slice(0, 10)
      : new Date(ts).toISOString().slice(0, 10);
    const activity = stripHtmlAndControl(asString(item.activity), 80);
    const severity: BreachSeverity = CRITICAL_SECTOR_RE.test(activity) ? "critical" : "high";
    const idKey = rawUrl || `${group}:${victim}:${breachDate}`;
    out.push({
      breach_id: `rlive:${safeRfc4151IdSync(idKey)}`,
      source: "ransomware_live",
      entity_name: victim,
      domain,
      title: stripHtmlAndControl(`${victim} (claimed by ${group})`, MAX_TITLE_LEN),
      summary: desc || `Unverified ransomware leak-site claim attributed to ${group}.`,
      breach_date: breachDate,
      reported_at_ms: ts,
      pwn_count: null,
      data_classes_json: "[]",
      sector: activity || "Ransomware Leak Claim (Canada)",
      severity,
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

export function parseRansomwareLiveRss(xml: string, nowMs: number): BreachRow[] {
  const feed = parseFeedXml(xml, 250);
  const src = BREACH_SOURCES[4];
  const out: BreachRow[] = [];
  for (const entry of feed.entries) {
    const rawTitle = stripHtmlAndControl(entry.title, MAX_TITLE_LEN);
    const rawSummary = stripHtmlAndControl(entry.summary, MAX_SUMMARY_LEN);
    if (!rawTitle || !isCanadianText(`${rawTitle} ${rawSummary}`)) continue;
    const match = rawTitle.match(/^([A-Za-z0-9._-]+)\s+has just published a new victim\s*:\s*(.+)$/i)
      ?? rawTitle.match(/\s([A-Za-z0-9._-]+)\s+has just published a new victim\s*:\s*(.+)$/i);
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

export interface RansomLookLeakCandidate {
  id: number;
  row: BreachRow;
}

export function parseRansomLookLeaksList(jsonBody: string, nowMs: number): RansomLookLeakCandidate[] {
  const raw = JSON.parse(jsonBody) as unknown;
  if (!Array.isArray(raw)) return [];
  const candidates: RansomLookLeakCandidate[] = [];
  for (const entry of raw) {
    if (typeof entry !== "object" || entry === null) continue;
    const obj = entry as Record<string, unknown>;
    const idNum = Number(obj.id);
    if (!Number.isInteger(idNum) || idNum <= 0) continue;
    const name = stripHtmlAndControl(String(obj.name ?? ""), 120);
    if (!name) continue;
    const domain = normalizeBareHostname(name);
    const isCa = (domain !== null && isCanadianDomain(domain)) || CANADIAN_ENTITY_RE.test(name);
    if (!isCa) continue;
    const id = Math.trunc(idNum);
    candidates.push({
      id,
      row: {
        breach_id: `rlook:${id}`,
        source: "ransomlook_leaks",
        entity_name: name,
        domain,
        title: stripHtmlAndControl(`${name} — indexed data leak`, MAX_TITLE_LEN),
        summary: "Data leak archive indexed by CIRCL RansomLook.",
        breach_date: null,
        reported_at_ms: nowMs,
        pwn_count: null,
        data_classes_json: "[]",
        sector: "Indexed Data Leak (Canada)",
        severity: "high",
        verification: "data_leak",
        is_canadian: 1,
        reference_url: "https://www.ransomlook.io/leaks",
        attribution: "CIRCL RansomLook (https://www.ransomlook.io/leaks)",
        ai_summary: null,
        updated_at_ms: nowMs,
      },
    });
  }
  candidates.sort((a, b) => b.id - a.id);
  return candidates.slice(0, 30);
}

export function applyRansomLookLeakDetail(
  row: BreachRow,
  detailJson: string,
  nowMs: number,
): BreachRow {
  const obj = JSON.parse(detailJson) as Record<string, unknown>;
  if (typeof obj !== "object" || obj === null) return row;
  const recordsStr = String(obj.records ?? "").replace(/[,\s]/g, "");
  const recordsNum = /^\d+$/.test(recordsStr) ? Number(recordsStr) : null;
  const pwnCount =
    recordsNum !== null && Number.isFinite(recordsNum) && recordsNum >= 0
      ? Math.trunc(recordsNum)
      : row.pwn_count;
  const columns = Array.isArray(obj.columns)
    ? obj.columns
        .map((c) => stripHtmlAndControl(String(c ?? ""), 60))
        .filter((c) => c.length > 0)
        .slice(0, 12)
    : [];
  const indexedRaw = typeof obj.indexed === "string" ? obj.indexed.trim() : "";
  const hasDate = /^\d{4}-\d{2}-\d{2}$/.test(indexedRaw);
  const breachDate = hasDate ? indexedRaw : row.breach_date;
  const reportedAtMs = hasDate ? parseDateMs(indexedRaw, row.reported_at_ms) : row.reported_at_ms;
  const size = stripHtmlAndControl(String(obj.size ?? ""), 40);
  const meta = stripHtmlAndControl(String(obj.meta ?? ""), 220);
  const parts = ["Data leak archive indexed by CIRCL RansomLook."];
  if (size) parts.push(`Archive size: ${size}.`);
  if (pwnCount !== null && pwnCount > 0) {
    parts.push(`Records: ${pwnCount.toLocaleString("en-CA")}.`);
  }
  if (meta) parts.push(meta);
  const summary = stripHtmlAndControl(parts.join(" "), MAX_SUMMARY_LEN) || row.summary;
  const severity = classifyHibpSeverity(pwnCount ?? 0, columns);

  return {
    ...row,
    summary,
    breach_date: breachDate,
    reported_at_ms: reportedAtMs,
    pwn_count: pwnCount,
    data_classes_json: columns.length > 0 ? JSON.stringify(columns) : row.data_classes_json,
    severity,
    updated_at_ms: nowMs,
  };
}

export function parseXposedOrNotCanadianBreaches(jsonBody: string, nowMs: number): BreachRow[] {
  const parsed = JSON.parse(jsonBody) as unknown;
  const rawList = Array.isArray(parsed)
    ? parsed
    : typeof parsed === "object" &&
        parsed !== null &&
        Array.isArray((parsed as { exposedBreaches?: unknown[] }).exposedBreaches)
      ? (parsed as { exposedBreaches: unknown[] }).exposedBreaches
      : [];
  const matched: Array<{ item: Record<string, unknown>; sortMs: number }> = [];
  for (const entry of rawList) {
    if (typeof entry !== "object" || entry === null) continue;
    const obj = entry as Record<string, unknown>;
    const breachId = String(obj.breachID ?? "").trim();
    if (!breachId) continue;
    const domain = normalizeBareHostname(obj.domain);
    if (isExcludedFalsePositiveDomain(domain)) continue;
    const desc = String(obj.exposureDescription ?? "");
    const cleanedDesc = desc.replace(INCIDENTAL_CA_MENTION_RE, " ");
    const industry = String(obj.industry ?? "");
    const isCa =
      isCanadianDomain(domain) ||
      isCanadianText(`${breachId} ${domain ?? ""} ${cleanedDesc} ${industry}`);
    if (!isCa) continue;
    const sortMs = parseDateMs(obj.addedDate ?? obj.breachedDate, 0);
    matched.push({ item: obj, sortMs });
  }
  matched.sort((a, b) => b.sortMs - a.sortMs);

  const out: BreachRow[] = [];
  for (const { item } of matched.slice(0, 50)) {
    const breachId = stripHtmlAndControl(String(item.breachID ?? ""), 80);
    if (!breachId) continue;
    const domain = normalizeBareHostname(item.domain);
    const summary =
      stripHtmlAndControl(String(item.exposureDescription ?? ""), MAX_SUMMARY_LEN) ||
      `Data breach disclosure indexed by XposedOrNot for ${breachId}.`;
    const rawBreachDate = String(item.breachedDate ?? "").trim();
    const breachDate = /^\d{4}-\d{2}-\d{2}/.test(rawBreachDate) ? rawBreachDate.slice(0, 10) : null;
    const reportedAtMs = parseDateMs(item.addedDate ?? breachDate, nowMs);
    const exposedNum = Number(item.exposedRecords);
    const pwnCount =
      Number.isFinite(exposedNum) && exposedNum >= 0 ? Math.trunc(exposedNum) : null;
    let rawClasses: unknown[] = [];
    if (Array.isArray(item.exposedData)) {
      rawClasses = item.exposedData;
    } else if (typeof item.exposedData === "string") {
      rawClasses = item.exposedData.split(/[;,]/);
    }
    const dataClasses = rawClasses
      .map((c) => stripHtmlAndControl(String(c ?? ""), 60))
      .filter((c) => c.length > 0)
      .slice(0, 12);
    const industry = stripHtmlAndControl(String(item.industry ?? ""), 80);

    out.push({
      breach_id: `xon:${safeRfc4151IdSync(breachId.toLowerCase())}`,
      source: "xposedornot",
      entity_name: breachId,
      domain,
      title: stripHtmlAndControl(`${breachId} data breach`, MAX_TITLE_LEN),
      summary,
      breach_date: breachDate,
      reported_at_ms: reportedAtMs,
      pwn_count: pwnCount,
      data_classes_json: JSON.stringify(dataClasses),
      sector: industry || "Canadian Entity Breach",
      severity: classifyHibpSeverity(pwnCount ?? 0, dataClasses),
      verification: "confirmed_breach",
      is_canadian: 1,
      // Keep strict host-pinned HTTPS reference URL (E6).
      reference_url: "https://xposedornot.com/xposed",
      attribution: "XposedOrNot (https://xposedornot.com)",
      ai_summary: null,
      updated_at_ms: nowMs,
    });
  }
  return out;
}

function parseNewsBreachRss(
  xml: string,
  src: (typeof BREACH_SOURCES)[7] | (typeof BREACH_SOURCES)[8],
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
      verification: "news_report",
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
  return parseNewsBreachRss(xml, BREACH_SOURCES[7], nowMs);
}

export function parseTheRecordRss(xml: string, nowMs: number): BreachRow[] {
  return parseNewsBreachRss(xml, BREACH_SOURCES[8], nowMs);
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
    const cve = stripHtmlAndControl(asString(v.cveID), 40);
    if (!cve) continue;
    const vendor = stripHtmlAndControl(asString(v.vendorProject), 60);
    const product = stripHtmlAndControl(asString(v.product), 60);
    const vName = stripHtmlAndControl(asString(v.vulnerabilityName) || cve, 120);
    const desc = stripHtmlAndControl(asString(v.shortDescription), 240);
    const action = stripHtmlAndControl(asString(v.requiredAction), 140);
    const dateAdded = typeof v.dateAdded === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v.dateAdded)
      ? v.dateAdded
      : null;
    const reportedAtMs = parseDateMs(dateAdded, nowMs);
    const ransomwareKnown = asString(v.knownRansomwareCampaignUse).toLowerCase() === "known";
    const refUrl = CVE_ID_RE.test(cve)
      ? `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(cve.toUpperCase())}`
      : BREACH_SOURCES[9].homepage;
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
      reference_url: refUrl,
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
 * Fetches up to maxFeedsPerTick due breach/leak/ransomware feeds (oldest-synced first) to stay
 * comfortably inside Cloudflare Workers Free subrequest and CPU limits.
 */
export async function fetchDueCanadianBreachFeeds(
  existingSync: ReadonlyMap<string, FeedSyncStateRow>,
  nowMs: number,
  fetchImpl?: FetchLike,
  maxFeedsPerTick = MAX_BREACH_FEEDS_PER_TICK,
  enrichedRansomLookIds?: ReadonlySet<string>,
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
      const isLarge =
        src.key === "hibp_ca" || src.key === "cisa_kev" || src.key === "xposedornot_ca";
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
      const listUnchanged =
        Boolean(prev?.content_sha256 && res.contentSha256 && prev.content_sha256 === res.contentSha256);
      if (listUnchanged && src.key !== "ransomlook_leaks") {
        syncUpdates.push({
          feed_key: src.key,
          etag: res.etag ?? prev?.etag ?? null,
          last_modified: res.lastModified ?? prev?.last_modified ?? null,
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
        case "ransomfeed_ca":
          parsedRows = parseRansomfeedCanadaJson(res.body, nowMs);
          break;
        case "ransomware_live":
          parsedRows = res.body.trimStart().startsWith("<")
            ? parseRansomwareLiveRss(res.body, nowMs)
            : parseRansomwareLiveApiJson(res.body, nowMs);
          break;
        case "ransomlook_leaks": {
          const candidates = parseRansomLookLeaksList(res.body, nowMs);
          parsedRows = [];
          let detailsFetched = 0;
          for (let i = 0; i < candidates.length; i += 1) {
            const candidate = candidates[i];
            const alreadyEnriched = enrichedRansomLookIds?.has(candidate.row.breach_id) ?? false;
            if (!alreadyEnriched && detailsFetched < MAX_RANSOMLOOK_DETAILS_PER_SYNC) {
              detailsFetched += 1;
              try {
                const detail = await fetchQuarantined(
                  `https://www.ransomlook.io/api/leaks/leaks/${candidate.id}`,
                  src.allowed_hosts,
                  {
                    fetchImpl,
                    maxRedirects: 1,
                    maxBytes: MAX_RESPONSE_BYTES,
                  },
                );
                if (detail.kind === "ok" && detail.body) {
                  parsedRows.push(applyRansomLookLeakDetail(candidate.row, detail.body, nowMs));
                  continue;
                }
              } catch {
                // Detail enrichment is best-effort; keep base leak record.
              }
            }
            if (!listUnchanged) {
              parsedRows.push(candidate.row);
            }
          }
          if (listUnchanged && parsedRows.length === 0) {
            syncUpdates.push({
              feed_key: src.key,
              etag: res.etag ?? prev?.etag ?? null,
              last_modified: res.lastModified ?? prev?.last_modified ?? null,
              content_sha256: res.contentSha256,
              last_synced_at_ms: nowMs,
              last_status: res.status,
            });
            continue;
          }
          break;
        }
        case "xposedornot_ca":
          parsedRows = parseXposedOrNotCanadianBreaches(res.body, nowMs);
          break;
        case "databreaches":
          parsedRows = parseDataBreachesRss(res.body, nowMs);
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
    } catch (err) {
      failedFeeds.push(src.key);
      const httpStatus =
        err instanceof QuarantineError && typeof err.status === "number" ? err.status : 0;
      // Retry transient failures within ~1 hour instead of stalling 6-hour cadence feeds.
      const retryBackoffMs = nowMs - Math.max(0, src.cadence_ms - 60 * 60_000);
      syncUpdates.push({
        feed_key: src.key,
        etag: prev?.etag ?? null,
        last_modified: prev?.last_modified ?? null,
        content_sha256: prev?.content_sha256 ?? null,
        last_synced_at_ms: retryBackoffMs,
        last_status: httpStatus,
      });
    }
  }

  return { breaches, syncUpdates, fetchedFeeds, failedFeeds };
}
