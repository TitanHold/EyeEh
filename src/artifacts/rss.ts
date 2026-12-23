/**
 * RSS 2.0 feed generators (/rss.xml, /breaches.xml, /network.xml) enforcing invariant E7:
 * zero CDATA, strict XML escaping, plain-text length-capped titles/descriptions,
 * HTTPS-only links, RFC 822 UTC dates, and deterministic RFC 4151 tag GUIDs.
 */

import { deduplicateBreaches } from "./json.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  escapeXml,
  safeRfc4151IdSync,
  stripHtmlAndControl,
  validateHttpsUrl,
  validatePublicHttpsUrl,
} from "../sanitize.ts";
import type {
  BreachRow,
  IncidentRow,
  NetworkEventRow,
  ServiceConfig,
  ServicesCatalog,
} from "../types.ts";

const MAX_RSS_ITEMS = 50;
const DEFAULT_DATA_ORIGIN = "https://data.eyeeh.ca";
const DEFAULT_SITE_ORIGIN = "https://eyeeh.ca";
const STABLE_EMPTY_MS = Date.parse("2026-01-01T00:00:00.000Z");

export interface RssItemSpec {
  guid: string;
  title: string;
  link: string;
  description: string;
  category: string;
  pubDateMs: number;
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

function toRfc822Utc(epochMs: number): string {
  const safe =
    Number.isFinite(epochMs) && epochMs > 0 && epochMs <= 8_640_000_000_000_000
      ? Math.trunc(epochMs)
      : STABLE_EMPTY_MS;
  return new Date(safe).toUTCString();
}

function renderRssChannel(opts: {
  title: string;
  link: string;
  selfUrl: string;
  description: string;
  language?: string;
  ttlMinutes: number;
  lastBuildMs: number;
  items: readonly RssItemSpec[];
}): string {
  const lines: string[] = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom">',
    "  <channel>",
    `    <title>${escapeXml(opts.title)}</title>`,
    `    <link>${escapeXml(opts.link)}</link>`,
    `    <description>${escapeXml(opts.description)}</description>`,
    `    <language>${escapeXml(opts.language ?? "en-ca")}</language>`,
    `    <ttl>${Math.max(1, Math.trunc(opts.ttlMinutes))}</ttl>`,
    `    <lastBuildDate>${escapeXml(toRfc822Utc(opts.lastBuildMs))}</lastBuildDate>`,
    `    <atom:link href="${escapeXml(opts.selfUrl)}" rel="self" type="application/rss+xml"/>`,
  ];

  for (const item of opts.items.slice(0, MAX_RSS_ITEMS)) {
    lines.push("    <item>");
    lines.push(`      <title>${escapeXml(stripHtmlAndControl(item.title, MAX_TITLE_LEN))}</title>`);
    lines.push(`      <link>${escapeXml(item.link)}</link>`);
    lines.push(`      <guid isPermaLink="false">${escapeXml(item.guid)}</guid>`);
    lines.push(`      <pubDate>${escapeXml(toRfc822Utc(item.pubDateMs))}</pubDate>`);
    lines.push(`      <category>${escapeXml(stripHtmlAndControl(item.category, 64))}</category>`);
    lines.push(`      <description>${escapeXml(stripHtmlAndControl(item.description, MAX_SUMMARY_LEN))}</description>`);
    lines.push("    </item>");
  }

  lines.push("  </channel>");
  lines.push("</rss>");
  return `${lines.join("\n")}\n`;
}

/** Builds RSS 2.0 feed for service status incidents & vendor advisories (/rss.xml). */
export function buildStatusRssXml(input: {
  catalog: ServicesCatalog;
  incidents: readonly IncidentRow[];
  generatedAtMs?: number;
  dataOrigin?: string;
  siteOrigin?: string;
}): string {
  const dataOrigin = trimTrailingSlashes(input.dataOrigin ?? DEFAULT_DATA_ORIGIN);
  const siteOrigin = trimTrailingSlashes(input.siteOrigin ?? DEFAULT_SITE_ORIGIN);
  const serviceMap = new Map<string, ServiceConfig>(
    input.catalog.services.map((svc) => [svc.slug, svc]),
  );

  const sorted = [...input.incidents]
    .sort((a, b) =>
      b.updated_at_ms !== a.updated_at_ms
        ? b.updated_at_ms - a.updated_at_ms
        : a.incident_id.localeCompare(b.incident_id),
    )
    .slice(0, MAX_RSS_ITEMS);

  const maxUpdated = sorted.reduce((max, i) => (i.updated_at_ms > max ? i.updated_at_ms : max), 0);
  const lastBuildMs = input.generatedAtMs ?? (maxUpdated > 0 ? maxUpdated : STABLE_EMPTY_MS);

  const items: RssItemSpec[] = sorted.map((inc) => {
    const svc = serviceMap.get(inc.slug);
    const serviceName = svc?.display_name ?? inc.slug;
    const cleanStatus = stripHtmlAndControl(inc.status, 40) || "updated";
    const safeUrl = svc
      ? (validateHttpsUrl(inc.vendor_url, svc.allowed_hosts) ?? svc.official_status_url)
      : `${siteOrigin}/`;
    return {
      guid: `tag:eyeeh.ca,2026:incident:${safeRfc4151IdSync(inc.slug)}:${safeRfc4151IdSync(inc.vendor_incident_id)}:${safeRfc4151IdSync(cleanStatus.toLowerCase())}`,
      title: `${serviceName}: ${inc.title}`,
      link: safeUrl,
      description: inc.summary.length > 0 ? inc.summary : `${serviceName} (${cleanStatus})`,
      category: inc.source === "vendor_advisory" ? "vendor-advisory" : "platform-probe",
      pubDateMs: inc.updated_at_ms,
    };
  });

  return renderRssChannel({
    title: "EyeEh — Canadian Business Service Status",
    link: `${siteOrigin}/`,
    selfUrl: `${dataOrigin}/rss.xml`,
    description: "Direct platform availability incidents and official vendor advisories affecting Canadian businesses.",
    ttlMinutes: 5,
    lastBuildMs,
    items,
  });
}

/** Builds RSS 2.0 feed for Canadian entity breaches, ransomware claims & cyber advisories (/breaches.xml). */
export function buildBreachesRssXml(input: {
  breaches: readonly BreachRow[];
  generatedAtMs?: number;
  dataOrigin?: string;
  siteOrigin?: string;
}): string {
  const dataOrigin = trimTrailingSlashes(input.dataOrigin ?? DEFAULT_DATA_ORIGIN);
  const siteOrigin = trimTrailingSlashes(input.siteOrigin ?? DEFAULT_SITE_ORIGIN);

  const sorted = deduplicateBreaches(input.breaches)
    .map((entry) => entry.row)
    .sort((a, b) =>
      b.reported_at_ms !== a.reported_at_ms
        ? b.reported_at_ms - a.reported_at_ms
        : a.breach_id.localeCompare(b.breach_id),
    )
    .slice(0, MAX_RSS_ITEMS);

  const maxReported = sorted.reduce((max, b) => (b.reported_at_ms > max ? b.reported_at_ms : max), 0);
  const lastBuildMs = input.generatedAtMs ?? (maxReported > 0 ? maxReported : STABLE_EMPTY_MS);

  const items: RssItemSpec[] = sorted.map((b) => {
    const safeUrl = validatePublicHttpsUrl(b.reference_url) ?? `${siteOrigin}/breaches/`;
    const prefix = b.verification === "ransomware_claim" ? "[Unverified Claim] " : "";
    const attrSuffix = b.attribution
      ? ` Source: ${stripHtmlAndControl(b.attribution, 110)}`
      : "";
    const bodyBudget = Math.max(40, MAX_SUMMARY_LEN - attrSuffix.length);
    const cleanBody = stripHtmlAndControl(b.summary || b.title, bodyBudget);
    return {
      guid: `tag:eyeeh.ca,2026:breach:${safeRfc4151IdSync(b.breach_id)}`,
      title: `${prefix}${b.title}`,
      link: safeUrl,
      description: `${cleanBody}${attrSuffix}`,
      category: b.verification,
      pubDateMs: b.reported_at_ms,
    };
  });

  return renderRssChannel({
    title: "EyeEh — Canadian Breaches & Cyber Advisories",
    link: `${siteOrigin}/breaches/`,
    selfUrl: `${dataOrigin}/breaches.xml`,
    description: "Canadian entity data breaches (incl. HIBP CC BY 4.0), unverified ransomware leak claims, CCCS/OIPC notices, and CISA KEVs.",
    ttlMinutes: 60,
    lastBuildMs,
    items,
  });
}

/** Builds RSS 2.0 feed for Canadian ISP BGP/IODA/Radar network anomalies (/network.xml). */
export function buildNetworkRssXml(input: {
  events: readonly NetworkEventRow[];
  generatedAtMs?: number;
  dataOrigin?: string;
  siteOrigin?: string;
}): string {
  const dataOrigin = trimTrailingSlashes(input.dataOrigin ?? DEFAULT_DATA_ORIGIN);
  const siteOrigin = trimTrailingSlashes(input.siteOrigin ?? DEFAULT_SITE_ORIGIN);

  const sorted = [...input.events]
    .sort((a, b) =>
      b.started_at_ms !== a.started_at_ms
        ? b.started_at_ms - a.started_at_ms
        : a.event_id.localeCompare(b.event_id),
    )
    .slice(0, MAX_RSS_ITEMS);

  const maxTs = sorted.reduce(
    (max, e) => (Math.max(e.started_at_ms, e.updated_at_ms) > max ? Math.max(e.started_at_ms, e.updated_at_ms) : max),
    0,
  );
  const lastBuildMs = input.generatedAtMs ?? (maxTs > 0 ? maxTs : STABLE_EMPTY_MS);

  const items: RssItemSpec[] = sorted.map((e) => {
    const safeUrl = validatePublicHttpsUrl(e.reference_url) ?? `${siteOrigin}/network/`;
    return {
      guid: `tag:eyeeh.ca,2026:network:${safeRfc4151IdSync(e.event_id)}`,
      title: e.title,
      link: safeUrl,
      description: e.summary || e.title,
      category: `${e.source}:${e.datasource}`,
      pubDateMs: e.started_at_ms,
    };
  });

  return renderRssChannel({
    title: "EyeEh — Canadian Network & BGP Health",
    link: `${siteOrigin}/network/`,
    selfUrl: `${dataOrigin}/network.xml`,
    description: "Canadian ISP BGP routing anomalies, active-probing drops, and outage telemetry from IODA, RIPEstat, RIPE Atlas, and Cloudflare Radar.",
    ttlMinutes: 30,
    lastBuildMs,
    items,
  });
}
