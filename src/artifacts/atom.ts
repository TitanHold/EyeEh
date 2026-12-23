/**
 * RFC 4287 Atom 1.0 feed generator (/feed.xml) with zero CDATA, type="text" summaries,
 * strict XML escaping, and deterministic RFC 4151 tag URIs (E7).
 */

import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  escapeXml,
  safeRfc4151IdSync,
  stripHtmlAndControl,
  validateHttpsUrl,
} from "../sanitize.ts";
import type { IncidentRow, ServiceConfig, ServicesCatalog } from "../types.ts";

const MAX_FEED_ENTRIES = 50;
const DEFAULT_DATA_ORIGIN = "https://data.eyeeh.ca";
const DEFAULT_SITE_ORIGIN = "https://eyeeh.ca";
const STABLE_EMPTY_ISO = "2026-01-01T00:00:00.000Z";

export interface AtomFeedInput {
  catalog: ServicesCatalog;
  incidents: readonly IncidentRow[];
  generatedAtMs?: number;
  dataOrigin?: string;
  siteOrigin?: string;
}

function buildTagUri(slug: string, vendorIncidentId: string, status: string): string {
  const safeSlug = safeRfc4151IdSync(slug);
  const safeId = safeRfc4151IdSync(vendorIncidentId);
  const safeStatus = safeRfc4151IdSync((status || "updated").toLowerCase());
  return `tag:eyeeh.ca,2026:incident:${safeSlug}:${safeId}:${safeStatus}`;
}

function trimTrailingSlashes(value: string): string {
  let end = value.length;
  while (end > 0 && value.charCodeAt(end - 1) === 47) {
    end -= 1;
  }
  return end === value.length ? value : value.slice(0, end);
}

/**
 * Generates an RFC 4287 Atom 1.0 XML feed containing up to 50 recent incidents.
 * Uses deterministic max(updated_at_ms) when generatedAtMs is omitted so unchanged
 * feeds produce identical SHA-256 digests and avoid unnecessary R2 writes.
 */
export function buildAtomFeedXml(input: AtomFeedInput): string {
  const { catalog, incidents, generatedAtMs } = input;
  const dataOrigin = trimTrailingSlashes(input.dataOrigin ?? DEFAULT_DATA_ORIGIN);
  const siteOrigin = trimTrailingSlashes(input.siteOrigin ?? DEFAULT_SITE_ORIGIN);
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
    .slice(0, MAX_FEED_ENTRIES);

  const maxUpdatedMs = sorted.reduce(
    (max, inc) => (inc.updated_at_ms > max ? inc.updated_at_ms : max),
    0,
  );
  const feedUpdatedIso =
    generatedAtMs !== undefined
      ? new Date(generatedAtMs).toISOString()
      : maxUpdatedMs > 0
        ? new Date(maxUpdatedMs).toISOString()
        : STABLE_EMPTY_ISO;

  const lines: string[] = [
    '<?xml version="1.0" encoding="utf-8"?>',
    '<feed xmlns="http://www.w3.org/2005/Atom">',
    "  <id>tag:eyeeh.ca,2026:feed</id>",
    "  <title>EyeEh — Canadian Business Service Status</title>",
    "  <subtitle>Direct platform availability incidents affecting Canadian business operations.</subtitle>",
    `  <updated>${escapeXml(feedUpdatedIso)}</updated>`,
    `  <link rel="self" type="application/atom+xml" href="${escapeXml(`${dataOrigin}/feed.xml`)}"/>`,
    `  <link rel="alternate" type="text/html" href="${escapeXml(`${siteOrigin}/`)}"/>`,
    "  <author>",
    "    <name>EyeEh (TitanHold)</name>",
    "  </author>",
  ];

  for (const inc of sorted) {
    const svc = serviceMap.get(inc.slug);
    const serviceName = svc?.display_name ?? inc.slug;
    const cleanTitle = stripHtmlAndControl(`${serviceName}: ${inc.title}`, MAX_TITLE_LEN);
    const cleanStatus = stripHtmlAndControl(inc.status, 40) || "updated";
    const summaryRaw = inc.summary.length > 0 ? inc.summary : `${serviceName} (${cleanStatus})`;
    const cleanSummary = stripHtmlAndControl(summaryRaw, MAX_SUMMARY_LEN);
    const entryUrl = svc
      ? (validateHttpsUrl(inc.vendor_url, svc.allowed_hosts) ?? svc.official_status_url)
      : `${siteOrigin}/`;
    const tagUri = buildTagUri(inc.slug, inc.vendor_incident_id, cleanStatus);
    const updatedIso = new Date(inc.updated_at_ms).toISOString();
    const publishedIso = new Date(inc.started_at_ms).toISOString();

    lines.push("  <entry>");
    lines.push(`    <id>${escapeXml(tagUri)}</id>`);
    lines.push(`    <title type="text">${escapeXml(cleanTitle)}</title>`);
    lines.push(`    <updated>${escapeXml(updatedIso)}</updated>`);
    lines.push(`    <published>${escapeXml(publishedIso)}</published>`);
    lines.push(`    <link rel="alternate" type="text/html" href="${escapeXml(entryUrl)}"/>`);
    lines.push(`    <category term="${escapeXml(safeRfc4151IdSync(inc.slug))}"/>`);
    lines.push(`    <summary type="text">${escapeXml(cleanSummary)}</summary>`);
    lines.push("  </entry>");
  }

  lines.push("</feed>");
  return `${lines.join("\n")}\n`;
}
