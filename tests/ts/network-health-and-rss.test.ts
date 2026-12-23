import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

import {
  deriveIspStatus,
  parseDnsWireHeader,
  parseDohJsonResponse,
  parseDohWireResponse,
  parseIodaEventsJson,
  parseIodaSignalsJson,
  parsePeeringDbIxpsJson,
  parseRipeAtlasProbesJson,
  parseRipestatCountryStatsJson,
  parseRipestatRoutingStatusJson,
} from "../../src/adapters/network-health.ts";
import { fetchRadarCaSummary, parseRadarOutageEvents } from "../../src/adapters/radar-ca.ts";
import { buildNetworkCaJson } from "../../src/artifacts/json.ts";
import {
  buildBreachesRssXml,
  buildNetworkRssXml,
  buildStatusRssXml,
} from "../../src/artifacts/rss.ts";
import { CATALOG } from "../../src/catalog.ts";
import { CANADIAN_NETWORKS, DNS_RESOLVER_PROBES, buildAsnExternalLinks } from "../../src/network-registry.ts";
import type { BreachRow, IncidentRow, NetworkEventRow } from "../../src/types.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");

describe("Canadian ISP registry & external deep links", () => {
  it("loads >= 20 verified Canadian ASNs and builds safe HTTPS links without scraping bgp.he.net", () => {
    assert.ok(CANADIAN_NETWORKS.length >= 25);
    const asns = new Set(CANADIAN_NETWORKS.map((n) => n.asn));
    for (const required of [812, 6327, 577, 852, 5769, 7992, 11260, 803, 5645, 21949, 6058, 2675, 40568]) {
      assert.equal(asns.has(required), true, `Missing AS${required}`);
    }
    const links = buildAsnExternalLinks(5769);
    assert.equal(links.bgp_he, "https://bgp.he.net/AS5769");
    assert.equal(links.radar, "https://radar.cloudflare.com/as5769");
    assert.equal(links.ripestat, "https://stat.ripe.net/app/launchpad/AS5769");
    assert.equal(links.bgp_tools, "https://bgp.tools/as/5769");
  });
});

describe("Open network health parsers (DoH, IODA, RIPE Atlas, RIPEstat, PeeringDB, Radar)", () => {
  it("parses DoH JSON and RFC 8484 wireformat headers accurately", () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    const jsonRow = parseDohJsonResponse(
      DNS_RESOLVER_PROBES[0],
      JSON.stringify({ Status: 0, AD: true, Answer: [{ data: "257" }, { data: "256" }] }),
      200,
      45,
      now,
    );
    assert.equal(jsonRow.status, "operational");
    assert.equal(jsonRow.dnssec_ad, 1);
    assert.equal(jsonRow.answer_count, 2);

    // DNS wire response header: ID=0, flags=0x81a0 (QR=1, RD=1, AD=1, RCODE=0), QD=1, AN=4
    const wire = new Uint8Array([0, 0, 0x81, 0xa0, 0, 1, 0, 4, 0, 0, 0, 0]);
    const hdr = parseDnsWireHeader(wire);
    assert.deepEqual(hdr, { rcode: 0, ad: true, truncated: false, answerCount: 4 });
    const wireRow = parseDohWireResponse(DNS_RESOLVER_PROBES[2], wire, 200, 62, now);
    assert.equal(wireRow.status, "operational");
    assert.equal(wireRow.dnssec_ad, 1);
    assert.equal(wireRow.answer_count, 4);
    const truncWire = new Uint8Array([0, 0, 0x83, 0x80, 0, 1, 0, 2, 0, 0, 0, 0]);
    assert.equal(parseDnsWireHeader(truncWire)?.truncated, true);
    assert.equal(parseDohWireResponse(DNS_RESOLVER_PROBES[2], truncWire, 200, 50, now).status, "degraded");
    assert.equal(parseDnsWireHeader(new Uint8Array([0, 1, 2])), null);
  });

  it("ignores trailing nulls in IODA signals and derives conservative BGP statuses", () => {
    const sigMap = parseIodaSignalsJson(
      JSON.stringify({
        data: [
          [{ entityCode: "812", values: [100, 100, 100, 98, null, null] }],
          [{ entityCode: "577", values: [200, 200, 200, 60, null] }],
        ],
      }),
    );
    // Latest uses average of last 2 non-null buckets to damp single-bucket blips.
    assert.deepEqual(sigMap.get(812), { latest: 99, baseline: 100 });
    assert.deepEqual(sigMap.get(577), { latest: 130, baseline: 200 });
    assert.equal(
      deriveIspStatus({ announced: 1, ioda_bgp_latest: 98, ioda_bgp_baseline: 100, ris_peers_v4_seeing: 320, ris_peers_v4_total: 323 }).status,
      "operational",
    );
    assert.equal(
      deriveIspStatus({ announced: 1, ioda_bgp_latest: 60, ioda_bgp_baseline: 200, ris_peers_v4_seeing: null, ris_peers_v4_total: null }).status,
      "major_outage",
    );
    assert.equal(
      deriveIspStatus({ announced: 0, ioda_bgp_latest: null, ioda_bgp_baseline: null, ris_peers_v4_seeing: null, ris_peers_v4_total: null }).status,
      "major_outage",
    );
  });

  it("parses IODA events, RIPE Atlas probes, RIPEstat country/routing-status, and PeeringDB IXPs", () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    const events = parseIodaEventsJson(
      JSON.stringify({
        data: [
          {
            location: "asn/6058",
            location_name: "AS6058 (NORTHWESTEL-INC)",
            datasource: "ping-slash24",
            method: "median",
            start: 1796013600,
            duration: 3600,
            status: 0,
            score: 120000,
          },
        ],
      }),
      now,
    );
    assert.equal(events.length, 1);
    assert.equal(events[0].severity, "critical");
    assert.equal(events[0].reference_url, "https://ioda.inetintel.cc.gatech.edu/asn/6058");

    const atlas = parseRipeAtlasProbesJson(
      JSON.stringify({
        count: 2,
        results: [
          { id: 1, asn_v4: 577, is_anchor: false },
          { id: 2, asn_v4: 852, is_anchor: true },
        ],
      }),
    );
    assert.equal(atlas.total, 2);
    assert.equal(atlas.anchors, 1);
    assert.deepEqual(atlas.byAsn.get(852), { count: 1, anchors: 1 });

    const country = parseRipestatCountryStatsJson(
      JSON.stringify({
        data: {
          stats: [
            {
              timeline: [{ starttime: "2026-12-20T00:00:00" }],
              asns_ris: 1559,
              asns_stats: 2535,
              v4_prefixes_ris: 24389,
              v6_prefixes_ris: 3067,
              stats_date: "2026-12-20T00:00:00",
            },
          ],
        },
      }),
    );
    assert.equal(country?.asns_ris, 1559);
    assert.equal(country?.v4_prefixes_ris, 24389);

    const rs = parseRipestatRoutingStatusJson(
      JSON.stringify({
        data: {
          visibility: {
            v4: { ris_peers_seeing: 323, total_ris_peers: 323 },
            v6: { ris_peers_seeing: 313, total_ris_peers: 313 },
          },
          announced_space: { v4: { prefixes: 262, ips: 2859264 }, v6: { prefixes: 11, "48s": 524288 } },
          observed_neighbours: 39,
        },
      }),
    );
    assert.equal(rs.v4_prefixes_ris, 262);
    assert.equal(rs.observed_neighbours, 39);

    const ixps = parsePeeringDbIxpsJson(
      JSON.stringify({
        data: [
          { id: 1, name: "TorIX", city: "Toronto", net_count: 234, website: "https://www.torix.ca/" },
          { id: 2, name: "HttpOnly", city: "X", net_count: 10, website: "http://legacy.example/" },
          { id: 3, name: "Bad", city: "X", net_count: 5, website: "javascript:alert(1)" },
        ],
      }),
    );
    assert.equal(ixps[0].website, "https://www.torix.ca/");
    assert.equal(ixps[1].website, null);
    assert.equal(ixps[2].website, null);
  });

  it("handles optional Cloudflare Radar token_required gracefully and parses outage annotations", async () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    let called = false;
    const res = await fetchRadarCaSummary(undefined, now, async () => {
      called = true;
      return new Response("{}");
    });
    assert.equal(called, false);
    assert.equal(res.summary.status, "token_required");
    assert.equal(res.summary.license, "CC BY-NC 4.0");

    const outages = parseRadarOutageEvents(
      {
        annotations: [
          {
            id: "o1",
            asns: [812],
            startDate: "2026-12-19T10:00:00Z",
            endDate: null,
            description: "Regional disruption",
            outage: { outageCause: "WEATHER", outageType: "REGIONAL" },
          },
        ],
      },
      now,
    );
    assert.equal(outages.length, 1);
    assert.equal(outages[0].entity_code, "812");
    assert.equal(outages[0].ended_at_ms, null);
  });
});

describe("RSS 2.0 feeds & /v1/network-ca.json (E4, E7)", () => {
  it("generates zero-CDATA escaped RSS 2.0 for status, breaches, and network events", () => {
    const now = Date.parse("2026-12-20T12:00:00.000Z");
    const inc: IncidentRow = {
      incident_id: "github:inc-1",
      slug: "github",
      vendor_incident_id: "inc-1",
      title: '<script>alert(1)</script>API & "Auth"',
      summary: '<img src=x onerror=alert(1)>Degraded > 5%',
      impact: "degraded",
      status: "investigating",
      vendor_url: "https://evil.example/phish",
      regions_json: "[]",
      started_at_ms: now - 60_000,
      updated_at_ms: now,
      resolved_at_ms: null,
      source: "platform_probe",
      ai_analysis_json: null,
      ai_analyzed_at_ms: null,
    };
    const statusRss = buildStatusRssXml({ catalog: CATALOG, incidents: [inc] });
    assert.equal(statusRss.includes('<rss version="2.0"'), true);
    assert.equal(statusRss.includes("CDATA"), false);
    assert.equal(statusRss.includes("<script>"), false);
    assert.equal(statusRss.includes("evil.example"), false);
    const statusRssLinks = [...statusRss.matchAll(/<link>([^<]+)<\/link>/g)].map((m) => m[1]);
    assert.equal(
      statusRssLinks.some((href) => new URL(href).href === "https://www.githubstatus.com/"),
      true,
    );

    const breach: BreachRow = {
      breach_id: "hibp:testca",
      source: "hibp",
      entity_name: "Acme Corp",
      domain: "acme.ca",
      title: "Acme Corp claimed",
      summary: "A".repeat(420),
      breach_date: "2026-12-19",
      reported_at_ms: now,
      pwn_count: null,
      data_classes_json: "[]",
      sector: "Retail",
      severity: "high",
      verification: "ransomware_claim",
      is_canadian: 1,
      reference_url: "https://haveibeenpwned.com/PwnedWebsites#Acme",
      attribution: "Have I Been Pwned (CC BY 4.0)",
      ai_summary: null,
      updated_at_ms: now,
    };
    const breachRss = buildBreachesRssXml({ breaches: [breach] });
    assert.equal(breachRss.includes("[Unverified Claim]"), true);
    assert.equal(breachRss.includes("Source: Have I Been Pwned (CC BY 4.0)"), true);
    assert.equal(breachRss.includes("CDATA"), false);

    const ev: NetworkEventRow = {
      event_id: "ioda:abc",
      source: "ioda",
      entity_type: "asn",
      entity_code: "6058",
      entity_name: "AS6058",
      datasource: "bgp",
      title: "AS6058 BGP anomaly",
      summary: "Observed drop",
      severity: "high",
      score: 50000,
      started_at_ms: now,
      ended_at_ms: null,
      reference_url: "https://ioda.inetintel.cc.gatech.edu/asn/6058",
      updated_at_ms: now,
    };
    const netRss = buildNetworkRssXml({ events: [ev] });
    assert.equal(netRss.includes("https://data.eyeeh.ca/network.xml"), true);
    assert.equal(netRss.includes("CDATA"), false);

    const netJson = buildNetworkCaJson({ isps: [], dns: [], events: [ev], meta: [] }) as {
      schema_version: number;
      attribution_notice: string;
      networks: unknown[];
    };
    assert.equal(netJson.schema_version, 1);
    assert.ok(netJson.attribution_notice.includes("Georgia Tech"));
    assert.ok(netJson.attribution_notice.includes("CC BY-NC 4.0"));
    assert.equal(netJson.networks.length, CANADIAN_NETWORKS.length);
  });

  it("validates network.js pure CSV neutralization & safeHttpsUrl helpers", () => {
    const code = readFileSync(join(REPO_ROOT, "site", "assets", "js", "network.js"), "utf8");
    const sandbox: Record<string, unknown> = { URL, Date, Number, Math, String, Array, Object };
    sandbox.globalThis = sandbox;
    vm.runInNewContext(code, sandbox, { filename: "network.js" });
    const api = sandbox.__EYEEH_NET_PURE__ as {
      csvCell: (v: unknown) => string;
      safeHttpsUrl: (v: unknown) => string | null;
      buildNetworksCsv: (rows: unknown[]) => string;
    };
    assert.equal(api.csvCell("=CMD|' /C calc'!A0"), `"'=CMD|' /C calc'!A0"`);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("https://bgp.he.net/AS812"), "https://bgp.he.net/AS812");
    const csv = api.buildNetworksCsv([{ asn: 812, name: "Rogers", tier: "national", region: "CA", status: "operational", links: { bgp_he: "https://bgp.he.net/AS812" } }]);
    assert.ok(csv.includes('"AS812"'));
  });

  it("enforces RFC 9111 Cache-Control without s-maxage or must-revalidate in site/_headers", () => {
    const headers = readFileSync(join(REPO_ROOT, "site", "_headers"), "utf8");
    assert.equal(/s-maxage/i.test(headers), false);
    assert.equal(/must-revalidate/i.test(headers), false);
    assert.ok(headers.includes("! Cache-Control"));
    assert.ok(headers.includes("stale-while-revalidate="));
    assert.ok(headers.includes("stale-if-error=86400"));
  });
});
