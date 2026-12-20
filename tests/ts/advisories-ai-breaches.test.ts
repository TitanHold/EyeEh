import assert from "node:assert/strict";
import { describe, it } from "node:test";

import {
  fetchDueCanadianBreachFeeds,
  parseBleepingComputerRss,
  parseCccsRss,
  parseCisaKevJson,
  parseDataBreachesRss,
  parseHibpCanadianBreaches,
  parseOipcAbRss,
  parseRansomwareLiveRss,
  parseTheRecordRss,
} from "../../src/adapters/breach-feeds.ts";
import { pollVendorAdvisory } from "../../src/adapters/vendor-advisories.ts";
import { AI_MODEL, analyzeIncidentWithAi, sanitizeAiOutageAnalysis } from "../../src/ai-analyzer.ts";
import { buildBreachesJson } from "../../src/artifacts/json.ts";
import { SERVICES_BY_SLUG } from "../../src/catalog.ts";
import type { IncidentRow, ServiceConfig } from "../../src/types.ts";

const NOW_MS = Date.parse("2026-12-20T05:00:00Z");

function mustService(slug: string): ServiceConfig {
  const svc = SERVICES_BY_SLUG.get(slug);
  assert.ok(svc, `Expected service ${slug}`);
  return svc;
}

describe("dual-signal vendor advisories (Schema v4)", () => {
  it("parses Statuspage v2 unresolved advisories tagged source=vendor_advisory", async () => {
    const cf = mustService("cloudflare");
    const res = await pollVendorAdvisory(cf, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(
          JSON.stringify({
            incidents: [
              {
                id: "cf-adv-1",
                name: "<script>x()</script>YYZ routing maintenance",
                impact: "minor",
                status: "investigating",
                shortlink: "javascript:alert(1)",
                created_at: "2026-12-20T04:00:00Z",
                updated_at: "2026-12-20T04:30:00Z",
                components: [{ name: "YYZ - Toronto" }],
                incident_updates: [{ body: "<b>Mitigating</b> latency" }],
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
    });
    assert.equal(res.fetched, true);
    assert.equal(res.failed, false);
    assert.equal(res.authoritative, true);
    assert.equal(res.incidents.length, 1);
    assert.equal(res.incidents[0].source, "vendor_advisory");
    assert.equal(res.incidents[0].title, "YYZ routing maintenance");
    assert.equal(res.incidents[0].summary, "Mitigating latency");
    assert.equal(res.incidents[0].vendor_url, cf.official_status_url);
    assert.equal(res.incidents[0].ca_impacted, true);
  });

  it("isolates upstream failures gracefully without throwing", async () => {
    const gh = mustService("github");
    const res = await pollVendorAdvisory(gh, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("error", { status: 503 }),
    });
    assert.equal(res.failed, true);
    assert.equal(res.authoritative, false);
    assert.equal(res.incidents.length, 0);
  });

  it("drops RESOLVED, stale, and non-Canadian RSS/Atom advisories while keeping active ca-central-1", async () => {
    const aws = mustService("aws");
    const rssXml = `<?xml version="1.0"?><rss><channel>
      <item><guid>res-1</guid><title>RESOLVED: Storage issue in ca-central-1</title><description>Fixed</description><link>https://status.aws.amazon.com/1</link><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
      <item><guid>uae-1</guid><title>Service disruption in me-central-1</title><description>UAE only</description><link>https://status.aws.amazon.com/2</link><pubDate>Sun, 20 Dec 2026 04:00:00 GMT</pubDate></item>
      <item><guid>old-1</guid><title>Service disruption in ca-central-1</title><description>Old</description><link>https://status.aws.amazon.com/3</link><pubDate>Mon, 01 Dec 2026 04:00:00 GMT</pubDate></item>
      <item><guid>ca-1</guid><title>Service disruption: elevated errors in ca-central-1</title><description>Montreal API errors</description><link>https://status.aws.amazon.com/4</link><pubDate>Sun, 20 Dec 2026 04:30:00 GMT</pubDate></item>
    </channel></rss>`;
    const res = await pollVendorAdvisory(aws, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(rssXml, { status: 200, headers: { "content-type": "application/rss+xml" } }),
    });
    assert.equal(res.failed, false);
    assert.equal(res.incidents.length, 1);
    assert.match(res.incidents[0].title, /ca-central-1/);
    assert.equal(res.incidents[0].source, "vendor_advisory");
  });
});

describe("Cloudflare Workers AI outage analyzer (Schema v4)", () => {
  it("strips HTML/XSS and clamps layer enum from Workers AI JSON output", async () => {
    const badOutput = {
      response: JSON.stringify({
        summary: "<script>alert(1)</script>Elevated API latency affecting <b>Toronto</b>.",
        likely_layer: "INVALID_LAYER",
        canadian_smb_impact: "Delayed webhooks & OAuth sign-ins.",
        mitigations: ["Retry with backoff", "<img src=x onerror=alert(1)>Check status page", "3", "4"],
      }),
    };
    const parsed = sanitizeAiOutageAnalysis(badOutput, "abc123", NOW_MS);
    assert.ok(parsed);
    assert.equal(parsed.model, AI_MODEL);
    assert.equal(parsed.likely_layer, "Unknown");
    assert.equal(parsed.summary.includes("<script>"), false);
    assert.equal(parsed.mitigations.length, 3);
    assert.equal(parsed.mitigations[1].includes("onerror"), false);

    const inc: IncidentRow = {
      incident_id: "github:adv:1",
      slug: "github",
      vendor_incident_id: "adv-1",
      title: "Actions delayed",
      summary: "Investigating queues",
      impact: "degraded",
      status: "investigating",
      vendor_url: "https://www.githubstatus.com/",
      regions_json: "[]",
      started_at_ms: NOW_MS,
      updated_at_ms: NOW_MS,
      resolved_at_ms: null,
      source: "vendor_advisory",
      ai_analysis_json: null,
      ai_analyzed_at_ms: null,
    };
    const aiRes = await analyzeIncidentWithAi(
      { run: async () => badOutput },
      mustService("github"),
      inc,
      "hash1",
      NOW_MS,
    );
    assert.ok(aiRes);
    assert.equal(aiRes.source_hash, "hash1");
  });
});

describe("Canadian entity breaches & cyber advisories (Schema v4)", () => {
  it("parses CCCS RSS, OIPC AB breach notices, and HIBP Canadian breaches with CC BY 4.0 attribution", () => {
    const cccsXml = `<?xml version="1.0"?><rss><channel><item>
      <guid>av26-1289</guid>
      <title><![CDATA[SonicWall critical security advisory (AV26-1289)]]></title>
      <description><![CDATA[<p>Patch firmware immediately.</p>]]></description>
      <link>https://www.cyber.gc.ca/en/alerts-advisories/av26-1289</link>
      <pubDate>Sun, 20 Dec 2026 02:00:00 GMT</pubDate>
    </item></channel></rss>`;
    const cccs = parseCccsRss(cccsXml, NOW_MS);
    assert.equal(cccs.length, 1);
    assert.equal(cccs[0].source, "cccs");
    assert.equal(cccs[0].severity, "high");

    const oipcXml = `<?xml version="1.0"?><rss><channel>
      <item><guid>1</guid><title>Statement on cyberattack and data breach</title><description>Investigation active</description><link>https://oipc.ab.ca/cyber-1</link><pubDate>Sun, 20 Dec 2026 01:00:00 GMT</pubDate></item>
      <item><guid>2</guid><title>Annual holiday office hours</title><description>Closed Dec 25</description><link>https://oipc.ab.ca/hours</link><pubDate>Sun, 20 Dec 2026 01:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const oipc = parseOipcAbRss(oipcXml, NOW_MS);
    assert.equal(oipc.length, 1);
    assert.equal(oipc[0].source, "oipc_ab");

    const hibpJson = JSON.stringify([
      {
        Name: "ExampleCa",
        Title: "Example Canada",
        Domain: "example.ca",
        BreachDate: "2026-11-01",
        AddedDate: "2026-12-01T00:00:00Z",
        PwnCount: 250000,
        Description: '<script>x()</script>Impacted <a href="https://example.ca">Canadian</a> users.',
        DataClasses: ["Email addresses", "Passwords"],
        IsFabricated: false,
        IsSpamList: false,
      },
      {
        Name: "ForeignCo",
        Title: "Foreign Co",
        Domain: "foreign.example",
        BreachDate: "2026-11-01",
        AddedDate: "2026-12-02T00:00:00Z",
        PwnCount: 999999,
        Description: "Global retailer incident.",
        DataClasses: ["Emails"],
        IsFabricated: false,
        IsSpamList: false,
      },
    ]);
    const hibp = parseHibpCanadianBreaches(hibpJson, NOW_MS);
    assert.equal(hibp.length, 1);
    assert.equal(hibp[0].source, "hibp");
    assert.equal(hibp[0].severity, "critical");
    assert.equal(hibp[0].summary.includes("<script>"), false);
    assert.ok(hibp[0].attribution.includes("haveibeenpwned.com"));

    const doc = buildBreachesJson({ breaches: [...cccs, ...oipc, ...hibp], generatedAtMs: NOW_MS }) as {
      schema_version: number;
      attribution_notice: string;
      counts: {
        total: number;
        canadian_total: number;
        confirmed_breaches: number;
        ransomware_claims: number;
        cyber_advisories: number;
        exploited_cves: number;
      };
    };
    assert.equal(doc.schema_version, 4);
    assert.ok(doc.attribution_notice.includes("haveibeenpwned.com"));
    assert.deepEqual(doc.counts, {
      total: 3,
      canadian_total: 3,
      confirmed_breaches: 1,
      ransomware_claims: 0,
      cyber_advisories: 2,
      exploited_cves: 0,
    });
  });

  it("parses Ransomware.live (Canada), DataBreaches.net, BleepingComputer, The Record, CISA KEV, and caps feeds per tick", async () => {
    const rliveXml = `<?xml version="1.0"?><rss><channel>
      <item><title>LockTest has just published a new victim : Example Maple Corp</title><description>[AI generated] Toronto, Ontario, Canada retailer.</description><link>https://www.ransomware.live/id/1</link><pubDate>Sun, 20 Dec 2026 02:00:00 GMT</pubDate></item>
      <item><title>LockTest has just published a new victim : NonTarget GmbH</title><description>Berlin Germany manufacturing firm.</description><link>https://www.ransomware.live/id/2</link><pubDate>Sun, 20 Dec 2026 02:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const rlive = parseRansomwareLiveRss(rliveXml, NOW_MS);
    assert.equal(rlive.length, 1);
    assert.equal(rlive[0].verification, "ransomware_claim");
    assert.equal(rlive[0].is_canadian, 1);
    assert.equal(rlive[0].summary.startsWith("[AI generated]"), false);

    const dbXml = `<?xml version="1.0"?><rss><channel>
      <item><title>About 350,000 Albertans may be affected by cyberattack</title><description>Province says investigation ongoing.</description><link>https://databreaches.net/2026/12/19/ab/</link><pubDate>Sat, 19 Dec 2026 20:38:37 +0000</pubDate></item>
    </channel></rss>`;
    const dbs = parseDataBreachesRss(dbXml, NOW_MS);
    assert.equal(dbs.length, 1);
    assert.equal(dbs[0].is_canadian, 1);

    const bcXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Major ransomware breach hits health network</title><description>Millions exposed.</description><link>https://www.bleepingcomputer.com/news/1</link><pubDate>Sun, 20 Dec 2026 03:00:00 GMT</pubDate></item>
    </channel></rss>`;
    assert.equal(parseBleepingComputerRss(bcXml, NOW_MS).length, 1);

    const trXml = `<?xml version="1.0"?><rss><channel>
      <item><title>Canadian firm reports cyberattack and data theft</title><description>Investigation active.</description><link>https://therecord.media/1</link><pubDate>Sun, 20 Dec 2026 03:00:00 GMT</pubDate></item>
    </channel></rss>`;
    const tr = parseTheRecordRss(trXml, NOW_MS);
    assert.equal(tr.length, 1);
    assert.equal(tr[0].is_canadian, 1);

    const kevJson = JSON.stringify({
      vulnerabilities: [
        {
          cveID: "CVE-2026-152070",
          vendorProject: "Acronis",
          product: "Cyber Protect",
          vulnerabilityName: "Auth Bypass",
          dateAdded: "2026-12-18",
          shortDescription: "Actively exploited flaw.",
          requiredAction: "Patch immediately.",
          knownRansomwareCampaignUse: "Known",
        },
      ],
    });
    const kev = parseCisaKevJson(kevJson, NOW_MS);
    assert.equal(kev.length, 1);
    assert.equal(kev[0].verification, "exploited_cve");
    assert.equal(kev[0].severity, "critical");

    const syncRes = await fetchDueCanadianBreachFeeds(
      new Map(),
      NOW_MS,
      async () => new Response('{"vulnerabilities":[]}', { status: 200, headers: { "content-type": "application/json" } }),
      4,
    );
    assert.equal(syncRes.fetchedFeeds.length, 4);
  });
});
