import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import {
  fetchDueCanadianBreachFeeds,
  parseCisaKevJson,
  parseHibpCanadianBreaches,
  parseTheRecordRss,
  parseXposedOrNotCanadianBreaches,
} from "../../src/adapters/breach-feeds.ts";
import {
  deriveIspStatus,
  fetchDueCanadianNetworkHealth,
} from "../../src/adapters/network-health.ts";
import { pollPlatformProbe } from "../../src/adapters/platform-probe.ts";
import { fetchRadarCaSummary } from "../../src/adapters/radar-ca.ts";
import { sanitizeAiOutageAnalysis } from "../../src/ai-analyzer.ts";
import { buildBreachesJson } from "../../src/artifacts/json.ts";
import { buildBreachesRssXml } from "../../src/artifacts/rss.ts";
import { SERVICES_BY_SLUG } from "../../src/catalog.ts";
import {
  loadRecentIncidents,
  persistShardResults,
  persistVendorAdvisories,
  pruneRetentionTick,
  upsertBreaches,
} from "../../src/d1-ledger.ts";
import { runPollTick } from "../../src/index.ts";
import type {
  BreachRow,
  D1LikeDatabase,
  D1LikePreparedStatement,
  D1Result,
  Env,
  R2LikeBucket,
  ServiceStateRow,
} from "../../src/types.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const NOW_MS = Date.parse("2026-12-22T01:10:00.000Z");

class SqliteD1Adapter implements D1LikeDatabase {
  readonly db: DatabaseSync;

  constructor() {
    this.db = new DatabaseSync(":memory:");
    for (const file of [
      "0001_init.sql",
      "0002_probe_metrics.sql",
      "0003_advisories_ai_breaches.sql",
      "0004_breach_sources.sql",
      "0005_leak_ransom_feeds.sql",
      "0006_network_health.sql",
      "0007_audit_optimizations.sql",
    ]) {
      this.db.exec(readFileSync(join(REPO_ROOT, "migrations", "d1", file), "utf8"));
    }
  }

  prepare(query: string): D1LikePreparedStatement {
    let bound: unknown[] = [];
    const db = this.db;
    const isSelect = /^\s*(?:SELECT|EXPLAIN|WITH|PRAGMA)\b/i.test(query);
    const stmt: D1LikePreparedStatement = {
      bind(...values: unknown[]) {
        bound = values;
        return stmt;
      },
      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        const rows = db.prepare(query).all(...(bound as never[])) as Record<string, unknown>[];
        const row = rows[0];
        if (!row) return null;
        return (colName !== undefined ? row[colName] : row) as T;
      },
      async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        if (!isSelect) {
          return stmt.run<T>();
        }
        const rows = db.prepare(query).all(...(bound as never[])) as T[];
        return {
          results: rows,
          success: true,
          meta: { rows_read: rows.length, rows_written: 0, changes: 0 },
        };
      },
      async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        const info = db.prepare(query).run(...(bound as never[]));
        const changes = Number(info.changes ?? 0);
        return {
          results: [] as T[],
          success: true,
          meta: { rows_read: 0, rows_written: changes, changes },
        };
      },
    };
    return stmt;
  }

  async batch<T = Record<string, unknown>>(
    statements: D1LikePreparedStatement[],
  ): Promise<D1Result<T>[]> {
    const out: D1Result<T>[] = [];
    for (const s of statements) {
      out.push(await s.all<T>());
    }
    return out;
  }
}

class SpyR2 implements R2LikeBucket {
  readonly puts: string[] = [];
  async put(key: string): Promise<unknown> {
    this.puts.push(key);
    return { key };
  }
}

function makeFakeHealthyFetch() {
  return async (url: string): Promise<Response> => {
    if (url.includes("stat.ripe.net/data/as-overview")) {
      return new Response('{"status":"ok","data":{"announced": true,"resource":"812"}}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    }
    for (const svc of SERVICES_BY_SLUG.values()) {
      const pc = svc.probe_config;
      if (!pc) continue;
      if (url === pc.url || url === pc.secondary_url) {
        const status = pc.expect_status[0];
        const ct = pc.expect_content_type
          ? (pc.expect_content_type.includes("/") ? pc.expect_content_type : `application/${pc.expect_content_type}`)
          : "text/plain";
        return new Response(`ok ${pc.expect_body_contains ?? ""}`, {
          status,
          headers: { "content-type": ct },
        });
      }
    }
    return new Response('{"incidents":[],"active_incidents":[],"largestatus":"up","status":{"indicator":"none"}}', {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
}

describe("audit regression fixes (SQL, quota, BGP, breaches, AI, RSS)", () => {
  it("applies migrations 0001..0007 cleanly, removes legacy FP domains, and indexes loadRecentIncidents", async () => {
    const d1 = new SqliteD1Adapter();
    // Verify 0007 deletes pre-filter false positives idempotently.
    d1.db.exec(`INSERT INTO breaches (breach_id, source, entity_name, domain, title, summary, reported_at_ms, sector, severity, verification, is_canadian, reference_url, attribution, updated_at_ms)
      VALUES ('xon:cannabisforum', 'xposedornot', 'CannabisForum', 'cannabis.com', 'CannabisForum data breach', 'desc', ${NOW_MS}, 'Forum', 'medium', 'confirmed_breach', 1, 'https://xposedornot.com/xposed', 'XposedOrNot', ${NOW_MS});`);
    d1.db.exec(readFileSync(join(REPO_ROOT, "migrations", "d1", "0007_audit_optimizations.sql"), "utf8"));
    const fpCount = d1.db.prepare("SELECT COUNT(*) AS n FROM breaches WHERE domain = 'cannabis.com'").all() as Array<{ n: number }>;
    assert.equal(fpCount[0].n, 0);

    // Verify query plans use indexes instead of full table scans.
    const planActive = d1.db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT incident_id FROM incidents WHERE resolved_at_ms IS NULL ORDER BY updated_at_ms DESC LIMIT 200",
      )
      .all() as Array<{ detail: string }>;
    assert.ok(planActive.some((r) => r.detail.includes("idx_incidents_active")), JSON.stringify(planActive));
    const planUpdated = d1.db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT incident_id FROM incidents WHERE updated_at_ms >= ?1 ORDER BY updated_at_ms DESC LIMIT 200",
      )
      .all(NOW_MS - 86_400_000) as Array<{ detail: string }>;
    assert.ok(planUpdated.some((r) => r.detail.includes("idx_incidents_updated")), JSON.stringify(planUpdated));

    // Verify upsertBreaches preserves enriched RansomLook rows and skips unchanged rewrites.
    const enriched: BreachRow = {
      breach_id: "rlook:4559",
      source: "ransomlook_leaks",
      entity_name: "canadagoose.com",
      domain: "canadagoose.com",
      title: "canadagoose.com — indexed data leak",
      summary: "Archive size: 329 MB. Records: 712,549.",
      breach_date: "2026-03-23",
      reported_at_ms: Date.parse("2026-03-23T00:00:00Z"),
      pwn_count: 712549,
      data_classes_json: '["email_address","fullname"]',
      sector: "Indexed Data Leak (Canada)",
      severity: "critical",
      verification: "data_leak",
      is_canadian: 1,
      reference_url: "https://www.ransomlook.io/leaks",
      attribution: "CIRCL RansomLook",
      ai_summary: null,
      updated_at_ms: NOW_MS - 3_600_000,
    };
    const firstUp = await upsertBreaches(d1, [enriched]);
    assert.equal(firstUp.rowsWritten, 1);

    const placeholder: BreachRow = {
      ...enriched,
      summary: "Data leak archive indexed by CIRCL RansomLook.",
      breach_date: null,
      reported_at_ms: NOW_MS,
      pwn_count: null,
      data_classes_json: "[]",
      severity: "high",
      updated_at_ms: NOW_MS,
    };
    const secondUp = await upsertBreaches(d1, [placeholder]);
    assert.equal(secondUp.rowsWritten, 0);
    const stored = d1.db.prepare("SELECT breach_date, pwn_count, summary, severity, data_classes_json FROM breaches WHERE breach_id = 'rlook:4559'").all() as Array<Record<string, unknown>>;
    assert.equal(stored[0].breach_date, "2026-03-23");
    assert.equal(stored[0].pwn_count, 712549);
    assert.equal(stored[0].severity, "critical");
    assert.equal(stored[0].summary, enriched.summary);
    assert.equal(stored[0].data_classes_json, enriched.data_classes_json);

    // Verify persistVendorAdvisories skips unchanged rewrites.
    const advResult = {
      slug: "cloudflare",
      fetched: true,
      notModified: false,
      failed: false,
      authoritative: false,
      isRssWindowed: false,
      etag: null,
      lastModified: null,
      incidents: [
        {
          incident_id: "cloudflare:adv:1",
          slug: "cloudflare",
          vendor_incident_id: "adv-1",
          title: "WARP geo issue",
          summary: "Investigating",
          impact: "degraded" as const,
          status: "investigating",
          vendor_url: "https://www.cloudflarestatus.com/",
          regions: ["YYZ"],
          ca_impacted: true,
          started_at_ms: NOW_MS - 60_000,
          updated_at_ms: NOW_MS - 30_000,
          resolved_at_ms: null,
          source: "vendor_advisory" as const,
        },
      ],
    };
    const adv1 = await persistVendorAdvisories(d1, [advResult], NOW_MS);
    assert.equal(adv1.rowsWritten, 1);
    const adv2 = await persistVendorAdvisories(d1, [advResult], NOW_MS + 120_000);
    assert.equal(adv2.rowsWritten, 0);

    // Verify persistShardResults closes stale duplicate open platform_probe incidents.
    await persistShardResults(
      d1,
      new Map(),
      [
        {
          slug: "rogers",
          shard: 0,
          status: "major_outage",
          status_detail: "fail 1",
          region_summary: {},
          incidents: [
            {
              incident_id: "rogers:probe-old",
              slug: "rogers",
              vendor_incident_id: "probe-old",
              title: "Rogers failing",
              summary: "Old",
              impact: "major_outage",
              status: "investigating",
              vendor_url: "https://www.rogers.com/support/outage",
              regions: [],
              ca_impacted: true,
              started_at_ms: NOW_MS - 1_200_000,
              updated_at_ms: NOW_MS - 1_000_000,
              resolved_at_ms: null,
              source: "platform_probe",
            },
          ],
          etag: null,
          last_modified: null,
          content_sha256: null,
          checked_at_ms: NOW_MS - 1_000_000,
          latency_ms: 100,
          http_status: 200,
          not_modified: false,
          failed: true,
          consecutive_failures: 2,
          backoff_until_ms: 0,
          incidents_authoritative: false,
        },
      ],
      NOW_MS - 1_000_000,
      new Set(),
    );
    await persistShardResults(
      d1,
      new Map(),
      [
        {
          slug: "rogers",
          shard: 0,
          status: "major_outage",
          status_detail: "fail 2",
          region_summary: {},
          incidents: [
            {
              incident_id: "rogers:probe-new",
              slug: "rogers",
              vendor_incident_id: "probe-new",
              title: "Rogers failing",
              summary: "New",
              impact: "major_outage",
              status: "investigating",
              vendor_url: "https://www.rogers.com/support/outage",
              regions: [],
              ca_impacted: true,
              started_at_ms: NOW_MS,
              updated_at_ms: NOW_MS,
              resolved_at_ms: null,
              source: "platform_probe",
            },
          ],
          etag: null,
          last_modified: null,
          content_sha256: null,
          checked_at_ms: NOW_MS,
          latency_ms: 100,
          http_status: 200,
          not_modified: false,
          failed: true,
          consecutive_failures: 2,
          backoff_until_ms: 0,
          incidents_authoritative: false,
        },
      ],
      NOW_MS,
      new Set(["rogers"]),
    );
    const openRogers = d1.db
      .prepare("SELECT incident_id FROM incidents WHERE slug = 'rogers' AND resolved_at_ms IS NULL")
      .all() as Array<{ incident_id: string }>;
    assert.deepEqual(openRogers.map((r) => r.incident_id), ["rogers:probe-new"]);

    // Verify pruneRetentionTick removes >365d rolling breaches while sparing HIBP/XposedOrNot.
    const oldMs = NOW_MS - 400 * 86_400_000;
    d1.db.exec(`INSERT INTO breaches (breach_id, source, entity_name, domain, title, summary, reported_at_ms, sector, severity, verification, is_canadian, reference_url, attribution, updated_at_ms)
      VALUES ('cccs:old', 'cccs', 'CCCS', 'cyber.gc.ca', 'Old alert', 's', ${oldMs}, 'Adv', 'low', 'cyber_advisory', 1, 'https://cyber.gc.ca/', 'CCCS', ${oldMs}),
             ('hibp:old', 'hibp', 'Old CA', 'old.ca', 'Old breach', 's', ${oldMs}, 'Breach', 'high', 'confirmed_breach', 1, 'https://haveibeenpwned.com', 'HIBP', ${oldMs});`);
    await pruneRetentionTick(d1, NOW_MS);
    const left = d1.db.prepare("SELECT breach_id FROM breaches ORDER BY breach_id").all() as Array<{ breach_id: string }>;
    assert.deepEqual(left.map((r) => r.breach_id), ["hibp:old", "rlook:4559"]);

    // Verify loadRecentIncidents merges active + recent without duplicates.
    const recent = await loadRecentIncidents(d1, NOW_MS - 86_400_000, 200);
    assert.equal(recent.rows.some((r) => r.incident_id === "rogers:probe-new"), true);
    assert.equal(recent.rows.some((r) => r.incident_id === "cloudflare:adv:1"), true);
  });

  it("caches previous 23h hourly_rollups in poll_cache and drastically cuts D1 reads", async () => {
    const d1 = new SqliteD1Adapter();
    const hourStart = Math.floor(NOW_MS / 3_600_000) * 3_600_000;
    // Seed 23 past hours x 33 services = 759 rows.
    for (let h = 1; h <= 23; h += 1) {
      const b = hourStart - h * 3_600_000;
      for (const svc of SERVICES_BY_SLUG.values()) {
        d1.db
          .prepare(
            "INSERT INTO hourly_rollups (slug, hour_bucket_ms, checks_total, checks_operational, worst_status) VALUES (?1, ?2, 10, 10, 'operational')",
          )
          .run(svc.slug, b);
      }
    }
    const env: Env = {
      EYEEH_DB: d1,
      EYEEH_SNAPSHOTS: new SpyR2(),
      PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
      PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
      SHARD_COUNT: "3",
    };
    const fakeFetch = makeFakeHealthyFetch();
    const tick1 = await runPollTick(env, NOW_MS, fakeFetch);
    const tick2 = await runPollTick(env, NOW_MS + 120_000, fakeFetch);
    assert.ok(tick1.d1Reads > 700, `Expected cold cache miss to read past 23h, got ${tick1.d1Reads}`);
    assert.ok(tick2.d1Reads < 200, `Expected cache hit to read <200 rows, got ${tick2.d1Reads}`);
    const cacheRow = d1.db.prepare("SELECT payload_json FROM poll_cache WHERE cache_key = 'hourly_prev_23h'").all() as Array<{ payload_json: string }>;
    assert.equal(cacheRow.length, 1);
    const parsedCache = JSON.parse(cacheRow[0].payload_json) as { v: number; tuples: unknown[] };
    assert.equal(parsedCache.v, 2);
    assert.equal(parsedCache.tuples.length, 759);
  });

  it("cross-checks RIPEstat announced=0 against healthy IODA BGP /24 visibility (incl. small ASNs) and RIS peers", async () => {
    const contradicted = deriveIspStatus({
      announced: 0,
      ioda_bgp_latest: 22920,
      ioda_bgp_baseline: 22920,
      ris_peers_v4_seeing: null,
      ris_peers_v4_total: null,
    });
    assert.equal(contradicted.status, "unknown");
    assert.match(contradicted.detail, /contradicted by IODA/i);

    const smallAsn = deriveIspStatus({
      announced: 0,
      ioda_bgp_latest: 1,
      ioda_bgp_baseline: 1,
      ris_peers_v4_seeing: null,
      ris_peers_v4_total: null,
    });
    assert.equal(smallAsn.status, "unknown");
    assert.match(smallAsn.detail, /contradicted by IODA/i);

    const risContradicted = deriveIspStatus({
      announced: 0,
      ioda_bgp_latest: null,
      ioda_bgp_baseline: null,
      ris_peers_v4_seeing: 324,
      ris_peers_v4_total: 324,
    });
    assert.equal(risContradicted.status, "unknown");
    assert.match(risContradicted.detail, /contradicted by RIS/i);

    const confirmedDown = deriveIspStatus({
      announced: 0,
      ioda_bgp_latest: 100,
      ioda_bgp_baseline: 22920,
      ris_peers_v4_seeing: null,
      ris_peers_v4_total: null,
    });
    assert.equal(confirmedDown.status, "major_outage");

    // Partial failure in net_ripestat_asns records HTTP 207 instead of overwriting 200 with 0.
    const freshSync = new Map([
      ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["net_ioda_ca", { feed_key: "net_ioda_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["net_atlas_ca", { feed_key: "net_atlas_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["net_ripestat_ca", { feed_key: "net_ripestat_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["net_peeringdb_ixps", { feed_key: "net_peeringdb_ixps", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
    ]);
    let callIdx = 0;
    const netRes = await fetchDueCanadianNetworkHealth(freshSync, new Map(), NOW_MS, async (url) => {
      if (url.includes("/routing-status/")) {
        return new Response('{"data":{}}', { status: 200, headers: { "content-type": "application/json" } });
      }
      callIdx += 1;
      if (callIdx === 3) {
        throw new Error("timeout");
      }
      return new Response('{"data":{"announced":true,"holder":"TEST"}}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    const ripeSync = netRes.syncUpdates.find((s) => s.feed_key === "net_ripestat_asns");
    assert.ok(ripeSync);
    assert.equal(ripeSync.last_status, 207);
  });

  it("accepts whitespace-formatted announced JSON, ignores slow RIPEstat latency, and backs off partial 429", async () => {
    const rogers = SERVICES_BY_SLUG.get("rogers")!;
    const okSpace = await pollPlatformProbe(rogers, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response('{"status":"ok","data":{"announced": true,"resource":"812"}}', {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    assert.equal(okSpace.status, "operational");

    const aws = SERVICES_BY_SLUG.get("aws")!;
    const prevOp: ServiceStateRow = {
      slug: "aws",
      shard: 1,
      status: "operational",
      status_detail: "ok",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 360_000,
      last_changed_at_ms: NOW_MS - 360_000,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      last_latency_ms: 50,
      last_http_status: 200,
    };
    const partial429 = await pollPlatformProbe(aws, {
      prevState: prevOp,
      nowMs: NOW_MS,
      fetchImpl: async (url) =>
        url.includes("ca-central-1")
          ? new Response("healthy: ca-central-1", { status: 200 })
          : new Response("rate limit", { status: 429, headers: { "retry-after": "600" } }),
    });
    assert.equal(partial429.status, "operational");
    assert.equal(partial429.http_status, 429);
    assert.equal(partial429.incidents.length, 0);
  });

  it("prevents ASNaN in Radar hijacks and rejects non-string AI output fields", async () => {
    const seenUrls: string[] = [];
    const radar = await fetchRadarCaSummary("tok", NOW_MS, async (url) => {
      seenUrls.push(url);
      if (url.includes("/bgp/hijacks/events")) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              events: [
                { id: "h1", hijacker_asn: "invalid", min_hijack_ts: "2026-12-21T10:00:00Z", confidence_score: 7 },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ success: true, result: {} }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });
    assert.ok(seenUrls.every((u) => u.includes("format=JSON")));
    assert.equal(radar.events.length, 1);
    assert.equal(radar.events[0].title.includes("ASNaN"), false);
    assert.equal(radar.events[0].entity_type, "country");

    assert.equal(
      sanitizeAiOutageAnalysis({ response: JSON.stringify({ summary: { bad: true } }) }, "h", NOW_MS),
      null,
    );
    const cleaned = sanitizeAiOutageAnalysis(
      {
        response: JSON.stringify({
          summary: "Valid summary",
          likely_layer: ["API"],
          canadian_smb_impact: { nested: 1 },
          mitigations: ["Check docs", { bad: 1 }, 42],
        }),
      },
      "h",
      NOW_MS,
    );
    assert.ok(cleaned);
    assert.equal(cleaned.likely_layer, "Unknown");
    assert.equal(cleaned.canadian_smb_impact.includes("[object Object]"), false);
    assert.deepEqual(cleaned.mitigations, ["Check docs"]);
  });

  it("tightens Canadian entity matching, validates CVE URLs, retries failed breach feeds in 1h, and deduplicates breaches.xml", async () => {
    const news = parseTheRecordRss(
      `<?xml version="1.0"?><rss><channel>
        <item><guid>eu-1</guid><title>EU Cyber Resilience Act (CRA) breach rules take effect</title><description>European regulation update.</description><link>https://therecord.media/eu-cra</link><pubDate>Mon, 21 Dec 2026 12:00:00 GMT</pubDate></item>
        <item><guid>ca-1</guid><title>Canada Revenue Agency portal targeted by cyberattack</title><description>Canadian taxpayers alerted.</description><link>https://therecord.media/ca-cra</link><pubDate>Mon, 21 Dec 2026 12:00:00 GMT</pubDate></item>
      </channel></rss>`,
      NOW_MS,
    );
    assert.equal(news.length, 2);
    assert.equal(news[0].is_canadian, 0);
    assert.equal(news[1].is_canadian, 1);

    const hibp = parseHibpCanadianBreaches(
      JSON.stringify([
        { Name: "TacoBell", Title: "Taco Bell", Domain: "tacobell.com", Description: "US fast food breach." },
        { Name: "BellCanada", Title: "Bell Canada", Domain: "bell.ca", Description: "Canadian telecom breach." },
      ]),
      NOW_MS,
    );
    assert.deepEqual(hibp.map((b) => b.domain), ["bell.ca"]);

    const xon = parseXposedOrNotCanadianBreaches(
      JSON.stringify({
        exposedBreaches: [{ breachID: "CannabisForum", domain: "cannabis.com", exposureDescription: "Forum" }],
      }),
      NOW_MS,
    );
    assert.equal(xon.length, 0);

    const kev = parseCisaKevJson(
      JSON.stringify({
        vulnerabilities: [{ cveID: "NOT-A-CVE", dateAdded: "2026-12-20", vulnerabilityName: "Bad" }],
      }),
      NOW_MS,
    );
    assert.equal(kev[0].reference_url, "https://www.cisa.gov/known-exploited-vulnerabilities-catalog");

    const syncRes = await fetchDueCanadianBreachFeeds(
      new Map(),
      NOW_MS,
      async () => new Response("error", { status: 503 }),
      10,
    );
    const hibpSync = syncRes.syncUpdates.find((s) => s.feed_key === "hibp_ca");
    assert.ok(hibpSync);
    assert.equal(hibpSync.last_status, 503);
    // 6h-cadence feed retries in ~1h instead of stalling for full 6h.
    assert.equal(hibpSync.last_synced_at_ms, NOW_MS - 5 * 60 * 60_000);

    // Build RSS with overlapping HIBP + XposedOrNot rows for the same breach -> deduplicated to 1 item.
    const dupRows: BreachRow[] = [
      {
        breach_id: "hibp:golf",
        source: "hibp",
        entity_name: "Golf Canada",
        domain: "golfcanada.ca",
        title: "Golf Canada data breach",
        summary: "Official HIBP notice",
        breach_date: "2026-05-14",
        reported_at_ms: NOW_MS,
        pwn_count: 500000,
        data_classes_json: "[]",
        sector: "Sports",
        severity: "critical",
        verification: "confirmed_breach",
        is_canadian: 1,
        reference_url: "https://haveibeenpwned.com/PwnedWebsites#GolfCanada",
        attribution: "Have I Been Pwned (CC BY 4.0)",
        ai_summary: null,
        updated_at_ms: NOW_MS,
      },
      {
        breach_id: "xon:golf",
        source: "xposedornot",
        entity_name: "GolfCanada",
        domain: "golfcanada.ca",
        title: "GolfCanada data breach",
        summary: "Duplicate XON notice",
        breach_date: "2026-05-01",
        reported_at_ms: NOW_MS - 1000,
        pwn_count: 500000,
        data_classes_json: "[]",
        sector: "Sports",
        severity: "critical",
        verification: "confirmed_breach",
        is_canadian: 1,
        reference_url: "https://xposedornot.com/xposed",
        attribution: "XposedOrNot",
        ai_summary: null,
        updated_at_ms: NOW_MS,
      },
    ];
    const jsonDoc = buildBreachesJson({ breaches: dupRows, generatedAtMs: NOW_MS }) as {
      counts: { total: number };
    };
    const rssXml = buildBreachesRssXml({ breaches: dupRows, generatedAtMs: NOW_MS });
    assert.equal(jsonDoc.counts.total, 1);
    assert.equal((rssXml.match(/<item>/g) ?? []).length, 1);
  });
});
