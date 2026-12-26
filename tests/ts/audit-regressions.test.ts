import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";

import {
  BREACH_SOURCES,
  fetchDueCanadianBreachFeeds,
  parseCisaKevJson,
  parseHibpCanadianBreaches,
  parseTheRecordRss,
  parseXposedOrNotCanadianBreaches,
} from "../../src/adapters/breach-feeds.ts";
import {
  deriveIspStatus,
  fetchDueCanadianNetworkHealth,
  parseRipeAtlasProbesJson,
} from "../../src/adapters/network-health.ts";
import { pollPlatformProbe } from "../../src/adapters/platform-probe.ts";
import { pollVendorAdvisory } from "../../src/adapters/vendor-advisories.ts";
import { fetchRadarCaSummary } from "../../src/adapters/radar-ca.ts";
import { sanitizeAiOutageAnalysis } from "../../src/ai-analyzer.ts";
import { createSubrequestBudget } from "../../src/accuracy/correlation.ts";
import { buildBreachesJson } from "../../src/artifacts/json.ts";
import { buildBreachesRssXml } from "../../src/artifacts/rss.ts";
import { CATALOG, SERVICES_BY_SLUG, validateCatalog } from "../../src/catalog.ts";
import {
  loadEnrichedRansomLookIds,
  loadRecentIncidents,
  persistShardResults,
  persistVendorAdvisories,
  pruneRetentionTick,
  refreshDailyRollups,
  toUtcDay,
  upsertBreaches,
  upsertNetworkIspStates,
} from "../../src/d1-ledger.ts";
import { runPollTick } from "../../src/index.ts";
import { CANADIAN_NETWORKS } from "../../src/network-registry.ts";
import type {
  BreachRow,
  D1LikeDatabase,
  D1LikePreparedStatement,
  D1Result,
  Env,
  FeedSyncStateRow,
  NetworkIspStateRow,
  NetworkMetaRow,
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
      "0008_audit_indexes.sql",
      "0009_accuracy_engine.sql",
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
  readonly objects = new Map<string, string>();
  async put(key: string, value: unknown): Promise<unknown> {
    this.puts.push(key);
    if (typeof value === "string") {
      this.objects.set(key, value);
    }
    return { key };
  }
}

function setDotPath(root: Record<string, unknown> | unknown[], dotPath: string, value: unknown): void {
  const parts = dotPath.split(".");
  let cursor: Record<string, unknown> | unknown[] = root;
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (part === "__proto__" || part === "constructor" || part === "prototype") {
      throw new Error(`Disallowed property key: ${part}`);
    }
    const isLast = i === parts.length - 1;
    const nextPart = parts[i + 1];
    const nextIsIndex = nextPart !== undefined && /^\d+$/.test(nextPart);
    if (Array.isArray(cursor)) {
      const idx = Number(part);
      if (isLast) cursor[idx] = value;
      else {
        if (!cursor[idx] || typeof cursor[idx] !== "object") cursor[idx] = nextIsIndex ? [] : {};
        cursor = cursor[idx] as Record<string, unknown> | unknown[];
      }
    } else if (isLast) {
      cursor[part] = value;
    } else {
      if (!Object.hasOwn(cursor, part) || !cursor[part] || typeof cursor[part] !== "object") cursor[part] = nextIsIndex ? [] : {};
      cursor = cursor[part] as Record<string, unknown> | unknown[];
    }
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
        const headers: Record<string, string> = { "content-type": ct };
        for (const [hk, hv] of Object.entries(pc.expect_headers ?? {})) {
          headers[hk] = hv || "ok";
        }
        const needsJson =
          svc.probe_type === "jwks_keys" ||
          Boolean(pc.expect_json_keys?.length) ||
          Boolean(pc.expect_json_nonempty?.length) ||
          Boolean(pc.expect_json_equals && Object.keys(pc.expect_json_equals).length > 0);
        let body = `ok ${pc.expect_body_contains ?? ""}`;
        if (pc.method === "HEAD") {
          body = "";
        } else if (needsJson) {
          const isArr = (pc.expect_json_keys ?? []).some((p) => /^\d+\./.test(p)) ||
            (pc.expect_json_nonempty ?? []).some((p) => /^\d+\./.test(p));
          const obj: Record<string, unknown> | unknown[] = isArr ? [] : {};
          if (svc.probe_type === "jwks_keys" && !Array.isArray(obj)) obj.keys = [{ kty: "RSA", kid: "k1" }];
          for (const p of pc.expect_json_nonempty ?? []) setDotPath(obj, p, ["sample"]);
          for (const p of pc.expect_json_keys ?? []) setDotPath(obj, p, p.endsWith("kty") ? "RSA" : "ok");
          for (const [p, v] of Object.entries(pc.expect_json_equals ?? {})) setDotPath(obj, p, v);
          if (pc.expect_body_contains && !Array.isArray(obj)) obj._marker = pc.expect_body_contains;
          body = JSON.stringify(obj);
        }
        return new Response(status === 204 ? null : body, { status, headers });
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
    assert.equal(parsedCache.v, 3);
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

describe("remediation regression coverage (H1, M1-M3, L2, L3, 0008)", () => {
  it("enforces migration 0008 query plan indexes and ai_calls quota triggers", () => {
    const d1 = new SqliteD1Adapter();

    const planTransitions = d1.db
      .prepare("EXPLAIN QUERY PLAN SELECT * FROM state_transitions WHERE observed_at_ms > ?1")
      .all(0) as Array<{ detail: string }>;
    assert.ok(
      planTransitions.some((r) => r.detail.includes("idx_transitions_observed")),
      JSON.stringify(planTransitions),
    );

    const planBreaches = d1.db
      .prepare(
        "EXPLAIN QUERY PLAN SELECT breach_id FROM breaches WHERE source = 'ransomlook_leaks' AND (pwn_count IS NOT NULL OR data_classes_json != '[]') LIMIT 100",
      )
      .all() as Array<{ detail: string }>;
    assert.ok(
      planBreaches.some((r) => r.detail.includes("idx_breaches_source_reported")),
      JSON.stringify(planBreaches),
    );

    assert.throws(
      () =>
        d1.db.exec(
          `INSERT INTO quota_ledger (utc_day, d1_reads, d1_writes, r2_class_a, ai_calls, updated_at_ms) VALUES ('2026-12-22', 0, 0, 0, 26, ${NOW_MS});`,
        ),
      /CHECK constraint failed: quota_ledger\.ai_calls/,
    );
    d1.db.exec(
      `INSERT INTO quota_ledger (utc_day, d1_reads, d1_writes, r2_class_a, ai_calls, updated_at_ms) VALUES ('2026-12-22', 0, 0, 0, 25, ${NOW_MS});`,
    );
    assert.throws(
      () => d1.db.exec("UPDATE quota_ledger SET ai_calls = 26 WHERE utc_day = '2026-12-22';"),
      /CHECK constraint failed: quota_ledger\.ai_calls/,
    );
  });

  it("H1: rotates net_ripestat_asns routing-status across all Canadian ASNs without starving batch[1..2]", async () => {
    const isps = new Map<number, NetworkIspStateRow>();
    const meta = new Map<string, NetworkMetaRow>();
    const routedAsns = new Set<number>();
    const callsPerRound = Math.ceil(CANADIAN_NETWORKS.length / 3);

    for (let round = 0; round < 3; round += 1) {
      for (let step = 0; step < callsPerRound; step += 1) {
        const t = NOW_MS + round * 7 * 3_600_000 + step * 120_000;
        const freshSync = new Map<string, FeedSyncStateRow>([
          ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: t, last_status: 200 }],
          ["net_ioda_ca", { feed_key: "net_ioda_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: t, last_status: 200 }],
          ["net_atlas_ca", { feed_key: "net_atlas_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: t, last_status: 200 }],
          ["net_ripestat_ca", { feed_key: "net_ripestat_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: t, last_status: 200 }],
          ["net_peeringdb_ixps", { feed_key: "net_peeringdb_ixps", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: t, last_status: 200 }],
        ]);
        const res = await fetchDueCanadianNetworkHealth(
          freshSync,
          isps,
          t,
          async (url) => {
            if (url.includes("/routing-status/data.json")) {
              const m = url.match(/resource=AS(\d+)/);
              if (m) routedAsns.add(Number(m[1]));
              return new Response(
                '{"data":{"announced_prefixes":{"v4":12,"v6":4},"visibility":{"v4":{"ris_peers_seeing":310,"ris_peers_total":320}}}}',
                { status: 200, headers: { "content-type": "application/json" } },
              );
            }
            return new Response('{"data":{"announced":true,"holder":"CA-TEST"}}', {
              status: 200,
              headers: { "content-type": "application/json" },
            });
          },
          meta,
        );
        for (const row of res.ispUpdates) isps.set(row.asn, row);
        for (const mRow of res.metaUpdates) meta.set(mRow.meta_key, mRow);
      }
    }

    assert.equal(routedAsns.size, CANADIAN_NETWORKS.length);
    const cursorRow = meta.get("ripestat_routing_status_ts");
    assert.ok(cursorRow);
    const cursorMap = JSON.parse(cursorRow.payload_json) as Record<string, number>;
    assert.equal(Object.keys(cursorMap).length, CANADIAN_NETWORKS.length);
  });

  it("L2: validates RIPE Atlas nextUrl host/scheme and paginates net_atlas_ca", async () => {
    const validPage = parseRipeAtlasProbesJson(
      JSON.stringify({
        count: 2,
        next: "https://atlas.ripe.net/api/v2/probes/?country_code=CA&status=1&page=2",
        results: [{ asn_v4: 812, is_anchor: false }],
      }),
    );
    assert.equal(validPage.nextUrl, "https://atlas.ripe.net/api/v2/probes/?country_code=CA&status=1&page=2");

    const evilNext = parseRipeAtlasProbesJson(
      JSON.stringify({ count: 1, next: "https://evil.example/probes", results: [] }),
    );
    assert.equal(evilNext.nextUrl, null);

    const httpNext = parseRipeAtlasProbesJson(
      JSON.stringify({ count: 1, next: "http://atlas.ripe.net/api/v2/probes/?page=2", results: [] }),
    );
    assert.equal(httpNext.nextUrl, null);

    const syncMap = new Map<string, FeedSyncStateRow>([
      ["net_doh_ca", { feed_key: "net_doh_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
      ["net_ioda_ca", { feed_key: "net_ioda_ca", etag: null, last_modified: null, content_sha256: null, last_synced_at_ms: NOW_MS, last_status: 200 }],
    ]);
    const res = await fetchDueCanadianNetworkHealth(syncMap, new Map(), NOW_MS, async (url) => {
      if (url.includes("status=1") && url.includes("page=2")) {
        return new Response(
          JSON.stringify({
            count: 2,
            next: null,
            results: [{ asn_v4: 812, is_anchor: true }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("status=1")) {
        return new Response(
          JSON.stringify({
            count: 2,
            next: "https://atlas.ripe.net/api/v2/probes/?country_code=CA&status=1&page=2",
            results: [{ asn_v4: 812, is_anchor: false }],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ count: 0, next: null, results: [] }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    });

    const atlasSummary = res.metaUpdates.find((m) => m.meta_key === "atlas_ca_summary");
    assert.ok(atlasSummary);
    const parsedSummary = JSON.parse(atlasSummary.payload_json) as { anchors_connected: number; connected_total: number };
    assert.equal(parsedSummary.connected_total, 2);
    assert.equal(parsedSummary.anchors_connected, 1);
    const rogersRow = res.ispUpdates.find((r) => r.asn === 812);
    assert.equal(rogersRow?.atlas_probes_connected, 2);
    assert.equal(rogersRow?.atlas_anchors, 1);
  });

  it("M1: deduplicates unchanged vendor advisories via SHA-256 / 304 and skips idle incident resolution updates", async () => {
    const msft = SERVICES_BY_SLUG.get("microsoft-365")!;
    const emptyAtom = '<feed xmlns="http://www.w3.org/2005/Atom"></feed>';

    const first = await pollVendorAdvisory(msft, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(emptyAtom, {
          status: 200,
          headers: { "content-type": "application/atom+xml", etag: '"v1"' },
        }),
    });
    assert.equal(first.fetched, true);
    assert.equal(first.notModified, false);
    assert.equal(first.httpStatus, 200);
    assert.equal(first.etag, '"v1"');
    assert.match(first.contentSha256 ?? "", /^[0-9a-f]{64}$/);

    const hashMatch = await pollVendorAdvisory(msft, {
      nowMs: NOW_MS + 360_000,
      etag: first.etag,
      contentSha256: first.contentSha256,
      fetchImpl: async () =>
        new Response(emptyAtom, {
          status: 200,
          headers: { "content-type": "application/atom+xml", etag: '"v1"' },
        }),
    });
    assert.equal(hashMatch.notModified, true);
    assert.equal(hashMatch.httpStatus, 200);

    const notMod304 = await pollVendorAdvisory(msft, {
      nowMs: NOW_MS + 720_000,
      etag: first.etag,
      contentSha256: first.contentSha256,
      fetchImpl: async () => new Response(null, { status: 304, headers: { etag: '"v1"' } }),
    });
    assert.equal(notMod304.notModified, true);
    assert.equal(notMod304.httpStatus, 304);

    const d1 = new SqliteD1Adapter();
    const skippedRes = await persistVendorAdvisories(d1, [notMod304], NOW_MS + 720_000, new Set());
    assert.equal(skippedRes.rowsWritten, 0);

    const oldMs = NOW_MS - 30 * 86_400_000;
    d1.db.exec(
      `INSERT INTO incidents (incident_id, slug, vendor_incident_id, title, summary, impact, status, vendor_url, regions_json, started_at_ms, updated_at_ms, resolved_at_ms, source)
       VALUES ('msft:adv:1', 'microsoft-365', 'adv:1', 'Old advisory', 'Done', 'degraded', 'monitoring', 'https://status.cloud.microsoft/', '[]', ${oldMs}, ${oldMs}, NULL, 'vendor_advisory');`,
    );
    const resolvedRes = await persistVendorAdvisories(
      d1,
      [{ ...notMod304, isRssWindowed: true }],
      NOW_MS,
      new Set(["microsoft-365"]),
    );
    assert.equal(resolvedRes.rowsWritten, 1);
    const openLeft = d1.db
      .prepare("SELECT resolved_at_ms FROM incidents WHERE incident_id = 'msft:adv:1'")
      .all() as Array<{ resolved_at_ms: number | null }>;
    assert.equal(openLeft[0].resolved_at_ms, NOW_MS);
  });

  it("M2: loads enriched RansomLook IDs and skips already-enriched candidates while backfilling", async () => {
    const d1 = new SqliteD1Adapter();
    d1.db.exec(
      `INSERT INTO breaches (breach_id, source, entity_name, domain, title, summary, reported_at_ms, pwn_count, data_classes_json, sector, severity, verification, is_canadian, reference_url, attribution, updated_at_ms)
       VALUES ('rlook:9001', 'ransomlook_leaks', 'acme.ca', 'acme.ca', 'acme.ca leak', 's', ${NOW_MS}, 42000, '["email"]', 'Indexed Data Leak (Canada)', 'critical', 'data_leak', 1, 'https://www.ransomlook.io/leaks', 'CIRCL', ${NOW_MS}),
              ('rlook:9002', 'ransomlook_leaks', 'beta.ca', 'beta.ca', 'beta.ca leak', 's', ${NOW_MS}, NULL, '[]', 'Indexed Data Leak (Canada)', 'high', 'data_leak', 1, 'https://www.ransomlook.io/leaks', 'CIRCL', ${NOW_MS});`,
    );
    const loaded = await loadEnrichedRansomLookIds(d1);
    assert.deepEqual(
      loaded.rows.map((r) => r.breach_id),
      ["rlook:9001"],
    );

    const syncMap = new Map<string, FeedSyncStateRow>(
      BREACH_SOURCES.filter((s) => s.key !== "ransomlook_leaks").map((s) => [
        s.key,
        {
          feed_key: s.key,
          etag: null,
          last_modified: null,
          content_sha256: null,
          last_synced_at_ms: NOW_MS,
          last_status: 200,
        },
      ]),
    );
    const detailIdsFetched: number[] = [];
    const syncRes = await fetchDueCanadianBreachFeeds(
      syncMap,
      NOW_MS,
      async (url) => {
        const detailMatch = url.match(/\/api\/leaks\/leaks\/(\d+)$/);
        if (detailMatch) {
          const id = Number(detailMatch[1]);
          detailIdsFetched.push(id);
          return new Response(JSON.stringify({ records: "1234", columns: ["email", "name"] }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(
          JSON.stringify(
            [9005, 9004, 9003, 9002, 9001].map((id) => ({ id, name: `corp${id}.ca` })),
          ),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      },
      1,
      new Set(["rlook:9005"]),
    );

    assert.deepEqual(detailIdsFetched, [9004, 9003, 9002]);
    assert.equal(syncRes.breaches.find((b) => b.breach_id === "rlook:9004")?.pwn_count, 1234);
    assert.equal(syncRes.breaches.find((b) => b.breach_id === "rlook:9005")?.pwn_count, null);
  });

  it("M3: preserves open probe incident ID and started_at_ms across partial_outage <-> major_outage shifts", async () => {
    const aws = SERVICES_BY_SLUG.get("aws")!;
    const prevPartial: ServiceStateRow = {
      slug: "aws",
      shard: aws.shard,
      status: "partial_outage",
      status_detail: "ca-central-1 HTTP 503",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 360_000,
      last_changed_at_ms: NOW_MS - 600_000,
      consecutive_failures: 2,
      backoff_until_ms: 0,
      last_latency_ms: 100,
      last_http_status: 503,
    };
    const res = await pollPlatformProbe(aws, {
      prevState: prevPartial,
      openProbeIncident: {
        incident_id: "aws:probe:existing-1",
        vendor_incident_id: "probe:existing-1",
        started_at_ms: NOW_MS - 600_000,
      },
      nowMs: NOW_MS,
      fetchImpl: async () => new Response("down", { status: 503 }),
    });
    assert.equal(res.status, "major_outage");
    assert.equal(res.incidents.length, 1);
    assert.equal(res.incidents[0].incident_id, "aws:probe:existing-1");
    assert.equal(res.incidents[0].vendor_incident_id, "probe:existing-1");
    assert.equal(res.incidents[0].started_at_ms, NOW_MS - 600_000);
  });

  it("L3: verifies UI and static asset remediations", () => {
    const css = readFileSync(join(REPO_ROOT, "site", "assets", "css", "eyeeh.css"), "utf8");
    const breachesHtml = readFileSync(join(REPO_ROOT, "site", "breaches", "index.html"), "utf8");
    const eyeehJs = readFileSync(join(REPO_ROOT, "site", "assets", "js", "eyeeh.js"), "utf8");
    const networkJs = readFileSync(join(REPO_ROOT, "site", "assets", "js", "network.js"), "utf8");

    assert.match(css, /\.sparkline\s*\{[^}]*height:\s*24px/s);
    assert.match(breachesHtml, /class="[^"]*\blang-switch\b/);
    assert.match(eyeehJs, /ca-west-1/);
    assert.match(networkJs, /\blastFetchAttemptMs\b/);
    assert.match(networkJs, /\bbuildRadarLinksRow\b/);
    assert.match(networkJs, /ageSinceFetch >= BASE_POLL_MS/);
  });

  it("Tier B: buffers current-hour checks on service_state, flushes once on hour rollover, and UNION ALLs into daily_rollups", async () => {
    const d1 = new SqliteD1Adapter();
    const hour1 = Date.parse("2026-12-22T10:00:00.000Z");
    const hour2 = Date.parse("2026-12-22T11:00:00.000Z");
    const makeOk = (ts: number, latency: number, flap = false) => ({
      slug: "github",
      shard: 0 as const,
      status: "operational" as const,
      status_detail: "OK",
      region_summary: {},
      incidents: [],
      etag: null,
      last_modified: null,
      content_sha256: null,
      checked_at_ms: ts,
      latency_ms: latency,
      http_status: 200,
      not_modified: false,
      failed: false,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      flap,
    });

    const p1 = await persistShardResults(d1, new Map(), [makeOk(hour1 + 120_000, 100)], hour1 + 120_000);
    const p2 = await persistShardResults(d1, p1.updatedStates, [makeOk(hour1 + 480_000, 200, true)], hour1 + 480_000);

    // Same hour: zero hourly_rollups rows written yet (Tier B compaction).
    const beforeRollover = d1.db.prepare("SELECT * FROM hourly_rollups WHERE slug = 'github'").all();
    assert.equal(beforeRollover.length, 0);
    assert.equal(p2.flushedHourlyRows.length, 0);
    assert.equal(p2.updatedStates.get("github")?.hr_total, 2);
    assert.equal(p2.updatedStates.get("github")?.hr_flaps, 1);

    // Daily rollup UNION ALL includes buffered current-hour rows without flushing.
    const day = toUtcDay(hour1);
    await refreshDailyRollups(d1, day, hour1 + 480_000);
    const dayBefore = d1.db
      .prepare("SELECT checks_total, avg_latency_ms, max_latency_ms, checks_flap FROM daily_rollups WHERE slug = 'github' AND utc_day = ?1")
      .get(day) as { checks_total: number; avg_latency_ms: number; max_latency_ms: number; checks_flap: number };
    assert.equal(dayBefore.checks_total, 2);
    assert.equal(dayBefore.avg_latency_ms, 150);
    assert.equal(dayBefore.max_latency_ms, 200);
    assert.equal(dayBefore.checks_flap, 1);

    // Hour rollover flushes hour1 once into hourly_rollups and starts hour2 on service_state.
    const p3 = await persistShardResults(d1, p2.updatedStates, [makeOk(hour2 + 120_000, 300)], hour2 + 120_000);
    assert.equal(p3.flushedHourlyRows.length, 1);
    const flushed = d1.db
      .prepare("SELECT checks_total, avg_latency_ms, max_latency_ms, checks_flap FROM hourly_rollups WHERE slug = 'github' AND hour_bucket_ms = ?1")
      .get(hour1) as { checks_total: number; avg_latency_ms: number; max_latency_ms: number; checks_flap: number };
    assert.equal(flushed.checks_total, 2);
    assert.equal(flushed.avg_latency_ms, 150);
    assert.equal(flushed.max_latency_ms, 200);
    assert.equal(flushed.checks_flap, 1);

    // Daily rollup combines flushed hour1 + buffered hour2 with zero double-counting.
    await refreshDailyRollups(d1, day, hour2 + 120_000);
    const dayAfter = d1.db
      .prepare("SELECT checks_total, avg_latency_ms, max_latency_ms, checks_flap FROM daily_rollups WHERE slug = 'github' AND utc_day = ?1")
      .get(day) as { checks_total: number; avg_latency_ms: number; max_latency_ms: number; checks_flap: number };
    assert.equal(dayAfter.checks_total, 3);
    assert.equal(dayAfter.avg_latency_ms, 200);
    assert.equal(dayAfter.max_latency_ms, 300);
    assert.equal(dayAfter.checks_flap, 1);
  });

  it("R2: upsertNetworkIspStates dirty-guard skips unchanged IODA/Atlas ticks while preserving H1 last_ripestat_at_ms rotation", async () => {
    const d1 = new SqliteD1Adapter();
    const baseRow: NetworkIspStateRow = {
      asn: 812,
      slug: "rogers-core",
      name: "Rogers Communications",
      tier: "national",
      region: "National",
      announced: 1,
      holder: "ROGERS-CABLE",
      v4_prefixes_ris: 900,
      v6_prefixes_ris: 40,
      v4_ips: 8_000_000,
      v6_48s: 65_536,
      ris_peers_v4_seeing: 300,
      ris_peers_v4_total: 310,
      ris_peers_v6_seeing: 290,
      ris_peers_v6_total: 300,
      observed_neighbours: 12,
      ioda_bgp_latest: 22920.2,
      ioda_bgp_baseline: 22920.0,
      ioda_ping_latest: 1500.1,
      atlas_probes_connected: 45,
      atlas_probes_disconnected: 2,
      atlas_anchors: 3,
      last_ripestat_at_ms: NOW_MS - 3_600_000,
      last_ioda_at_ms: NOW_MS - 1_800_000,
      last_atlas_at_ms: NOW_MS - 3_600_000,
      status: "operational",
      status_detail: "BGP routes announced and visible",
      updated_at_ms: NOW_MS - 1_800_000,
    };

    const first = await upsertNetworkIspStates(d1, [baseRow]);
    assert.equal(first.rowsWritten, 1);

    // Same metrics + sub-1 IODA float noise + bumped last_ioda_at_ms -> 0 D1 writes!
    const noisyNoop = await upsertNetworkIspStates(d1, [
      {
        ...baseRow,
        ioda_bgp_latest: 22920.7,
        last_ioda_at_ms: NOW_MS,
        updated_at_ms: NOW_MS,
      },
    ]);
    assert.equal(noisyNoop.rowsWritten, 0);

    // Substantive >=1 IODA /24 delta -> writes 1 row.
    const realChange = await upsertNetworkIspStates(d1, [
      {
        ...baseRow,
        ioda_bgp_latest: 22910.0,
        last_ioda_at_ms: NOW_MS + 60_000,
        updated_at_ms: NOW_MS + 60_000,
      },
    ]);
    assert.equal(realChange.rowsWritten, 1);

    // RIPEstat rotation timestamp bump (H1 cursor) MUST always persist even when metrics match.
    const ripeBump = await upsertNetworkIspStates(d1, [
      {
        ...baseRow,
        ioda_bgp_latest: 22910.0,
        last_ripestat_at_ms: NOW_MS + 120_000,
        updated_at_ms: NOW_MS + 120_000,
      },
    ]);
    assert.equal(ripeBump.rowsWritten, 1);
  });

  it("publishes accuracy_model, assessment, correlation, ca_access[13], catalog sector_tags, and BYOS catalog validation", async () => {
    const d1 = new SqliteD1Adapter();
    const spyR2 = new SpyR2();
    const env: Env = {
      EYEEH_DB: d1,
      EYEEH_SNAPSHOTS: spyR2,
      PUBLIC_DATA_ORIGIN: "https://data.eyeeh.ca",
      PUBLIC_SITE_ORIGIN: "https://eyeeh.ca",
      SHARD_COUNT: "3",
    };
    await runPollTick(env, NOW_MS, makeFakeHealthyFetch());

    const statusDoc = JSON.parse(spyR2.objects.get("v1/status.json")!) as {
      accuracy_model: string;
      summary: { confidence: { high: number; medium: number; low: number } };
      correlation: { clusters: unknown[]; vantage: unknown };
      ca_access: { status: string; provinces: Array<{ code: string; status: string }> };
      services: Array<{
        slug: string;
        sector_tags: string[];
        ca_cloud_regions: string[];
        assessment: { confidence: { level: string; signals: unknown[] }; latency: { warm: boolean } };
        bars_24h: Array<{ avg_latency_ms: number | null; max_latency_ms: number | null; checks_flap: number }>;
      }>;
    };
    assert.equal(statusDoc.accuracy_model, "eyeeh-accuracy/1");
    assert.equal(statusDoc.ca_access.provinces.length, 13);
    assert.equal(statusDoc.ca_access.status, "no_data");
    assert.equal(
      statusDoc.summary.confidence.high + statusDoc.summary.confidence.medium + statusDoc.summary.confidence.low,
      33,
    );
    const cf = statusDoc.services.find((s) => s.slug === "cloudflare")!;
    assert.ok(cf.sector_tags.length >= 1);
    assert.equal(cf.assessment.confidence.signals.length, 4);
    assert.equal(typeof cf.bars_24h[23].checks_flap, "number");

    const catalogDoc = JSON.parse(spyR2.objects.get("v1/catalog.json")!) as {
      services: Array<{ slug: string; sector_tags: string[]; ca_cloud_regions: string[]; region_filters: string[] }>;
    };
    const cfCat = catalogDoc.services.find((s) => s.slug === "cloudflare")!;
    assert.ok(cfCat.region_filters.includes("YXE"));
    assert.ok(cfCat.sector_tags.includes("telecom-msp"));

    const netDoc = JSON.parse(spyR2.objects.get("v1/network-ca.json")!) as {
      networks: Array<{ asn: number; provinces: string[] }>;
    };
    assert.equal(netDoc.networks.length, CANADIAN_NETWORKS.length);
    assert.ok(netDoc.networks.every((n) => Array.isArray(n.provinces) && n.provinces.length > 0));

    // BYOS catalog validation allows 1..45 services with optional network metadata when edition_profile is set.
    const byosSubset = {
      ...CATALOG,
      edition_profile: { name: "Custom CA Stack" },
      services: [
        {
          ...CATALOG.services[0],
          network: {
            ...CATALOG.services[0].network,
            asns: [],
            observed_prefixes: [],
            authoritative_ns: [],
            dns_cert_targets: [],
          },
        },
      ],
    };
    const validatedByos = validateCatalog(byosSubset);
    assert.equal(validatedByos.services.length, 1);
    assert.throws(() => validateCatalog({ ...CATALOG, services: [CATALOG.services[0]] }));
  });

  it("platform-probe: runs budgeted retry recovery (flap=true) and 2-step outage -> recovering -> ok hysteresis", async () => {
    const gh = SERVICES_BY_SLUG.get("github")!;
    let attempts = 0;
    const budget = createSubrequestBudget(37); // 3 extra subrequests available
    const retryRes = await pollPlatformProbe(gh, {
      nowMs: NOW_MS,
      budget,
      retryDelayMs: 0,
      fetchImpl: async () => {
        attempts += 1;
        if (attempts === 1) {
          return new Response("transient", { status: 503 });
        }
        return new Response('{"keys":[{"kty":"RSA","kid":"1"}]}', {
          status: 200,
          headers: { "content-type": "application/json", "cf-ray": "abc123-YYZ" },
        });
      },
    });
    assert.equal(attempts, 2);
    assert.equal(retryRes.status, "operational");
    assert.equal(retryRes.flap, true);
    assert.equal(retryRes.colo, "YYZ");
    assert.equal(retryRes.checks?.length, 2);

    // Outage -> first healthy probe enters recovering (monitoring) -> second resolves with backdated timestamp.
    const outagePrev: ServiceStateRow = {
      slug: gh.slug,
      shard: gh.shard,
      status: "major_outage",
      status_detail: "Direct probe failing",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS - 360_000,
      last_changed_at_ms: NOW_MS - 720_000,
      consecutive_failures: 3,
      backoff_until_ms: 0,
      last_latency_ms: 100,
      last_http_status: 503,
      probe_phase: "outage",
      first_failure_at_ms: NOW_MS - 720_000,
    };
    const okFetch = async () =>
      new Response('{"keys":[{"kty":"RSA","kid":"1"}]}', {
        status: 200,
        headers: { "content-type": "application/json" },
      });

    const rec1 = await pollPlatformProbe(gh, {
      prevState: outagePrev,
      nowMs: NOW_MS,
      openProbeIncident: {
        incident_id: "github:probe-1",
        vendor_incident_id: "probe-1",
        started_at_ms: NOW_MS - 720_000,
      },
      fetchImpl: okFetch,
    });
    assert.equal(rec1.status, "operational");
    assert.equal(rec1.probe_phase, "recovering");
    assert.equal(rec1.incidents_authoritative, false);
    assert.equal(rec1.incidents.length, 1);
    assert.equal(rec1.incidents[0].status, "monitoring");
    assert.equal(rec1.recovery_started_at_ms, NOW_MS);

    const rec2 = await pollPlatformProbe(gh, {
      prevState: {
        ...outagePrev,
        status: "operational",
        probe_phase: "recovering",
        consecutive_failures: 0,
        consecutive_successes: 1,
        recovery_started_at_ms: NOW_MS,
      },
      nowMs: NOW_MS + 360_000,
      openProbeIncident: {
        incident_id: "github:probe-1",
        vendor_incident_id: "probe-1",
        started_at_ms: NOW_MS - 720_000,
      },
      fetchImpl: okFetch,
    });
    assert.equal(rec2.status, "operational");
    assert.equal(rec2.probe_phase, "ok");
    assert.equal(rec2.incidents_authoritative, true);
    assert.equal(rec2.recovery_started_at_ms, NOW_MS);
  });

  it("redundant confirm probes: 3-step suppression, 4xx hold, jwks confirm isolation, suspect retry, and bgp fallback", async () => {
    const validated = validateCatalog(CATALOG);
    const expectedConfirmSlugs = [
      "bell",
      "cra",
      "rogers",
      "telus",
      "moneris",
      "1password",
      "interac",
      "aws",
      "github",
      "cisco-duo",
      "ubiquiti",
    ];
    for (const slug of expectedConfirmSlugs) {
      const svc = validated.services.find((s) => s.slug === slug);
      assert.ok(svc?.probe_config?.confirm, `Missing confirm probe for ${slug}`);
    }
    const bell = SERVICES_BY_SLUG.get("bell")!;
    assert.equal(bell.probe_endpoint, "https://id.bell.ca/.well-known/openid-configuration");

    // 1) jwks_keys primary (github) + HEAD confirm (api.github.com/zen) -> 3-step suppression without JWKS error.
    const gh = SERVICES_BY_SLUG.get("github")!;
    const ghPrimary503ConfirmOk = async (url: string): Promise<Response> => {
      const parsed = new URL(url);
      if (parsed.hostname === "api.github.com" && parsed.pathname === "/zen") {
        return new Response(null, {
          status: 200,
          headers: {
            "content-type": "text/plain;charset=utf-8",
            "strict-transport-security": "max-age=31536000",
          },
        });
      }
      return new Response("down", { status: 503 });
    };
    const t1 = await pollPlatformProbe(gh, {
      nowMs: NOW_MS,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: ghPrimary503ConfirmOk,
    });
    assert.equal(t1.status, "operational");
    assert.equal(t1.probe_phase, "suspect");
    assert.equal(t1.flap, true);
    assert.equal(t1.consecutive_failures, 1);
    assert.equal(t1.incidents.length, 0);
    assert.match(t1.status_detail, /redundant confirm api\.github\.com OK/);

    const t2 = await pollPlatformProbe(gh, {
      prevState: {
        slug: gh.slug,
        shard: gh.shard,
        status: t1.status,
        status_detail: t1.status_detail,
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: NOW_MS,
        last_changed_at_ms: NOW_MS,
        consecutive_failures: 1,
        backoff_until_ms: 0,
        last_latency_ms: 100,
        last_http_status: 503,
        probe_phase: "suspect",
        first_failure_at_ms: NOW_MS,
      },
      nowMs: NOW_MS + 360_000,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: ghPrimary503ConfirmOk,
    });
    assert.equal(t2.status, "degraded");
    assert.equal(t2.probe_phase, "suspect");
    assert.equal(t2.consecutive_failures, 2);
    assert.equal(t2.incidents.length, 0);

    const t3 = await pollPlatformProbe(gh, {
      prevState: {
        slug: gh.slug,
        shard: gh.shard,
        status: "degraded",
        status_detail: t2.status_detail,
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: NOW_MS + 360_000,
        last_changed_at_ms: NOW_MS + 360_000,
        consecutive_failures: 2,
        backoff_until_ms: 0,
        last_latency_ms: 100,
        last_http_status: 503,
        probe_phase: "suspect",
        first_failure_at_ms: NOW_MS,
      },
      nowMs: NOW_MS + 720_000,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: ghPrimary503ConfirmOk,
    });
    assert.equal(t3.status, "partial_outage");
    assert.equal(t3.incidents.length, 1);

    // 2) Tick 3+ http_4xx (possible endpoint change) with confirm OK holds degraded (no major_outage).
    const t3_404 = await pollPlatformProbe(bell, {
      prevState: {
        slug: bell.slug,
        shard: bell.shard,
        status: "degraded",
        status_detail: "failing",
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: NOW_MS + 360_000,
        last_changed_at_ms: NOW_MS + 360_000,
        consecutive_failures: 2,
        backoff_until_ms: 0,
        last_latency_ms: 100,
        last_http_status: 404,
        probe_phase: "suspect",
        first_failure_at_ms: NOW_MS,
      },
      nowMs: NOW_MS + 720_000,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: async (url) => {
        if (new URL(url).hostname === "stat.ripe.net") {
          return new Response('{"data":{"announced": true}}', {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response("not found", { status: 404, headers: { "content-type": "text/plain" } });
      },
    });
    assert.equal(t3_404.status, "degraded");
    assert.equal(t3_404.probe_phase, "suspect");
    assert.equal(t3_404.incidents.length, 0);
    assert.match(t3_404.status_detail, /possible endpoint change/);

    // 3) Both primary and confirm failing -> tick 1 degraded, tick 2 major_outage.
    const bothFail = async () => new Response("down", { status: 503 });
    const bf1 = await pollPlatformProbe(bell, {
      nowMs: NOW_MS,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: async (url) =>
        new URL(url).hostname === "stat.ripe.net"
          ? new Response("down", { status: 503 })
          : new Response("not found", { status: 404 }),
    });
    assert.equal(bf1.status, "degraded");
    assert.equal(bf1.incidents.length, 0);

    const bf2 = await pollPlatformProbe(bell, {
      prevState: {
        slug: bell.slug,
        shard: bell.shard,
        status: "degraded",
        status_detail: "fail",
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: NOW_MS,
        last_changed_at_ms: NOW_MS,
        consecutive_failures: 1,
        backoff_until_ms: 0,
        last_latency_ms: 100,
        last_http_status: 503,
        probe_phase: "suspect",
        first_failure_at_ms: NOW_MS,
      },
      nowMs: NOW_MS + 360_000,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: bothFail,
    });
    assert.equal(bf2.status, "major_outage");
    assert.equal(bf2.incidents.length, 1);

    // 4) jwks_keys (telus) with RIPEstat JSON confirm works cleanly.
    const telus = SERVICES_BY_SLUG.get("telus")!;
    const telusConfirm = await pollPlatformProbe(telus, {
      nowMs: NOW_MS,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: async (url) =>
        new URL(url).hostname === "stat.ripe.net"
          ? new Response('{"data":{"announced": true}}', {
              status: 200,
              headers: { "content-type": "application/json" },
            })
          : new Response("down", { status: 503 }),
    });
    assert.equal(telusConfirm.status, "operational");
    assert.equal(telusConfirm.probe_phase, "suspect");
    assert.match(telusConfirm.status_detail, /BGP AS852/);

    // 5) prevPhase === "suspect" triggers in-tick retry and recovers cleanly.
    let suspectAttempts = 0;
    const suspectRetry = await pollPlatformProbe(gh, {
      prevState: {
        slug: gh.slug,
        shard: gh.shard,
        status: "degraded",
        status_detail: "transient",
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: NOW_MS - 360_000,
        last_changed_at_ms: NOW_MS - 360_000,
        consecutive_failures: 1,
        backoff_until_ms: 0,
        last_latency_ms: 100,
        last_http_status: 503,
        probe_phase: "suspect",
        first_failure_at_ms: NOW_MS - 360_000,
      },
      nowMs: NOW_MS,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: async () => {
        suspectAttempts += 1;
        if (suspectAttempts === 1) {
          return new Response("transient", { status: 503 });
        }
        return new Response('{"keys":[{"kty":"RSA","kid":"k1"}]}', {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    });
    assert.equal(suspectAttempts, 2);
    assert.equal(suspectRetry.status, "operational");
    assert.equal(suspectRetry.flap, true);
    assert.equal(suspectRetry.probe_attempts, 2);

    // 6) bgp_as_overview (rogers) falls back to ciam.rogers.com confirm when RIPEstat + IODA both fail.
    const rogers = SERVICES_BY_SLUG.get("rogers")!;
    const rogersFallback = await pollPlatformProbe(rogers, {
      nowMs: NOW_MS,
      budget: createSubrequestBudget(34),
      retryDelayMs: 0,
      fetchImpl: async (url) => {
        if (new URL(url).hostname === "ciam.rogers.com") {
          return new Response(null, {
            status: 302,
            headers: {
              location: "https://ciam.rogers.com/ciam/",
              "strict-transport-security": "max-age=31536000; includeSubDomains",
            },
          });
        }
        return new Response("error", { status: 503 });
      },
    });
    assert.equal(rogersFallback.status, "operational");
    assert.equal(rogersFallback.probe_phase, "ok");
    assert.equal(rogersFallback.flap, true);
    assert.match(rogersFallback.status_detail, /direct confirm OK \(ciam\.rogers\.com/);
  });
});
