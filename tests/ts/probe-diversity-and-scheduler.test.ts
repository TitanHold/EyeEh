import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { pollPlatformProbe } from "../../src/adapters/platform-probe.ts";
import { fetchRadarCaSummary, parseRadarOutageEvents } from "../../src/adapters/radar-ca.ts";
import {
  VENDOR_DNS_META_KEY,
  VENDOR_DOH_BATCH_SIZE,
  normalizeSafeHostname,
  parseVendorDnsSnapshot,
  parseVendorDohJson,
  probeDueVendorDnsBatch,
} from "../../src/adapters/vendor-doh.ts";
import { SERVICES, SERVICES_BY_SLUG } from "../../src/catalog.ts";
import { fetchQuarantined } from "../../src/quarantine-fetch.ts";
import type { FetchLike, ServiceConfig } from "../../src/types.ts";

const NOW_MS = Date.parse("2026-12-22T12:00:00.000Z");

function cloneServiceWithProbe(
  slug: string,
  probeType: NonNullable<ServiceConfig["probe_type"]>,
  probeConfig: NonNullable<ServiceConfig["probe_config"]>,
): ServiceConfig {
  const base = SERVICES_BY_SLUG.get(slug);
  assert.ok(base, `Missing catalog fixture ${slug}`);
  return {
    ...base,
    adapter: "platform_probe",
    probe_endpoint: probeConfig.url,
    probe_type: probeType,
    probe_config: probeConfig,
  };
}

describe("Diverse HTTP probe protocols & contract assertions", () => {
  it("supports HEAD and OPTIONS in fetchQuarantined, captures safe headers, and strips sensitive headers", async () => {
    const seenMethods: string[] = [];
    const mockFetch: FetchLike = async (_url, init) => {
      const method = (init?.method ?? "GET").toUpperCase();
      seenMethods.push(method);
      return new Response(null, {
        status: method === "OPTIONS" ? 204 : 200,
        headers: {
          "content-type": "application/json",
          "strict-transport-security": "max-age=31536000; includeSubDomains",
          "access-control-allow-origin": "*",
          "set-cookie": "session=secret-do-not-leak; HttpOnly",
          authorization: "Bearer leaked-header",
        },
      });
    };

    const headRes = await fetchQuarantined(
      "https://api.github.com/zen",
      ["api.github.com"],
      { method: "HEAD", fetchImpl: mockFetch },
    );
    assert.equal(headRes.status, 200);
    assert.equal(headRes.body, "");
    assert.equal(headRes.headers["strict-transport-security"], "max-age=31536000; includeSubDomains");
    assert.equal(headRes.headers["set-cookie"], undefined);
    assert.equal(headRes.headers.authorization, undefined);

    const optRes = await fetchQuarantined(
      "https://api.github.com/zen",
      ["api.github.com"],
      { method: "OPTIONS", acceptedStatuses: [200, 204], fetchImpl: mockFetch },
    );
    assert.equal(optRes.status, 204);
    assert.equal(optRes.body, "");
    assert.equal(optRes.headers["access-control-allow-origin"], "*");
    assert.deepEqual(seenMethods, ["HEAD", "OPTIONS"]);
  });

  it("evaluates http_head and cors_preflight probes with expect_headers enforcement", async () => {
    const headSvc = cloneServiceWithProbe("github", "http_head", {
      url: "https://api.github.com/",
      method: "HEAD",
      expect_status: [200, 204],
      degraded_latency_ms: 2500,
      expect_headers: {
        "strict-transport-security": "max-age=",
      },
    });

    const headOk = await pollPlatformProbe(headSvc, {
      nowMs: NOW_MS,
      fetchImpl: async (_url, init) => {
        assert.equal(init?.method, "HEAD");
        return new Response(null, {
          status: 200,
          headers: { "strict-transport-security": "max-age=31536000" },
        });
      },
    });
    assert.equal(headOk.status, "operational");

    const headMissingHdr = await pollPlatformProbe(headSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () => new Response(null, { status: 200 }),
    });
    assert.equal(headMissingHdr.status, "degraded");

    const corsSvc = cloneServiceWithProbe("github", "cors_preflight", {
      url: "https://api.github.com/",
      method: "OPTIONS",
      expect_status: [200, 204],
      degraded_latency_ms: 2500,
      expect_headers: {
        "access-control-allow-origin": "*",
      },
    });

    const corsOk = await pollPlatformProbe(corsSvc, {
      nowMs: NOW_MS,
      fetchImpl: async (_url, init) => {
        assert.equal(init?.method, "OPTIONS");
        return new Response(null, {
          status: 204,
          headers: { "access-control-allow-origin": "*" },
        });
      },
    });
    assert.equal(corsOk.status, "operational");

    const corsBad = await pollPlatformProbe(corsSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(null, {
          status: 204,
          headers: { "access-control-allow-origin": "https://other.example" },
        }),
    });
    assert.equal(corsBad.status, "degraded");
  });

  it("validates jwks_keys and deep expect_json_keys / expect_json_nonempty / expect_json_equals contracts", async () => {
    const jwksSvc = cloneServiceWithProbe("microsoft-365", "jwks_keys", {
      url: "https://login.microsoftonline.com/common/discovery/v2.0/keys",
      method: "GET",
      expect_status: [200],
      expect_content_type: "json",
      degraded_latency_ms: 2500,
      expect_json_keys: ["keys"],
      expect_json_nonempty: ["keys"],
    });

    const jwksOk = await pollPlatformProbe(jwksSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ keys: [{ kty: "RSA", kid: "k1" }] }), {
          status: 200,
          headers: { "content-type": "application/json; charset=utf-8" },
        }),
    });
    assert.equal(jwksOk.status, "operational");

    for (const badBody of [
      JSON.stringify({ keys: [] }),
      JSON.stringify({ keys: [{ kid: "missing-kty" }] }),
      JSON.stringify({ issuer: "no-keys" }),
      "{not-json",
    ]) {
      const badRes = await pollPlatformProbe(jwksSvc, {
        nowMs: NOW_MS,
        fetchImpl: async () =>
          new Response(badBody, {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      });
      assert.equal(badRes.status, "degraded");
    }

    const eqSvc = cloneServiceWithProbe("github", "api_health", {
      url: "https://api.github.com/",
      method: "GET",
      expect_status: [200],
      expect_content_type: "json",
      degraded_latency_ms: 2500,
      expect_json_keys: ["meta.region"],
      expect_json_equals: { "meta.healthy": true, "meta.code": 200 },
    });

    const eqOk = await pollPlatformProbe(eqSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ meta: { region: "ca", healthy: true, code: 200 } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    assert.equal(eqOk.status, "operational");

    const eqMismatch = await pollPlatformProbe(eqSvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ meta: { region: "ca", healthy: false, code: 200 } }), {
          status: 200,
          headers: { "content-type": "application/json" },
        }),
    });
    assert.equal(eqMismatch.status, "degraded");
  });

  it("blocks generic HTML 403 WAF responses on api_auth_gateway while accepting verified vendor JSON 403 responses", async () => {
    const gatewaySvc = cloneServiceWithProbe("purolator", "api_auth_gateway", {
      url: "https://api.purolator.com/",
      method: "GET",
      expect_status: [403],
      expect_content_type: "json",
      expect_body_contains: "Missing Authentication Token",
      expect_headers: { "x-amzn-errortype": "MissingAuthenticationTokenException" },
      degraded_latency_ms: 2500,
    });

    const cloudfrontHtml403 = await pollPlatformProbe(gatewaySvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response("<!DOCTYPE html><html><body>403 ERROR The request could not be satisfied.</body></html>", {
          status: 403,
          headers: { "content-type": "text/html" },
        }),
    });
    assert.notEqual(cloudfrontHtml403.status, "operational");

    const apiGatewayJson403 = await pollPlatformProbe(gatewaySvc, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response(JSON.stringify({ message: "Missing Authentication Token" }), {
          status: 403,
          headers: {
            "content-type": "application/json",
            "x-amzn-errortype": "MissingAuthenticationTokenException",
          },
        }),
    });
    assert.equal(apiGatewayJson403.status, "operational");
  });

  it("enforces diversified probe_type coverage across the 33-service catalog", () => {
    assert.equal(SERVICES.length, 33);
    const probeTypes = new Set<string>(
      SERVICES.map((s) => s.probe_type).filter((t): t is NonNullable<ServiceConfig["probe_type"]> => t !== null),
    );
    assert.ok(probeTypes.size >= 8, `Expected >= 8 probe_type variants, saw ${probeTypes.size}`);
    for (const expectedType of [
      "oidc_discovery",
      "jwks_keys",
      "api_health",
      "api_auth_gateway",
      "cors_preflight",
      "http_head",
      "bgp_as_overview",
    ]) {
      assert.equal(probeTypes.has(expectedType), true, `Missing catalog probe_type ${expectedType}`);
    }
    for (const svc of SERVICES) {
      if (svc.probe_config?.method === "HEAD") {
        assert.equal(svc.probe_config.expect_body_contains, undefined);
        assert.equal(svc.probe_config.expect_json_keys, undefined);
        assert.equal(svc.probe_config.expect_json_nonempty, undefined);
        assert.equal(svc.probe_config.expect_json_equals, undefined);
      }
    }
  });
});

describe("Vendor DoH DNS/DNSSEC batch collector & Cloudflare Radar CA adapter", () => {
  it("normalizes safe DNS hostnames and parses DoH JSON with DNSSEC AD and RRSIG filtering", () => {
    assert.equal(normalizeSafeHostname("API.GitHub.COM "), "api.github.com");
    assert.equal(normalizeSafeHostname(""), null);
    assert.equal(normalizeSafeHostname("not a host!"), null);
    assert.equal(normalizeSafeHostname("192.0.2.1/bad"), null);

    const healthy = parseVendorDohJson(
      "github",
      "api.github.com",
      "cf_1111",
      JSON.stringify({
        Status: 0,
        AD: true,
        Answer: [
          { name: "api.github.com.", type: 1, TTL: 60, data: "140.82.113.6" },
          { name: "api.github.com.", type: 46, TTL: 60, data: "RRSIG ..." },
        ],
      }),
      42,
      NOW_MS,
    );
    assert.equal(healthy.status, "operational");
    assert.equal(healthy.dns_status, 0);
    assert.equal(healthy.dnssec_ad, true);
    assert.equal(healthy.answer_count, 1);
    assert.equal(healthy.ttl_min, 60);

    const servfail = parseVendorDohJson(
      "github",
      "api.github.com",
      "google_8888",
      JSON.stringify({ Status: 2, AD: false, Answer: [] }),
      50,
      NOW_MS,
    );
    assert.equal(servfail.status, "major_outage");

    const slow = parseVendorDohJson(
      "github",
      "api.github.com",
      "cf_1111",
      JSON.stringify({ Status: 0, AD: false, Answer: [{ type: 1, TTL: 120, data: "1.2.3.4" }] }),
      1800,
      NOW_MS,
    );
    assert.equal(slow.status, "degraded");

    const invalid = parseVendorDohJson("github", "api.github.com", "cf_1111", "not-json", 20, NOW_MS);
    assert.equal(invalid.status, "degraded");
    assert.equal(invalid.dns_status, null);
  });

  it("rotates vendor DoH batches across services, alternates resolvers, and respects cadence", async () => {
    const requestedUrls: string[] = [];
    const mockFetch: FetchLike = async (url) => {
      const u = String(url);
      const parsed = new URL(u);
      requestedUrls.push(u);
      if (u.includes("error")) {
        throw new Error("simulated doh error");
      }
      return new Response(
        JSON.stringify({
          Status: 0,
          AD: parsed.hostname === "cloudflare-dns.com",
          Answer: [{ type: 1, TTL: 180, data: "198.51.100.10" }],
        }),
        { status: 200, headers: { "content-type": "application/dns-json" } },
      );
    };

    const subset = SERVICES.slice(0, 6);
    const tick1 = await probeDueVendorDnsBatch(undefined, NOW_MS, mockFetch, subset);
    assert.equal(tick1.fetchedCount, VENDOR_DOH_BATCH_SIZE);
    assert.ok(tick1.updatedMeta);
    assert.equal(tick1.updatedMeta.meta_key, VENDOR_DNS_META_KEY);
    assert.equal(tick1.snapshot.cursor, 4);
    assert.equal(Object.keys(tick1.snapshot.entries).length, 4);
    assert.equal(
      requestedUrls.some((u) => u.startsWith("https://cloudflare-dns.com/dns-query")),
      true,
    );
    assert.equal(
      requestedUrls.some((u) => u.startsWith("https://dns.google/resolve")),
      true,
    );

    const parsed = parseVendorDnsSnapshot(tick1.updatedMeta.payload_json);
    assert.equal(parsed.cursor, 4);
    assert.equal(Object.keys(parsed.entries).length, 4);

    // Next batch picks the remaining 2 overdue services and wraps cursor cleanly
    const tick2 = await probeDueVendorDnsBatch(
      tick1.updatedMeta,
      NOW_MS + 60_000,
      mockFetch,
      subset,
    );
    assert.equal(tick2.fetchedCount, 2);
    assert.equal(Object.keys(tick2.snapshot.entries).length, 6);

    // Within 2h cadence, no overdue services remain -> 0 fetches, null updatedMeta
    const tick3 = await probeDueVendorDnsBatch(
      tick2.updatedMeta ?? undefined,
      NOW_MS + 120_000,
      mockFetch,
      subset,
    );
    assert.equal(tick3.fetchedCount, 0);
    assert.equal(tick3.updatedMeta, null);
  });

  it("handles missing Radar tokens, outage parsing, and partial HTTP 500 endpoint failures", async () => {
    const noToken = await fetchRadarCaSummary("", NOW_MS, async () => {
      throw new Error("must not fetch without token");
    });
    assert.equal(noToken.summary.status, "token_required");
    assert.equal(noToken.events.length, 0);

    const partialOk = await fetchRadarCaSummary("token-demo-value", NOW_MS, async (url) => {
      const u = String(url);
      if (u.includes("/annotations/outages")) {
        return new Response(
          JSON.stringify({
            success: true,
            result: {
              annotations: [
                {
                  id: "ann-1",
                  startDate: "2026-12-22T10:00:00Z",
                  endDate: null,
                  asns: [812],
                  description: "<b>Fiber cut</b> in Ontario",
                  outage: { outageCause: "CABLE_CUT", outageType: "REGIONAL" },
                },
              ],
            },
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (u.includes("/dns/summary/dnssec")) {
        return new Response(
          JSON.stringify({ success: true, result: { summary_0: { SECURE: 31.4 } } }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (u.includes("/dns/summary/response_code")) {
        return new Response("upstream failure", { status: 500 });
      }
      return new Response(
        JSON.stringify({ success: true, result: { events: [] } }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    });

    assert.equal(partialOk.events.length, 1);
    assert.equal(partialOk.events[0].entity_code, "812");
    assert.equal(partialOk.events[0].summary, "Fiber cut in Ontario");
    assert.equal(partialOk.summary.outage_count_7d, 1);
    assert.equal(partialOk.summary.dnssec_pct, 31.4);
    assert.equal(partialOk.summary.dns_noerror_pct, null);
    assert.notEqual(partialOk.summary.status, "error");

    const parsedOutages = parseRadarOutageEvents(
      {
        annotations: [
          {
            id: "nat-1",
            startDate: "2026-12-22T09:00:00Z",
            asns: [],
            outage: { outageCause: "POWER", outageType: "NATIONWIDE" },
          },
        ],
      },
      NOW_MS,
    );
    assert.equal(parsedOutages[0].severity, "critical");
    assert.equal(parsedOutages[0].entity_type, "country");
  });
});
