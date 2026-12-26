import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { pollPlatformProbe } from "../../src/adapters/platform-probe.ts";
import {
  CATALOG,
  SERVICES,
  SERVICES_BY_SLUG,
  STATUS_COLORS,
  STATUS_LABELS,
  STATUS_RANK,
  getShardServices,
} from "../../src/catalog.ts";
import {
  BACKOFF_STEPS_MS,
  MAX_RESPONSE_BYTES,
  QuarantineError,
  USER_AGENT,
  computeBackoffMs,
  fetchQuarantined,
  fetchQuarantinedBytes,
  mapWithConcurrency,
} from "../../src/quarantine-fetch.ts";
import {
  MAX_SUMMARY_LEN,
  MAX_TITLE_LEN,
  deriveCaImpacted,
  escapeXml,
  isIpLiteral,
  safeRfc4151Id,
  safeRfc4151IdSync,
  sha256Hex,
  stripHtmlAndControl,
  validateHttpsUrl,
} from "../../src/sanitize.ts";
import type { FetchLike, ServiceConfig, ServiceStateRow } from "../../src/types.ts";

const NOW_MS = Date.parse("2026-12-20T00:00:00Z");

function makeSpyResponse(
  body: string | null,
  init: { status?: number; headers?: Record<string, string> } = {},
): { res: Response; wasCancelled: () => boolean } {
  const status = init.status ?? 200;
  let cancelled = false;
  const encoder = new TextEncoder();
  const bytes = body !== null ? encoder.encode(body) : new Uint8Array(0);
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      if (bytes.byteLength > 0) {
        controller.enqueue(bytes);
      }
      controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  const res = new Response(status === 304 || status === 204 ? null : stream, {
    status,
    headers: init.headers,
  });
  return { res, wasCancelled: () => cancelled };
}

function makeStreamingSpyResponse(
  chunks: Uint8Array[],
  headers: Record<string, string> = {},
): { res: Response; wasCancelled: () => boolean } {
  let cancelled = false;
  let index = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (index >= chunks.length) {
        controller.close();
        return;
      }
      controller.enqueue(chunks[index]);
      index += 1;
    },
    cancel() {
      cancelled = true;
    },
  });
  return {
    res: new Response(stream, { status: 200, headers }),
    wasCancelled: () => cancelled,
  };
}

function makeCancelledTracking304(): { res: Response; wasCancelled: () => boolean } {
  let cancelled = false;
  const fakeBody = {
    cancel: async () => {
      cancelled = true;
    },
  };
  const fakeRes = {
    status: 304,
    headers: new Headers({ etag: '"v2"', "last-modified": "Sun, 20 Dec 2026 00:00:00 GMT" }),
    body: fakeBody,
  } as unknown as Response;
  return { res: fakeRes, wasCancelled: () => cancelled };
}

function mustService(slug: string): ServiceConfig {
  const svc = SERVICES_BY_SLUG.get(slug);
  assert.ok(svc, `Expected service ${slug} in catalog`);
  return svc;
}

describe("catalog invariants (Schema v4)", () => {
  it("loads 33 services across 3 shards of 11 with direct platform probes and network metadata", () => {
    assert.equal(CATALOG.schema_version, 4);
    assert.equal(CATALOG.published_artifacts.length, 11);
    assert.ok(CATALOG.published_artifacts.includes("/v1/breaches.json"));
    assert.ok(CATALOG.published_artifacts.includes("/rss.xml"));
    assert.ok(CATALOG.published_artifacts.includes("/breaches.xml"));
    assert.ok(CATALOG.published_artifacts.includes("/v1/network-ca.json"));
    assert.ok(CATALOG.published_artifacts.includes("/network.xml"));
    assert.equal(SERVICES.length, 33);
    assert.equal(getShardServices(0).length, 11);
    assert.equal(getShardServices(1).length, 11);
    assert.equal(getShardServices(2).length, 11);
    const probed = SERVICES.filter((s) => s.adapter === "platform_probe");
    const linkOnly = SERVICES.filter((s) => s.adapter === "official_link_only");
    assert.equal(probed.length, 33);
    assert.equal(linkOnly.length, 0);
    const rogers = SERVICES_BY_SLUG.get("rogers");
    assert.ok(rogers);
    assert.equal(rogers.probe_type, "bgp_as_overview");
    assert.equal(rogers.advisory_config, null);
    for (const svc of SERVICES) {
      assert.ok(svc.network.asns.length >= 1, `${svc.slug} missing ASNs`);
      assert.ok(svc.network.observed_prefixes.length >= 1, `${svc.slug} missing prefixes`);
      assert.ok(svc.network.authoritative_ns.length >= 1, `${svc.slug} missing NS`);
      assert.ok(svc.network.dns_cert_targets.length >= 1, `${svc.slug} missing cert targets`);
    }
    assert.deepEqual(STATUS_COLORS.degraded, { bg: "#eab308", fg: "#0f172a" });
    assert.equal(STATUS_LABELS.link_only, "See vendor");
    assert.equal(STATUS_COLORS.link_only.bg, "#334155");
    assert.ok(STATUS_RANK.major_outage > STATUS_RANK.partial_outage);
    assert.ok(STATUS_RANK.partial_outage > STATUS_RANK.degraded);
    assert.ok(STATUS_RANK.degraded > STATUS_RANK.maintenance);
    assert.ok(STATUS_RANK.maintenance > STATUS_RANK.unknown);
    assert.ok(STATUS_RANK.unknown > STATUS_RANK.operational);
    assert.ok(STATUS_RANK.operational > STATUS_RANK.link_only);
  });
});

describe("sanitize & URL validation", () => {
  it("rejects SSRF, IP literals, non-443 ports, credentials, and non-allowlisted hosts", () => {
    const allowed = ["api.cloudflare.com", "auth.bell.ca"];
    const badUrls = [
      "http://api.cloudflare.com/client/v4/ips",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "https://api.cloudflare.com:8443/client/v4/ips",
      "https://user:pass@api.cloudflare.com/client/v4/ips",
      "https://@api.cloudflare.com/client/v4/ips",
      "https://evil.example/client/v4/ips",
      "https://sub.api.cloudflare.com/client/v4/ips",
      "https://127.0.0.1/status",
      "https://10.0.0.1/status",
      "https://192.168.1.1/status",
      "https://169.254.169.254/latest/meta-data/",
      "https://[::1]/status",
      "https://[fc00::1]/status",
      "https://localhost/status",
      "https://printer.local/status",
      "https://2130706433/status",
      "https://0x7f000001/status",
      "https://127.1/status",
      "https://api.cloudflare.com./client/v4/ips",
      "https://api.cloudflare.com\r\nX-Injected: 1",
    ];
    for (const raw of badUrls) {
      assert.equal(validateHttpsUrl(raw, allowed), null, `Should reject ${raw}`);
    }
    assert.equal(isIpLiteral("10.20.30.40"), true);
    assert.equal(isIpLiteral("[fe80::1]"), true);
    assert.equal(isIpLiteral("0x7f000001"), true);
    assert.equal(isIpLiteral("auth.bell.ca"), false);
    assert.equal(
      validateHttpsUrl("https://api.cloudflare.com:443/client/v4/ips", allowed),
      "https://api.cloudflare.com/client/v4/ips",
    );
  });

  it("strips HTML, script/style blocks, bidi/control chars, and decodes entities single-pass", () => {
    const dirty =
      "<script>alert(1)</script><style>body{display:none}</style>" +
      "<p><b>Degraded</b>\u202e\u200b\u0007 API &amp;lt;script&amp;gt; latency &lt;img src=x onerror=alert(1)&gt;</p>";
    const clean = stripHtmlAndControl(dirty, MAX_TITLE_LEN);
    assert.equal(clean, "Degraded API &lt;script&gt; latency");
    assert.equal(stripHtmlAndControl("Safe <script>steal()", MAX_TITLE_LEN), "Safe");
    assert.equal(stripHtmlAndControl("a".repeat(600), MAX_TITLE_LEN).length, MAX_TITLE_LEN);
    assert.equal(stripHtmlAndControl("a".repeat(600), MAX_SUMMARY_LEN).length, MAX_SUMMARY_LEN);
    assert.equal(stripHtmlAndControl("ab🍁cd", 3), "ab");
  });

  it("normalizes RFC 4151 IDs, escapes XML, hashes SHA-256, and evaluates CA impact", async () => {
    assert.equal(safeRfc4151IdSync("abc_123.test-id~1"), "abc_123.test-id~1");
    assert.match(safeRfc4151IdSync("tag:vendor,2026:incident/with spaces!"), /^[0-9a-f]{16}$/);
    assert.match(await safeRfc4151Id("a".repeat(80)), /^[0-9a-f]{16}$/);
    assert.equal(escapeXml(`<a href="x">&'b'</a>`), "&lt;a href=&quot;x&quot;&gt;&amp;&apos;b&apos;&lt;/a&gt;");
    assert.match(await sha256Hex("eyeeh"), /^[0-9a-f]{64}$/);
    assert.equal(deriveCaImpacted([], ["us-east-1"]), true);
    assert.equal(deriveCaImpacted(["ca-central-1", "ca-west-1"], ["AWS (ca-central-1)"]), true);
    assert.equal(deriveCaImpacted(["ca-central-1", "ca-west-1"], ["us-east-1"]), false);
  });
});

describe("quarantine-fetch security & resource guards", () => {
  it("sets User-Agent, measures latency, accepts configured statuses, and sends zero auth headers", async () => {
    let seenInit: RequestInit | undefined;
    const fetchImpl: FetchLike = async (_url, init) => {
      seenInit = init;
      return new Response('{"errors":["No valid auth"]}', {
        status: 401,
        headers: { "content-type": "application/json" },
      });
    };
    const out = await fetchQuarantined(
      "https://api.meraki.ca/api/v1/organizations",
      ["api.meraki.ca"],
      { acceptedStatuses: [401], maxRedirects: 0, fetchImpl },
    );
    assert.equal(out.kind, "ok");
    assert.equal(out.status, 401);
    assert.equal(out.contentType, "application/json");
    assert.ok(out.latencyMs >= 0);
    assert.equal(seenInit?.redirect, "manual");
    const hdrs = seenInit?.headers as Record<string, string>;
    assert.equal(hdrs["User-Agent"], USER_AGENT);
    assert.equal(hdrs.Authorization, undefined);
    assert.equal(hdrs.Cookie, undefined);
  });

  it("allows 1 allowlisted redirect hop by default and rejects cross-host/excess redirects", async () => {
    let calls = 0;
    const oneHop: FetchLike = async () => {
      calls += 1;
      if (calls === 1) {
        return makeSpyResponse("redir", {
          status: 302,
          headers: { location: "https://api.cloudflare.com/client/v4/ips" },
        }).res;
      }
      return makeSpyResponse('{"success":true}', { status: 200 }).res;
    };
    const ok = await fetchQuarantined("https://api.cloudflare.com/old", ["api.cloudflare.com"], {
      fetchImpl: oneHop,
    });
    assert.equal(ok.status, 200);
    assert.equal(calls, 2);

    const crossHostSpy = makeSpyResponse("nope", {
      status: 302,
      headers: { location: "https://attacker.example/steal" },
    });
    await assert.rejects(
      () =>
        fetchQuarantined("https://api.cloudflare.com/old", ["api.cloudflare.com"], {
          fetchImpl: async () => crossHostSpy.res,
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "DISALLOWED_REDIRECT",
    );
    assert.equal(crossHostSpy.wasCancelled(), true);
  });

  it("aborts >512 KB responses and cancels bodies on 304/404/500", async () => {
    const oversizedHeader = makeSpyResponse("small", {
      status: 200,
      headers: { "content-length": String(MAX_RESPONSE_BYTES + 10) },
    });
    await assert.rejects(
      () =>
        fetchQuarantined("https://api.github.com/zen", ["api.github.com"], {
          fetchImpl: async () => oversizedHeader.res,
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "RESPONSE_TOO_LARGE",
    );
    assert.equal(oversizedHeader.wasCancelled(), true);

    const chunk = new Uint8Array(100_000);
    const oversizedStream = makeStreamingSpyResponse(Array.from({ length: 10 }, () => chunk));
    await assert.rejects(
      () =>
        fetchQuarantined("https://api.github.com/zen", ["api.github.com"], {
          fetchImpl: async () => oversizedStream.res,
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "RESPONSE_TOO_LARGE",
    );
    assert.equal(oversizedStream.wasCancelled(), true);

    const spy304 = makeCancelledTracking304();
    const res304 = await fetchQuarantined("https://api.github.com/zen", ["api.github.com"], {
      fetchImpl: async () => spy304.res,
    });
    assert.equal(res304.kind, "not_modified");
    assert.equal(spy304.wasCancelled(), true);

    for (const status of [404, 500]) {
      const spy = makeSpyResponse("err", { status });
      await assert.rejects(
        () =>
          fetchQuarantined("https://api.github.com/zen", ["api.github.com"], {
            fetchImpl: async () => spy.res,
          }),
        (err: unknown) => err instanceof QuarantineError && err.status === status,
      );
      assert.equal(spy.wasCancelled(), true);
    }
  });

  it("computes 6m -> 18m -> 60m backoff and honors Retry-After", () => {
    assert.equal(computeBackoffMs(1, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[0]);
    assert.equal(computeBackoffMs(2, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[1]);
    assert.equal(computeBackoffMs(3, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[2]);
    assert.equal(computeBackoffMs(1, "900", NOW_MS), NOW_MS + 900_000);
    assert.equal(computeBackoffMs(1, "10", NOW_MS), NOW_MS + BACKOFF_STEPS_MS[0]);
    assert.equal(computeBackoffMs(1, "99999", NOW_MS), NOW_MS + BACKOFF_STEPS_MS[2]);
  });

  it("enforces max concurrency <= 4 in mapWithConcurrency", async () => {
    let active = 0;
    let maxSeen = 0;
    const out = await mapWithConcurrency([1, 2, 3, 4, 5, 6, 7, 8], 8, async (n) => {
      active += 1;
      maxSeen = Math.max(maxSeen, active);
      await new Promise((resolve) => setTimeout(resolve, 5));
      active -= 1;
      return n * 10;
    });
    assert.ok(maxSeen <= 4);
    assert.deepEqual(out, [10, 20, 30, 40, 50, 60, 70, 80]);
  });
});

describe("platform-probe adapter (direct API/OIDC/gateway probing)", () => {
  it("never calls fetch for synthetic official_link_only services", async () => {
    let calls = 0;
    const rogers = mustService("rogers");
    const syntheticLinkOnly: ServiceConfig = {
      ...rogers,
      adapter: "official_link_only",
      probe_endpoint: null,
      probe_type: null,
      probe_config: null,
    };
    const res = await pollPlatformProbe(syntheticLinkOnly, {
      nowMs: NOW_MS,
      fetchImpl: async () => {
        calls += 1;
        throw new Error("must not fetch");
      },
    });
    assert.equal(calls, 0);
    assert.equal(res.status, "link_only");
    assert.equal(res.checked_at_ms, 0);
    assert.equal(res.latency_ms, null);
    assert.equal(res.http_status, null);
  });

  it("monitors rogers AS812 + AS6327 via dual-ASN RIPEstat BGP route-announcement probe", async () => {
    const rogers = mustService("rogers");
    const okRes = await pollPlatformProbe(rogers, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response('{"status":"ok","data":{"announced":true,"resource":"812"}}', {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    assert.equal(okRes.status, "operational");
    assert.equal(okRes.http_status, 200);

    const failRes = await pollPlatformProbe(rogers, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        new Response('{"status":"ok","data":{"announced":false,"resource":"812"}}', {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    });
    assert.notEqual(failRes.status, "operational");
  });

  it("uses IODA BGP fallback on RIPEstat timeouts and contradicts announced=false false positives for rogers", async () => {
    const rogers = mustService("rogers");
    const healthyIodaBody = JSON.stringify({
      data: [
        [{ entityCode: "812", values: [100, 100, 100, 99] }],
        [{ entityCode: "6327", values: [100, 100, 100, 99] }],
      ],
    });

    const fallbackOk = await pollPlatformProbe(rogers, {
      nowMs: NOW_MS,
      fetchImpl: async (url) => {
        if (new URL(String(url)).hostname === "api.ioda.inetintel.cc.gatech.edu") {
          return new Response(healthyIodaBody, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        throw new Error("RIPEstat timeout");
      },
    });
    assert.equal(fallbackOk.status, "operational");
    assert.equal(fallbackOk.failed, false);
    assert.equal(fallbackOk.incidents.length, 0);

    const contradicted = await pollPlatformProbe(rogers, {
      nowMs: NOW_MS,
      prevState: {
        slug: rogers.slug,
        shard: rogers.shard,
        status: "operational",
        status_detail: "ok",
        region_summary_json: "{}",
        etag: null,
        last_modified: null,
        content_sha256: null,
        last_checked_at_ms: NOW_MS - 360_000,
        last_changed_at_ms: NOW_MS - 3_600_000,
        consecutive_failures: 2,
        backoff_until_ms: 0,
        last_latency_ms: 120,
        last_http_status: 200,
      },
      fetchImpl: async (url) => {
        if (new URL(String(url)).hostname === "api.ioda.inetintel.cc.gatech.edu") {
          return new Response(healthyIodaBody, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          });
        }
        return new Response('{"status":"ok","data":{"announced":false,"resource":"812"}}', {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      },
    });
    assert.equal(contradicted.status, "unknown");
    assert.equal(contradicted.failed, true);
    assert.equal(contradicted.consecutive_failures, 0);
    assert.equal(contradicted.incidents.length, 0);
  });

  it("passes structured vendor 200/401/403 JSON/XML responses and rejects generic CDN WAF HTML 403", async () => {
    const cf = mustService("cloudflare");
    const cfOk = await pollPlatformProbe(cf, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse('{"result":{"ipv4_cidrs":["1.1.1.0/24"],"ipv6_cidrs":["2400:cb00::/32"]},"success":true}', {
          status: 200,
          headers: { "content-type": "application/json" },
        }).res,
    });
    assert.equal(cfOk.status, "operational");
    assert.equal(cfOk.http_status, 200);
    assert.equal(cfOk.failed, false);
    assert.equal(cfOk.incidents_authoritative, true);

    const meraki = mustService("cisco-meraki");
    const merakiOk = await pollPlatformProbe(meraki, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse('{"errors":["No valid authentication method found"]}', {
          status: 401,
          headers: { "content-type": "application/json" },
        }).res,
    });
    assert.equal(merakiOk.status, "operational");
    assert.equal(merakiOk.http_status, 401);

    const cp = mustService("canada-post");
    const cpOk = await pollPlatformProbe(cp, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse('<messages xmlns="http://www.canadapost.ca/ws/messages"><message/></messages>', {
          status: 401,
          headers: {
            "content-type": "application/xml",
            "strict-transport-security": "max-age=86400; preload",
          },
        }).res,
    });
    assert.equal(cpOk.status, "operational");
    assert.equal(cpOk.http_status, 401);

    const puro = mustService("purolator");
    const puroOk = await pollPlatformProbe(puro, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse('{"message":"Missing Authentication Token"}', {
          status: 403,
          headers: { "content-type": "application/json" },
        }).res,
    });
    assert.equal(puroOk.status, "operational");
    assert.equal(puroOk.http_status, 403);

    // Generic WAF HTML 403 MUST fail!
    const puroWaf = await pollPlatformProbe(puro, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse("<html><title>Access Denied</title></html>", {
          status: 403,
          headers: { "content-type": "text/html" },
        }).res,
    });
    assert.equal(puroWaf.failed, true);
    assert.equal(puroWaf.status, "degraded");
    assert.match(puroWaf.status_detail, /Content-Type/i);
  });

  it("handles AWS dual Canadian regions, flap-resistant outage incident ladder, and 429 backoff", async () => {
    const aws = mustService("aws");
    const bothOk = await pollPlatformProbe(aws, {
      nowMs: NOW_MS,
      fetchImpl: async (url) =>
        makeSpyResponse(`healthy: ${url}`, {
          status: 200,
          headers: { "content-type": "text/plain" },
        }).res,
    });
    assert.equal(bothOk.status, "operational");
    assert.ok(bothOk.region_summary["ca-central-1"].startsWith("operational"));
    assert.ok(bothOk.region_summary["ca-west-1"].startsWith("operational"));

    // 1st consecutive failure -> degraded, zero incidents opened yet.
    const oneFail = await pollPlatformProbe(aws, {
      nowMs: NOW_MS,
      fetchImpl: async (url) =>
        url.includes("ca-central-1")
          ? makeSpyResponse("down", { status: 503 }).res
          : makeSpyResponse("healthy: ca-west-1", { status: 200 }).res,
    });
    assert.equal(oneFail.status, "degraded");
    assert.equal(oneFail.consecutive_failures, 1);
    assert.equal(oneFail.incidents.length, 0);

    // 2nd consecutive failure with ca-west-1 still healthy -> partial_outage + 1 incident.
    const prevOneFail: ServiceStateRow = {
      slug: "aws",
      shard: 1,
      status: "degraded",
      status_detail: oneFail.status_detail,
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS,
      last_changed_at_ms: NOW_MS,
      consecutive_failures: 1,
      backoff_until_ms: 0,
      last_latency_ms: 10,
      last_http_status: 503,
    };
    const twoFail = await pollPlatformProbe(aws, {
      prevState: prevOneFail,
      nowMs: NOW_MS + 360_000,
      fetchImpl: async (url) =>
        url.includes("ca-central-1")
          ? makeSpyResponse("down", { status: 503 }).res
          : makeSpyResponse("healthy: ca-west-1", { status: 200 }).res,
    });
    assert.equal(twoFail.status, "partial_outage");
    assert.equal(twoFail.incidents.length, 1);
    assert.equal(twoFail.incidents[0].impact, "partial_outage");
    assert.equal(twoFail.incidents[0].vendor_url, aws.official_status_url);

    // 429 rate-limit preserves prior status and sets backoff (E10).
    const gh = mustService("github");
    assert.equal(
      gh.probe_endpoint,
      "https://token.actions.githubusercontent.com/.well-known/jwks",
    );
    const prevOp: ServiceStateRow = {
      slug: "github",
      shard: 0,
      status: "operational",
      status_detail: "OK",
      region_summary_json: "{}",
      etag: null,
      last_modified: null,
      content_sha256: null,
      last_checked_at_ms: NOW_MS,
      last_changed_at_ms: NOW_MS,
      consecutive_failures: 0,
      backoff_until_ms: 0,
      last_latency_ms: 25,
      last_http_status: 200,
    };
    const rl = await pollPlatformProbe(gh, {
      prevState: prevOp,
      nowMs: NOW_MS + 360_000,
      fetchImpl: async () =>
        makeSpyResponse("rate limit", { status: 429, headers: { "retry-after": "600" } }).res,
    });
    assert.equal(rl.status, "operational");
    assert.equal(rl.http_status, 429);
    assert.equal(rl.backoff_until_ms, NOW_MS + 360_000 + 600_000);
    assert.equal(rl.incidents.length, 0);
  });

  it("wraps fetchQuarantinedBytes runtime and timeout errors into QuarantineError", async () => {
    await assert.rejects(
      () =>
        fetchQuarantinedBytes("https://dns.google/dns-query", ["dns.google"], {
          fetchImpl: async () => {
            throw new TypeError("connection reset");
          },
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "NETWORK_ERROR" && typeof err.latencyMs === "number",
    );
    await assert.rejects(
      () =>
        fetchQuarantinedBytes("https://dns.google/dns-query", ["dns.google"], {
          fetchImpl: async () => {
            const e = new Error("The operation was aborted");
            e.name = "TimeoutError";
            throw e;
          },
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "TIMEOUT",
    );
  });
});
