import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { pollCustomJson } from "../../src/adapters/custom-json.ts";
import { pollRssAtom } from "../../src/adapters/rss-atom.ts";
import { pollStatuspage } from "../../src/adapters/statuspage.ts";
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
import { XmlPolicyError, parseFeedXml } from "../../src/xml-tokens.ts";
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
  const res = new Response(status === 304 ? null : stream, {
    status,
    headers: init.headers,
  });
  // For 304 (null body), attach a cancellable stub body only if testing body.cancel via 200/404/500.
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

describe("catalog invariants", () => {
  it("loads 33 services across 3 shards of 11 with WCAG-verified colors", () => {
    assert.equal(CATALOG.schema_version, 2);
    assert.equal(SERVICES.length, 33);
    assert.equal(getShardServices(0).length, 11);
    assert.equal(getShardServices(1).length, 11);
    assert.equal(getShardServices(2).length, 11);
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
    const allowed = ["www.cloudflarestatus.com", "status.example.ca"];
    const badUrls = [
      "http://www.cloudflarestatus.com/api/v2/status.json",
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "https://www.cloudflarestatus.com:8443/api/v2/status.json",
      "https://user:pass@www.cloudflarestatus.com/api/v2/status.json",
      "https://@www.cloudflarestatus.com/api/v2/status.json",
      "https://evil.example/api/v2/status.json",
      "https://sub.www.cloudflarestatus.com/api/v2/status.json",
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
      "https://www.cloudflarestatus.com./api/v2/status.json",
      "https://www.cloudflarestatus.com\r\nX-Injected: 1",
    ];
    for (const raw of badUrls) {
      assert.equal(validateHttpsUrl(raw, allowed), null, `Should reject ${raw}`);
    }
    assert.equal(isIpLiteral("10.20.30.40"), true);
    assert.equal(isIpLiteral("[fe80::1]"), true);
    assert.equal(isIpLiteral("0x7f000001"), true);
    assert.equal(isIpLiteral("status.example.ca"), false);

    assert.equal(
      validateHttpsUrl("https://www.cloudflarestatus.com:443/api/v2/status.json", allowed),
      "https://www.cloudflarestatus.com/api/v2/status.json",
    );
  });

  it("strips HTML, script/style blocks, bidi/control chars, and decodes entities single-pass", () => {
    const dirty =
      "<script>alert(1)</script><style>body{display:none}</style>" +
      "<p><b>Degraded</b>\u202e\u200b\u0007 API &amp;lt;script&amp;gt; latency &lt;img src=x onerror=alert(1)&gt;</p>";
    const clean = stripHtmlAndControl(dirty, MAX_TITLE_LEN);
    assert.equal(clean, "Degraded API &lt;script&gt; latency");
    assert.ok(!clean.includes("<script>"));
    assert.ok(!clean.includes("\u202e"));
    assert.ok(!clean.includes("\u200b"));
    assert.ok(!clean.includes("\u0007"));

    // Unclosed script tag drops trailing attacker payload completely.
    assert.equal(stripHtmlAndControl("Safe <script>steal()", MAX_TITLE_LEN), "Safe");

    // Length cap respected.
    const longText = "a".repeat(600);
    assert.equal(stripHtmlAndControl(longText, MAX_TITLE_LEN).length, MAX_TITLE_LEN);
    assert.equal(stripHtmlAndControl(longText, MAX_SUMMARY_LEN).length, MAX_SUMMARY_LEN);

    // Surrogate pairs are not split at boundary.
    const emojiCap = stripHtmlAndControl("ab🍁cd", 3);
    assert.equal(emojiCap, "ab");
  });

  it("normalizes RFC 4151 IDs, escapes XML, hashes SHA-256, and evaluates CA impact", async () => {
    assert.equal(safeRfc4151IdSync("abc_123.test-id~1"), "abc_123.test-id~1");
    assert.match(safeRfc4151IdSync("tag:vendor,2026:incident/with spaces!"), /^[0-9a-f]{16}$/);
    assert.equal(
      safeRfc4151IdSync("tag:vendor,2026:incident/with spaces!"),
      safeRfc4151IdSync("tag:vendor,2026:incident/with spaces!"),
    );
    assert.match(await safeRfc4151Id("a".repeat(80)), /^[0-9a-f]{16}$/);
    assert.equal(escapeXml(`<a href="x">&'b'</a>`), "&lt;a href=&quot;x&quot;&gt;&amp;&apos;b&apos;&lt;/a&gt;");
    const digest = await sha256Hex("eyeeh");
    assert.match(digest, /^[0-9a-f]{64}$/);

    // CA impact matrix.
    assert.equal(deriveCaImpacted([], ["us-east-1"]), true);
    assert.equal(deriveCaImpacted(["ca-central-1"], []), true);
    assert.equal(deriveCaImpacted(["ca-central-1", "ca-west-1"], ["AWS (ca-central-1)"]), true);
    assert.equal(deriveCaImpacted(["ca-central-1", "ca-west-1"], ["us-east-1"]), false);
    assert.equal(deriveCaImpacted(["YYZ", "YUL"], ["LHR - London"]), false);
    assert.equal(deriveCaImpacted(["YYZ", "YUL"], ["yyz - Toronto"]), true);
  });
});

describe("xml-tokens linear non-DTD parser", () => {
  it("rejects DOCTYPE and ENTITY declarations", () => {
    assert.throws(
      () => parseFeedXml(`<!DOCTYPE rss [<!ENTITY xxe "boom">]><rss></rss>`),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "DTD_FORBIDDEN",
    );
    assert.throws(
      () => parseFeedXml(`<feed><title><!entity x "1"></title></feed>`),
      (err: unknown) => err instanceof XmlPolicyError && err.code === "DTD_FORBIDDEN",
    );
  });

  it("caps extracted entries at 20 and preserves CDATA raw text for adapter stripping", () => {
    const items = Array.from({ length: 26 }, (_, i) => {
      return (
        `<item>` +
        `<guid>inc-${i}</guid>` +
        `<title><![CDATA[<b>Incident ${i}</b>]]></title>` +
        `<description><![CDATA[<script>x()</script><p>Detail &amp; note ${i}</p>]]></description>` +
        `<link>https://status.aws.amazon.com/inc-${i}</link>` +
        `<pubDate>Sat, 19 Dec 2026 23:00:00 GMT</pubDate>` +
        `</item>`
      );
    }).join("");
    const parsed = parseFeedXml(`<rss version="2.0"><channel>${items}</channel></rss>`);
    assert.equal(parsed.format, "rss");
    assert.equal(parsed.entries.length, 20);
    assert.equal(parsed.entries[0].title, "<b>Incident 0</b>");
    assert.equal(parsed.entries[0].summary, "<script>x()</script><p>Detail &amp; note 0</p>");
    assert.equal(parsed.entries[0].link, "https://status.aws.amazon.com/inc-0");
  });

  it("parses Atom entries preferring rel=alternate href and ignoring author/source title", () => {
    const atom = `<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Google Cloud Status</title>
  <entry>
    <id>tag:status.cloud.google.com,2026:123</id>
    <author><name>Ops</name><title>Ignored Author Title</title></author>
    <title>Compute Engine &amp; VPC issue</title>
    <link rel="self" href="https://status.cloud.google.com/self" />
    <link rel="alternate" href="https://status.cloud.google.com/incidents/abc?a=1&amp;b=2" />
    <updated>2026-12-19T23:30:00Z</updated>
    <content type="html">&lt;p&gt;northamerica-northeast1 elevated error rates&lt;/p&gt;</content>
  </entry>
</feed>`;
    const parsed = parseFeedXml(atom);
    assert.equal(parsed.format, "atom");
    assert.equal(parsed.entries.length, 1);
    assert.equal(parsed.entries[0].title, "Compute Engine & VPC issue");
    assert.equal(parsed.entries[0].link, "https://status.cloud.google.com/incidents/abc?a=1&b=2");
    assert.equal(parsed.entries[0].summary, "<p>northamerica-northeast1 elevated error rates</p>");
  });
});

describe("quarantine-fetch security & resource guards", () => {
  it("sets User-Agent, zero auth/cookie headers, and redirect: manual", async () => {
    let seenInit: RequestInit | undefined;
    const fetchImpl: FetchLike = async (_url, init) => {
      seenInit = init;
      return new Response('{"ok":true}', { status: 200, headers: { etag: '"e1"' } });
    };
    const out = await fetchQuarantined(
      "https://www.cloudflarestatus.com/api/v2/status.json",
      ["www.cloudflarestatus.com"],
      { etag: '"e0"', fetchImpl },
    );
    assert.equal(out.kind, "ok");
    assert.equal(out.etag, '"e1"');
    assert.match(out.contentSha256 ?? "", /^[0-9a-f]{64}$/);
    assert.equal(seenInit?.redirect, "manual");
    const hdrs = seenInit?.headers as Record<string, string>;
    assert.equal(hdrs["User-Agent"], USER_AGENT);
    assert.equal(hdrs["If-None-Match"], '"e0"');
    assert.equal(hdrs.Authorization, undefined);
    assert.equal(hdrs.Cookie, undefined);
  });

  it("allows 1 allowlisted redirect hop, rejects cross-host and 2-hop redirects", async () => {
    let calls = 0;
    const oneHop: FetchLike = async (url) => {
      calls += 1;
      if (calls === 1) {
        assert.equal(url, "https://status.slack.com/api/v2.0.0/current");
        return makeSpyResponse("redirecting", {
          status: 302,
          headers: { location: "https://slack-status.com/api/v2.0.0/current" },
        }).res;
      }
      return makeSpyResponse('{"status":"ok"}', { status: 200 }).res;
    };
    const ok = await fetchQuarantined(
      "https://status.slack.com/api/v2.0.0/current",
      ["status.slack.com", "slack-status.com"],
      { fetchImpl: oneHop },
    );
    assert.equal(ok.finalUrl, "https://slack-status.com/api/v2.0.0/current");
    assert.equal(calls, 2);

    const crossHostSpy = makeSpyResponse("nope", {
      status: 302,
      headers: { location: "https://attacker.example/steal" },
    });
    await assert.rejects(
      () =>
        fetchQuarantined("https://status.slack.com/api/v2.0.0/current", ["status.slack.com"], {
          fetchImpl: async () => crossHostSpy.res,
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "DISALLOWED_REDIRECT",
    );
    assert.equal(crossHostSpy.wasCancelled(), true);

    const hop1 = makeSpyResponse("r1", {
      status: 301,
      headers: { location: "https://slack-status.com/step1" },
    });
    const hop2 = makeSpyResponse("r2", {
      status: 301,
      headers: { location: "https://slack-status.com/step2" },
    });
    let hopCalls = 0;
    await assert.rejects(
      () =>
        fetchQuarantined(
          "https://status.slack.com/api/v2.0.0/current",
          ["status.slack.com", "slack-status.com"],
          {
            fetchImpl: async () => {
              hopCalls += 1;
              return hopCalls === 1 ? hop1.res : hop2.res;
            },
          },
        ),
      (err: unknown) => err instanceof QuarantineError && err.code === "TOO_MANY_REDIRECTS",
    );
    assert.equal(hop1.wasCancelled(), true);
    assert.equal(hop2.wasCancelled(), true);
  });

  it("aborts >512 KB responses (Content-Length and streaming) and cancels bodies on 304/404/500", async () => {
    const oversizedHeader = makeSpyResponse("small", {
      status: 200,
      headers: { "content-length": String(MAX_RESPONSE_BYTES + 10) },
    });
    await assert.rejects(
      () =>
        fetchQuarantined("https://www.githubstatus.com/api/v2/status.json", ["www.githubstatus.com"], {
          fetchImpl: async () => oversizedHeader.res,
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "RESPONSE_TOO_LARGE",
    );
    assert.equal(oversizedHeader.wasCancelled(), true);

    const chunk = new Uint8Array(100_000);
    const oversizedStream = makeStreamingSpyResponse(Array.from({ length: 10 }, () => chunk));
    await assert.rejects(
      () =>
        fetchQuarantined("https://www.githubstatus.com/api/v2/status.json", ["www.githubstatus.com"], {
          fetchImpl: async () => oversizedStream.res,
        }),
      (err: unknown) => err instanceof QuarantineError && err.code === "RESPONSE_TOO_LARGE",
    );
    assert.equal(oversizedStream.wasCancelled(), true);

    const spy304 = makeCancelledTracking304();
    const res304 = await fetchQuarantined(
      "https://www.githubstatus.com/api/v2/status.json",
      ["www.githubstatus.com"],
      { fetchImpl: async () => spy304.res },
    );
    assert.equal(res304.kind, "not_modified");
    assert.equal(spy304.wasCancelled(), true);

    for (const status of [404, 500]) {
      const spy = makeSpyResponse("error body", { status });
      await assert.rejects(
        () =>
          fetchQuarantined("https://www.githubstatus.com/api/v2/status.json", ["www.githubstatus.com"], {
            fetchImpl: async () => spy.res,
          }),
        (err: unknown) => err instanceof QuarantineError && err.status === status,
      );
      assert.equal(spy.wasCancelled(), true);
    }
  });

  it("computes 6m -> 18m -> 60m backoff and honors numeric/HTTP-date Retry-After", () => {
    assert.equal(computeBackoffMs(1, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[0]);
    assert.equal(computeBackoffMs(2, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[1]);
    assert.equal(computeBackoffMs(3, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[2]);
    assert.equal(computeBackoffMs(7, null, NOW_MS), NOW_MS + BACKOFF_STEPS_MS[2]);

    // Numeric Retry-After above base (15m).
    assert.equal(computeBackoffMs(1, "900", NOW_MS), NOW_MS + 900_000);
    // Numeric Retry-After below base clamps up to 6m floor.
    assert.equal(computeBackoffMs(1, "10", NOW_MS), NOW_MS + BACKOFF_STEPS_MS[0]);
    // Numeric Retry-After beyond 60m clamps to 60m cap.
    assert.equal(computeBackoffMs(1, "99999", NOW_MS), NOW_MS + BACKOFF_STEPS_MS[2]);
    // HTTP-date Retry-After (+25m).
    const httpDate = new Date(NOW_MS + 25 * 60_000).toUTCString();
    assert.equal(computeBackoffMs(1, httpDate, NOW_MS), NOW_MS + 25 * 60_000);
  });

  it("enforces max concurrency <= 4 in mapWithConcurrency", async () => {
    let active = 0;
    let maxSeen = 0;
    const out = await mapWithConcurrency([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 8, async (n) => {
      active += 1;
      maxSeen = Math.max(maxSeen, active);
      await new Promise((resolve) => setTimeout(resolve, 5));
      active -= 1;
      return n * 10;
    });
    assert.ok(maxSeen <= 4, `Expected max concurrency <= 4, got ${maxSeen}`);
    assert.deepEqual(out, [10, 20, 30, 40, 50, 60, 70, 80, 90, 100]);
  });
});

describe("service adapters", () => {
  it("never calls fetch for official_link_only services", async () => {
    let fetchCalls = 0;
    const failFetch: FetchLike = async () => {
      fetchCalls += 1;
      throw new Error("Must never be called");
    };
    const m365 = mustService("microsoft-365");
    const r1 = await pollStatuspage(m365, { nowMs: NOW_MS, fetchImpl: failFetch });
    const r2 = await pollRssAtom(m365, { nowMs: NOW_MS, fetchImpl: failFetch });
    const r3 = await pollCustomJson(m365, { nowMs: NOW_MS, fetchImpl: failFetch });
    assert.equal(fetchCalls, 0);
    for (const r of [r1, r2, r3]) {
      assert.equal(r.status, "link_only");
      assert.equal(r.checked_at_ms, 0);
      assert.equal(r.failed, false);
      assert.equal(r.incidents_authoritative, false);
    }
  });

  it("handles Statuspage v2 (Cloudflare) with XSS/javascript link sanitization and CA filtering", async () => {
    const cf = mustService("cloudflare");
    const fetchImpl: FetchLike = async (url) => {
      assert.ok(!url.includes("summary.json"), "Must never fetch summary.json");
      if (url.endsWith("/status.json")) {
        return makeSpyResponse(
          JSON.stringify({ status: { indicator: "none", description: "All Systems Operational" } }),
          { headers: { etag: '"cf-1"' } },
        ).res;
      }
      return makeSpyResponse(
        JSON.stringify({
          incidents: [
            {
              id: "inc-yyz",
              name: "<script>alert(1)</script>Toronto YYZ routing latency",
              impact: "minor",
              status: "investigating",
              shortlink: "javascript:alert(1)",
              created_at: "2026-12-19T23:45:00Z",
              updated_at: "2026-12-19T23:55:00Z",
              components: [{ name: "YYZ - Toronto" }],
              incident_updates: [{ body: "<b>Mitigating</b> packet loss" }],
            },
            {
              id: "inc-lhr",
              name: "London maintenance",
              impact: "major",
              status: "investigating",
              shortlink: "https://www.cloudflarestatus.com/incidents/lhr-1",
              created_at: "2026-12-19T23:40:00Z",
              updated_at: "2026-12-19T23:50:00Z",
              components: [{ name: "LHR - London" }],
              incident_updates: [{ body: "Europe only" }],
            },
          ],
        }),
      ).res;
    };
    const result = await pollStatuspage(cf, { nowMs: NOW_MS, fetchImpl });
    assert.equal(result.failed, false);
    assert.equal(result.incidents_authoritative, true);
    assert.equal(result.status, "degraded"); // Upgraded by CA-impacted YYZ minor, NOT LHR major
    assert.equal(result.region_summary.YYZ, "impacted");
    assert.equal(result.region_summary.YUL, "operational");
    assert.equal(result.incidents.length, 2);
    assert.equal(result.incidents[0].title, "Toronto YYZ routing latency");
    assert.equal(result.incidents[0].summary, "Mitigating packet loss");
    assert.equal(result.incidents[0].vendor_url, cf.official_status_url);
    assert.equal(result.incidents[0].ca_impacted, true);
    assert.equal(result.incidents[1].ca_impacted, false);

    // Transient incidents_url failure preserves status.json but marks incidents_authoritative=false.
    const partialFail = await pollStatuspage(cf, {
      nowMs: NOW_MS,
      fetchImpl: async (url) => {
        if (url.endsWith("/status.json")) {
          return makeSpyResponse(
            JSON.stringify({ status: { indicator: "none", description: "All Systems Operational" } }),
          ).res;
        }
        return makeSpyResponse("upstream error", { status: 500 }).res;
      },
    });
    assert.equal(partialFail.failed, false);
    assert.equal(partialFail.status, "operational");
    assert.equal(partialFail.incidents_authoritative, false);
  });

  it("handles Square POS status.json-only (1 fetch) and 304/429 backoff cleanly", async () => {
    const square = mustService("square");
    let fetches = 0;
    const okRes = await pollStatuspage(square, {
      nowMs: NOW_MS,
      fetchImpl: async () => {
        fetches += 1;
        return makeSpyResponse(
          JSON.stringify({ status: { indicator: "none", description: "All Systems Operational" } }),
          { headers: { etag: '"sq-1"' } },
        ).res;
      },
    });
    assert.equal(fetches, 1);
    assert.equal(okRes.status, "operational");
    assert.equal(okRes.incidents_authoritative, false);

    const prevState: ServiceStateRow = {
      slug: "square",
      shard: 1,
      status: "operational",
      status_detail: "All Systems Operational",
      region_summary_json: "{}",
      etag: '"sq-1"',
      last_modified: null,
      content_sha256: "abc",
      last_checked_at_ms: NOW_MS - 120_000,
      last_changed_at_ms: NOW_MS - 120_000,
      consecutive_failures: 0,
      backoff_until_ms: 0,
    };

    const res304 = await pollStatuspage(square, {
      prevState,
      nowMs: NOW_MS,
      fetchImpl: async () => makeCancelledTracking304().res,
    });
    assert.equal(res304.not_modified, true);
    assert.equal(res304.failed, false);
    assert.equal(res304.status, "operational");
    assert.equal(res304.incidents_authoritative, false);

    const res429 = await pollStatuspage(square, {
      prevState,
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse("rate limited", { status: 429, headers: { "retry-after": "1200" } }).res,
    });
    assert.equal(res429.failed, true);
    assert.equal(res429.consecutive_failures, 1);
    assert.equal(res429.backoff_until_ms, NOW_MS + 1_200_000);
    assert.equal(res429.status, "operational"); // Not turned into an outage!
    assert.equal(res429.incidents_authoritative, false);

    // 404 with no prior state reports unknown, never outage (E10).
    const res404 = await pollStatuspage(square, {
      nowMs: NOW_MS,
      fetchImpl: async () => makeSpyResponse("not found", { status: 404 }).res,
    });
    assert.equal(res404.status, "unknown");
    assert.equal(res404.failed, true);
    assert.equal(res404.incidents_authoritative, false);
  });

  it("handles Slack and Stripe custom_json fixtures", async () => {
    const slack = mustService("slack");
    const slackRes = await pollCustomJson(slack, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse(
          JSON.stringify({
            status: "active",
            active_incidents: [
              {
                id: 9876,
                title: "<b>Message delivery delays</b>",
                type: "incident",
                status: "active",
                url: "https://slack-status.com/2026-12/abc",
                date_created: "2026-12-19T23:50:00Z",
                date_updated: "2026-12-19T23:58:00Z",
                notes: [{ body: "<p>Investigating elevated latency</p>" }],
              },
            ],
          }),
        ).res,
    });
    assert.equal(slackRes.status, "partial_outage");
    assert.equal(slackRes.incidents_authoritative, true);
    assert.equal(slackRes.incidents[0].title, "Message delivery delays");
    assert.equal(slackRes.incidents[0].summary, "Investigating elevated latency");
    assert.equal(slackRes.incidents[0].vendor_url, "https://slack-status.com/2026-12/abc");

    const stripe = mustService("stripe");
    const stripeRes = await pollCustomJson(stripe, {
      nowMs: NOW_MS,
      fetchImpl: async () =>
        makeSpyResponse(
          JSON.stringify({
            largestatus: "up",
            message: "All services are online",
            time: "2026-12-19T23:59:00Z",
            statuses: { api: "degraded", checkout: "up", webhooks: "up" },
          }),
        ).res,
    });
    assert.equal(stripeRes.status, "degraded");
    assert.equal(stripeRes.incidents_authoritative, true);
    assert.equal(stripeRes.region_summary.api, "degraded");
    assert.equal(stripeRes.incidents.length, 1);
  });

  it("handles Azure RSS and GCP Atom feeds with Canadian region filtering and CDATA stripping", async () => {
    const azure = mustService("microsoft-azure");
    const azureRss = `<?xml version="1.0" encoding="utf-8"?>
<rss version="2.0"><channel>
  <item>
    <guid>az-ca-1</guid>
    <title><![CDATA[<b>Canada Central</b> - Storage elevated error rates]]></title>
    <description><![CDATA[<script>bad()</script>Customers in Canada Central may see retries.]]></description>
    <link>https://azure.status.microsoft/en-us/status</link>
    <pubDate>Sat, 19 Dec 2026 23:40:00 GMT</pubDate>
  </item>
  <item>
    <guid>az-old</guid>
    <title>Canada East outage</title>
    <description>Old event</description>
    <link>https://azure.status.microsoft/en-us/status</link>
    <pubDate>Thu, 17 Dec 2026 00:00:00 GMT</pubDate>
  </item>
</channel></rss>`;
    const azRes = await pollRssAtom(azure, {
      nowMs: NOW_MS,
      fetchImpl: async () => makeSpyResponse(azureRss).res,
    });
    assert.equal(azRes.status, "partial_outage");
    assert.equal(azRes.incidents_authoritative, undefined);
    assert.equal(azRes.region_summary["Canada Central"], "impacted");
    assert.equal(azRes.region_summary["Canada East"], "operational");
    assert.equal(azRes.incidents.length, 1);
    assert.equal(azRes.incidents[0].summary, "Customers in Canada Central may see retries.");

    const gcp = mustService("google-cloud");
    const gcpAtom = `<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>gcp-us-1</id>
    <title>BigQuery service outage in us-east1</title>
    <link rel="alternate" href="https://status.cloud.google.com/incidents/1" />
    <updated>2026-12-19T23:45:00Z</updated>
    <summary>Impacting us-east1 only.</summary>
  </entry>
</feed>`;
    const gcpRes = await pollRssAtom(gcp, {
      nowMs: NOW_MS,
      fetchImpl: async () => makeSpyResponse(gcpAtom).res,
    });
    assert.equal(gcpRes.status, "operational");
    assert.equal(gcpRes.incidents_authoritative, undefined);
    assert.equal(gcpRes.incidents.length, 1);
    assert.equal(gcpRes.incidents[0].ca_impacted, false);
  });
});
