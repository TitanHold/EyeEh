import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const SITE_DIR = join(REPO_ROOT, "site");
const BUILDER_HTML_PATH = join(SITE_DIR, "builder", "index.html");
const BUILDER_JS_PATH = join(SITE_DIR, "assets", "js", "builder.js");
const SECTOR_JS_PATH = join(SITE_DIR, "assets", "js", "sector.js");
const EDITIONS_CSS_PATH = join(SITE_DIR, "assets", "css", "editions.css");
const SERVICES_PATH = join(REPO_ROOT, "config", "services.json");
const SECTORS_PATH = join(REPO_ROOT, "config", "sectors.json");
const REGIONS_PATH = join(REPO_ROOT, "config", "regions-ca.json");
const NETWORKS_PATH = join(REPO_ROOT, "config", "canadian-networks.json");

function extractScriptBlocks(html: string): string[] {
  const lower = html.toLowerCase();
  const blocks: string[] = [];
  let pos = 0;
  while (pos < lower.length) {
    const start = lower.indexOf("<script", pos);
    if (start === -1) break;
    const afterName = lower[start + 7];
    if (afterName !== undefined && !/[\s/>]/.test(afterName)) {
      pos = start + 7;
      continue;
    }
    const openEnd = lower.indexOf(">", start + 7);
    if (openEnd === -1) {
      blocks.push(html.slice(start));
      break;
    }
    const closeStart = lower.indexOf("</script", openEnd + 1);
    if (closeStart === -1) {
      blocks.push(html.slice(start));
      break;
    }
    const closeEnd = lower.indexOf(">", closeStart + 8);
    if (closeEnd === -1) {
      blocks.push(html.slice(start));
      break;
    }
    blocks.push(html.slice(start, closeEnd + 1));
    pos = closeEnd + 1;
  }
  return blocks;
}

function assertSingleDeferredScript(html: string, scriptFile: string, label: string): void {
  const lower = html.toLowerCase();
  assert.equal(lower.split("<script").length - 1, 1, `${label} must include exactly one <script open tag`);
  assert.equal(lower.split("</script").length - 1, 1, `${label} must include exactly one </script close tag`);
  const blocks = extractScriptBlocks(html);
  assert.equal(blocks.length, 1, `${label} must include exactly one script tag`);
  const block = blocks[0];
  const prefix = `<script src="/assets/js/${scriptFile}`;
  const suffix = '" defer></script>';
  assert.equal(block.startsWith(prefix), true, `${label} script tag must load ${scriptFile}`);
  assert.equal(block.endsWith(suffix), true, `${label} script tag must be external deferred`);
  const query = block.slice(prefix.length, block.length - suffix.length);
  assert.equal(
    query === "" || /^\?v=\d+$/.test(query),
    true,
    `${label} script tag query must be empty or ?v=<digits>`,
  );
}

function createStubDocument() {
  return {
    readyState: "loading",
    addEventListener: () => {},
    documentElement: { setAttribute: () => {}, removeAttribute: () => {} },
    createTextNode: (text: string) => ({ nodeType: 3, textContent: text }),
    createElement: (tag: string) => {
      const attrs: Record<string, string> = {};
      const children: unknown[] = [];
      return {
        tagName: tag.toUpperCase(),
        attrs,
        children,
        setAttribute: (k: string, v: string) => {
          attrs[k] = v;
        },
        appendChild: (c: unknown) => {
          children.push(c);
          return c;
        },
      };
    },
  };
}

function loadPureFromFile(absPath: string, exportKey: string): Record<string, unknown> {
  const code = readFileSync(absPath, "utf8");
  const document = createStubDocument();
  const sandbox: Record<string, unknown> = {
    URL,
    URLSearchParams,
    Date,
    Number,
    Math,
    String,
    Array,
    Object,
    Boolean,
    RegExp,
    Error,
    Intl,
    JSON,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    Uint32Array,
    DataView,
    encodeURIComponent,
    decodeURIComponent,
    parseInt,
    parseFloat,
    isFinite,
    window: {
      location: { hash: "", search: "", pathname: "/builder/", origin: "https://eyeeh.ca" },
      matchMedia: () => ({ matches: false }),
    },
    document,
    navigator: {},
  };
  (sandbox.window as Record<string, unknown>).window = sandbox.window;
  (sandbox.window as Record<string, unknown>).document = document;
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: absPath });
  const exported = sandbox[exportKey];
  assert.ok(exported && typeof exported === "object", `Expected ${exportKey} in ${absPath}`);
  return exported as Record<string, unknown>;
}

function extractCoreBlock(code: string): string {
  const startMarker = "/* === EYEEH-SHELL-CORE:START === */";
  const endMarker = "/* === EYEEH-SHELL-CORE:END === */";
  const s = code.indexOf(startMarker);
  const e = code.indexOf(endMarker);
  assert.notEqual(s, -1, "Missing EYEEH-SHELL-CORE:START marker");
  assert.notEqual(e, -1, "Missing EYEEH-SHELL-CORE:END marker");
  assert.ok(e > s, "Invalid EYEEH-SHELL-CORE marker order");
  return code.slice(s, e + endMarker.length);
}

function parseZipEntries(zipBytes: Uint8Array): Map<string, { crc: number; text: string }> {
  const view = new DataView(zipBytes.buffer, zipBytes.byteOffset, zipBytes.byteLength);
  const decoder = new TextDecoder("utf-8");
  const out = new Map<string, { crc: number; text: string }>();
  let offset = 0;
  while (offset + 4 <= zipBytes.length) {
    const sig = view.getUint32(offset, true);
    if (sig !== 0x04034b50) break;
    const method = view.getUint16(offset + 8, true);
    assert.equal(method, 0, "Expected STORE compression (0)");
    const crc = view.getUint32(offset + 14, true);
    const compSize = view.getUint32(offset + 18, true);
    const uncompSize = view.getUint32(offset + 22, true);
    assert.equal(compSize, uncompSize);
    const nameLen = view.getUint16(offset + 26, true);
    const extraLen = view.getUint16(offset + 28, true);
    const nameStart = offset + 30;
    const dataStart = nameStart + nameLen + extraLen;
    const name = decoder.decode(zipBytes.subarray(nameStart, nameStart + nameLen));
    const text = decoder.decode(zipBytes.subarray(dataStart, dataStart + compSize));
    out.set(name, { crc, text });
    offset = dataStart + compSize;
  }
  return out;
}

describe("Custom Builder Pure Engine & Studio Contracts (builder.js)", () => {
  const pure = loadPureFromFile(BUILDER_JS_PATH, "__EYEEH_BUILDER_PURE__") as {
    el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => unknown;
    safeHttpsUrl: (raw: unknown, allowedHosts?: string[]) => string | null;
    csvCell: (raw: unknown) => string;
    computeReadiness: (services: unknown[], tierBySlug: Record<string, string>) => {
      score: number | null;
      band: string;
      coveragePct: number;
      measuredCount: number;
      totalServices: number;
    };
    parseEditionHash: (hash: string) => Record<string, unknown> | null;
    buildEditionHash: (cfg: unknown) => string;
    buildWallboardHref: (cfg: unknown, forceKiosk?: boolean) => string;
    validateCustomEndpoint: (raw: unknown) => {
      ok: boolean;
      errors: string[];
      normalized: Record<string, unknown> | null;
      curlCommand: string | null;
    };
    normalizeBuilderConfig: (raw: unknown, allowed?: string[]) => Record<string, unknown>;
    buildCustomShareUrl: (cfg: unknown, origin?: string) => {
      url: string;
      hash: string;
      length: number;
      tooLong: boolean;
    };
    buildByosBundleFiles: (
      cfg: unknown,
      catalogServices: unknown[],
      networksConfig: unknown,
    ) => {
      editionSlug: string;
      shardStats: { counts: number[]; fetches: number[] };
      serviceCount: number;
      wafExpr: string;
      wafTooLong: boolean;
      files: Record<string, string>;
    };
    crc32: (bytes: Uint8Array) => number;
    buildStoreZip: (filesMap: Record<string, string>) => Uint8Array;
  };

  it("enforces Zero-XSS markup, 1-script rule, zero <form> elements, and full EN/FR i18n parity on builder", () => {
    const html = readFileSync(BUILDER_HTML_PATH, "utf8");
    const js = readFileSync(BUILDER_JS_PATH, "utf8");

    assert.equal(html.includes("\uFEFF"), false);
    assert.equal(html.includes("\r"), false);
    assert.equal(js.includes("\uFEFF"), false);
    assert.equal(js.includes("\r"), false);

    // Zero <form> navigation submissions (CSP form-action 'none')
    assert.equal(/<form\b/i.test(html), false);
    assert.equal(/\sstyle\s*=/i.test(html), false);
    assert.equal(/\son[a-z]+\s*=/i.test(html), false);
    assert.equal(/\.style\./.test(js), false);

    assertSingleDeferredScript(html, "builder.js", "builder/index.html");

    // Verify EN and FR dictionaries cover every static data-i18n / data-i18n-aria key in builder HTML
    const i18nMatch = js.match(/var I18N = (\{[\s\S]*?\n  \});/);
    assert.ok(i18nMatch, "Expected I18N object in builder.js");
    const dict = vm.runInNewContext(`(${i18nMatch[1]})`) as {
      en: Record<string, string>;
      fr: Record<string, string>;
    };
    assert.deepEqual(Object.keys(dict.en).sort(), Object.keys(dict.fr).sort());

    const htmlKeys = new Set<string>();
    for (const m of html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)) {
      htmlKeys.add(m[1]);
    }
    for (const key of htmlKeys) {
      assert.ok(Object.prototype.hasOwnProperty.call(dict.en, key), `Missing EN key ${key}`);
      assert.ok(Object.prototype.hasOwnProperty.call(dict.fr, key), `Missing FR key ${key}`);
    }

    // Hardens el() against forbidden tags, events, style, and unsafe URLs
    assert.throws(() => pure.el("script", null, "x"));
    assert.throws(() => pure.el("div", { style: "color:red" }, "x"));
    assert.throws(() => pure.el("button", { onclick: "x()" }, "x"));
    assert.throws(() => pure.el("a", { href: "javascript:alert(1)" }, "x"));
    assert.equal(pure.csvCell("=SUM(A1)"), `"'=SUM(A1)"`);
  });

  it("computes unified sector readiness with coverage <60% insufficient_data and critical outage gates", () => {
    const tierMap = {
      interac: "critical",
      moneris: "critical",
      aws: "high",
      slack: "supporting",
    };

    // 100% operational -> 100 ready
    const fullOk = pure.computeReadiness(
      [
        { slug: "interac", status: "operational" },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(fullOk.score, 100);
    assert.equal(fullOk.band, "ready");
    assert.equal(fullOk.coveragePct, 100);

    // < 60% coverage -> insufficient_data (never false green)
    const sparse = pure.computeReadiness(
      [
        { slug: "interac", status: "unknown" },
        { slug: "moneris", status: "unknown" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(sparse.band, "insufficient_data");
    assert.ok(sparse.coveragePct < 60);

    // Critical major_outage caps score <= 49 and forces impaired even if others are green
    const critMajor = pure.computeReadiness(
      [
        { slug: "interac", status: "major_outage" },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(critMajor.band, "impaired");
    assert.ok((critMajor.score ?? 100) <= 49);

    // Critical partial_outage caps band at at_risk and score <= 89
    const critPartial = pure.computeReadiness(
      [
        { slug: "interac", status: "partial_outage" },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(critPartial.band, "at_risk");
    assert.ok((critPartial.score ?? 100) <= 89);

    // Held probe phase excluded from coverage
    const heldCheck = pure.computeReadiness(
      [
        { slug: "interac", status: "major_outage", assessment: { probe: { phase: "held" } } },
        { slug: "moneris", status: "operational" },
        { slug: "aws", status: "operational" },
        { slug: "slack", status: "operational" },
      ],
      tierMap,
    );
    assert.equal(heldCheck.measuredCount, 3);
    assert.equal(heldCheck.band, "ready");
  });

  it("sanitizes #custom= hashes against XSS/prototype pollution, clamps E9 refresh >= 60s, and strips custom endpoints", () => {
    const rawHash =
      "#custom=v=1&base=financial-services&t=%3Cscript%3EBank%20Ops&sla=105&lat=50&c=__proto__,interac,moneris&h=aws&s=slack&prov=ON,ZZ,QC&asn=577,-1,812&ref=5&noc=1&kiosk=1";
    const parsed = pure.parseEditionHash(rawHash) as {
      base: string;
      title: string;
      slaTargetPct: number;
      latencyBudgetMs: number;
      serviceTiers: { critical: string[]; high: string[]; supporting: string[] };
      provinces: string[];
      asns: number[];
      display: { refreshSec: number; noc: boolean; kiosk: boolean };
    };
    assert.ok(parsed);
    assert.equal(parsed.base, "financial-services");
    assert.equal(parsed.title.includes("<"), false);
    assert.equal(parsed.slaTargetPct, 99.9);
    assert.equal(parsed.latencyBudgetMs, 100);
    assert.deepEqual([...parsed.serviceTiers.critical], ["interac", "moneris"]);
    assert.deepEqual([...parsed.provinces], ["ON", "QC"]);
    assert.deepEqual([...parsed.asns], [577, 812]);
    assert.equal(parsed.display.refreshSec, 60);

    // Share URL strictly excludes custom endpoints (phishing guard)
    const cfg = pure.normalizeBuilderConfig(
      {
        title: "Bank Ops",
        base: "financial-services",
        serviceTiers: { critical: ["interac"], high: ["aws"], supporting: [] },
        provinces: ["ON", "QC"],
        customEndpoints: [
          {
            slug: "secret-internal",
            display_name: "Secret Portal",
            probe_endpoint: "https://internal.bank.example.ca/health",
            tier: "critical",
          },
        ],
      },
      ["interac", "aws"],
    );
    const share = pure.buildCustomShareUrl(cfg, "https://eyeeh.ca");
    assert.equal(share.tooLong, false);
    assert.equal(share.url.includes("internal.bank.example.ca"), false);
    assert.equal(share.url.includes("secret-internal"), false);

    // Roundtrip buildWallboardHref -> eyeeh.js parseWallboardHash
    const eyeehPure = loadPureFromFile(
      join(SITE_DIR, "assets", "js", "eyeeh.js"),
      "__EYEEH_PURE__",
    ) as {
      parseWallboardHash: (hash: string) => {
        active: boolean;
        config: { scope: string; slugs: string[]; refreshSec: number };
      };
    };
    const wbHref = pure.buildWallboardHref(cfg, true);
    const wbParsed = eyeehPure.parseWallboardHash(wbHref.slice(1));
    assert.equal(wbParsed.active, true);
    assert.equal(wbParsed.config.scope, "custom");
    assert.deepEqual([...wbParsed.config.slugs], ["interac", "aws"]);
    assert.ok(wbParsed.config.refreshSec >= 60);
  });

  it("enforces E6/E10/E11/E12 custom endpoint validation and emits safe curl test snippets", () => {
    const invalidCases: Array<[string, Record<string, unknown>]> = [
      ["http", { label: "API", probe_endpoint: "http://api.example.ca/health" }],
      ["port8443", { label: "API", probe_endpoint: "https://api.example.ca:8443/health" }],
      ["creds", { label: "API", probe_endpoint: "https://u:p@api.example.ca/health" }],
      ["ipv4", { label: "API", probe_endpoint: "https://127.0.0.1/health" }],
      ["ipv6", { label: "API", probe_endpoint: "https://[::1]/health" }],
      ["local", { label: "API", probe_endpoint: "https://svc.local/health" }],
      ["secret-token", { label: "API", probe_endpoint: "https://api.example.ca/health?token=abc" }],
      ["secret-key", { label: "API", probe_endpoint: "https://api.example.ca/health?api_key=abc" }],
      ["status-host", { label: "API", probe_endpoint: "https://status.example.ca/api/v2/status.json" }],
      ["statuspage", { label: "API", probe_endpoint: "https://acme.statuspage.io/api/v2/status.json" }],
      ["bare-www", { label: "API", probe_endpoint: "https://www.example.ca/" }],
      ["same-official", { label: "API", probe_endpoint: "https://api.example.ca/health", official_status_url: "https://api.example.ca/health" }],
      ["naked-403", { label: "API", probe_endpoint: "https://api.example.ca/health", expect_status: "403" }],
      ["head-body", { label: "API", probe_type: "http_head", method: "HEAD", probe_endpoint: "https://api.example.ca/health", expect_body_contains: "ok" }],
      ["e12-en", { label: "Eng" + "ineering API", probe_endpoint: "https://api.example.ca/health" }],
      ["e12-fr", { label: "G\u00e9nie ing" + "\u00e9nierie", probe_endpoint: "https://api.example.ca/health" }],
    ];

    for (const [name, payload] of invalidCases) {
      const res = pure.validateCustomEndpoint(payload);
      assert.equal(res.ok, false, `Expected failure for ${name}`);
      assert.ok(res.errors.length > 0);
    }

    const validAuth = pure.validateCustomEndpoint({
      label: "Acme Auth Gateway",
      probe_type: "api_auth_gateway",
      probe_endpoint: "https://auth.acme.example.ca/v1/session?api-version=2026-01-01",
      expect_status: "401",
      expect_content_type: "application/json",
    });
    assert.equal(validAuth.ok, true);
    assert.ok(validAuth.normalized);
    assert.equal(validAuth.normalized.official_status_url, "https://auth.acme.example.ca/");
    assert.ok(validAuth.curlCommand?.startsWith("curl --proto '=https'"));
  });

  it("builds balanced BYOS bundle files and valid STORE PKZIP archives", () => {
    const servicesCfg = JSON.parse(readFileSync(SERVICES_PATH, "utf8")) as { services: unknown[] };
    const networksCfg = JSON.parse(readFileSync(NETWORKS_PATH, "utf8")) as { networks: unknown[] };

    const cfg = pure.normalizeBuilderConfig({
      title: "Toronto Banking Ops",
      base: "financial-services",
      slaTargetPct: 99.95,
      latencyBudgetMs: 1500,
      siteOrigin: "https://status.bank.example.ca",
      dataOrigin: "https://data.bank.example.ca",
      serviceTiers: {
        critical: ["interac", "moneris", "cloudflare"],
        high: ["aws", "microsoft-365"],
        supporting: ["slack"],
      },
      provinces: ["ON", "QC"],
      asns: [577, 812],
      customEndpoints: [
        {
          slug: "bank-fx-api",
          label: "=CMD|Bank FX API",
          probe_endpoint: "https://fx.bank.example.ca/v1/rates",
          expect_status: [200],
          tier: "critical",
        },
      ],
    });

    const bundle = pure.buildByosBundleFiles(cfg, servicesCfg.services, networksCfg);
    assert.equal(bundle.serviceCount, 7);
    assert.equal(bundle.wafTooLong, false);
    assert.ok(bundle.wafExpr.includes('http.host eq "data.bank.example.ca"'));
    assert.ok(bundle.files["wrangler.jsonc"].includes('"<D1_DATABASE_ID>"'));
    assert.ok(bundle.files["wrangler.jsonc"].includes('"workers_dev": false'));
    assert.ok(bundle.files["cloudflare.config.ts"].includes("workersDev: false"));
    assert.ok(bundle.files["exports/services.csv"].includes(`"'=CMD|Bank FX API"`));
    assert.ok(bundle.files["README-DEPLOY.md"].includes("\\$0/month"));
    assert.equal(/s-maxage/i.test(bundle.files["site/_headers"]), false);

    const zipBytes = pure.buildStoreZip(bundle.files);
    const parsedZip = parseZipEntries(zipBytes);
    assert.equal(parsedZip.size, Object.keys(bundle.files).length);
    for (const [name, content] of Object.entries(bundle.files)) {
      const entry = parsedZip.get(name);
      assert.ok(entry, `Missing ${name} in generated ZIP`);
      assert.equal(entry.text, content);
      assert.equal(entry.crc, pure.crc32(new TextEncoder().encode(content)));
    }
  });
});

describe("Sector Editions & EYEEH-SHELL-CORE Parity (sector.js)", () => {
  it("enforces byte-identical EYEEH-SHELL-CORE between sector.js and builder.js plus storage roundtrip", () => {
    assert.equal(existsSync(SECTOR_JS_PATH), true);
    assert.equal(existsSync(EDITIONS_CSS_PATH), true);

    const sectorCode = readFileSync(SECTOR_JS_PATH, "utf8");
    const builderCode = readFileSync(BUILDER_JS_PATH, "utf8");
    assert.equal(
      extractCoreBlock(sectorCode),
      extractCoreBlock(builderCode),
      "EYEEH-SHELL-CORE drifted between sector.js and builder.js",
    );

    const sectorsCfg = JSON.parse(readFileSync(SECTORS_PATH, "utf8")) as { sectors: Array<{ slug: string }> };
    const regionsCfg = JSON.parse(readFileSync(REGIONS_PATH, "utf8")) as { regions: Array<{ code: string }> };
    assert.equal(sectorsCfg.sectors.length, 10);
    assert.equal(regionsCfg.regions.length, 13);

    const builderPure = loadPureFromFile(BUILDER_JS_PATH, "__EYEEH_BUILDER_PURE__") as {
      normalizeBuilderConfig: (raw: unknown) => Record<string, unknown>;
      toStorageEditionRecord: (cfg: unknown) => Record<string, unknown>;
    };
    const rec = builderPure.toStorageEditionRecord(
      builderPure.normalizeBuilderConfig({
        title: "Saved Bank Ops",
        base: "financial-services",
        serviceTiers: { critical: ["interac"], high: ["aws"], supporting: [] },
        customEndpoints: [
          {
            slug: "fx-api",
            label: "FX API",
            probe_endpoint: "https://fx.bank.example.ca/v1/rates",
            tier: "critical",
          },
        ],
      }),
    );
    assert.equal(Array.isArray(rec.custom_endpoints), true);
    assert.equal((rec.custom_endpoints as Array<{ kind: string }>)[0].kind, "probe_candidate");
  });

  it("validates __EYEEH_SECTOR_PURE__ readiness, confidence mapping, 13-region no_data rule, and #custom= security", () => {
    const sectorPure = loadPureFromFile(SECTOR_JS_PATH, "__EYEEH_SECTOR_PURE__") as {
      CARTOGRAM_ORDER: string[];
      computeSectorReadiness: (sector: unknown, services: unknown[]) => {
        score: number | null;
        band: string;
        coveragePct: number;
      };
      mapServiceConfidence: (svc: unknown, netSnap?: unknown, nowMs?: number) => {
        level: string;
        derived: boolean;
        independent: number;
      };
      parseCustomHash: (rawHash: string, catalog?: string[]) => {
        active: boolean;
        strippedUnsafeParams: boolean;
        ignoredSlugs: string[];
        config: {
          title: string;
          refreshSec: number;
          service_tiers: { critical: string[]; high: string[]; supporting: string[] };
        };
      };
      computeAllRegionsHealth: (
        regions: unknown[],
        netSnap: unknown,
        statusSnap: unknown,
        ctx?: unknown,
      ) => Array<{ code: string; state: string; measured: number }>;
      buildSectorCsv: (sectorName: string, rows: unknown[], lang?: string) => string;
    };

    const regionsCfg = JSON.parse(readFileSync(REGIONS_PATH, "utf8")) as { regions: unknown[] };

    // 13-region cartogram ordering & measured === 0 -> no_data rule (never false green)
    const emptyRegions = sectorPure.computeAllRegionsHealth(regionsCfg.regions, null, null);
    assert.equal(emptyRegions.length, 13);
    assert.deepEqual(
      Array.from(emptyRegions, (r) => r.code),
      [...sectorPure.CARTOGRAM_ORDER],
    );
    for (const reg of emptyRegions) {
      assert.equal(reg.measured, 0);
      assert.equal(reg.state, "no_data");
    }

    // Confidence mapper handles backend signals + browser fallback + disagreement
    const confBackend = sectorPure.mapServiceConfidence({
      slug: "interac",
      status: "operational",
      assessment: {
        confidence: {
          level: "high",
          score: 92,
          independent: 2,
          of: 3,
          signals: [
            { family: "probe", state: "ok", agrees: true, age_s: 30 },
            { family: "dns", state: "ok", agrees: true, age_s: 60 },
          ],
        },
      },
    });
    assert.equal(confBackend.level, "confirmed");
    assert.equal(confBackend.derived, false);

    const confDisagree = sectorPure.mapServiceConfidence({
      slug: "aws",
      status: "operational",
      last_checked_at: new Date().toISOString(),
      active_incidents: [{ id: "inc-1" }],
    });
    assert.equal(confDisagree.level, "conflicting");
    assert.equal(confDisagree.derived, true);

    // #custom= strips unknown/unsafe params & unknown slugs
    const customParsed = sectorPure.parseCustomHash(
      "#custom=v=1&t=Test&c=interac,unknown-slug&url=https://evil.example/&ref=1",
      ["interac", "aws"],
    );
    assert.equal(customParsed.active, true);
    assert.equal(customParsed.strippedUnsafeParams, true);
    assert.deepEqual([...customParsed.ignoredSlugs], ["unknown-slug"]);
    assert.deepEqual([...customParsed.config.service_tiers.critical], ["interac"]);
    assert.equal(customParsed.config.refreshSec, 60);

    // CSV formula neutralization
    const csv = sectorPure.buildSectorCsv("financial-services", [
      {
        slug: "x",
        display_name: "@CMD|calc",
        tier: "critical",
        status: "operational",
        latency_ms: 42,
        uptime_24h_pct: 99.9,
      },
    ]);
    assert.equal(csv.includes(`"'@CMD|calc"`), true);

    // Generated custom edition carries noindex & strictly 1 script tag
    const customHtml = readFileSync(join(SITE_DIR, "sectors", "custom", "index.html"), "utf8");
    assert.equal(customHtml.includes('<meta name="robots" content="noindex">'), true);
    assertSingleDeferredScript(customHtml, "sector.js", "sectors/custom/index.html");
  });
});

