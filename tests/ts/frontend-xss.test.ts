import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type StatusMeta = {
  key: string;
  label: string;
  glyph: string;
  rank: number;
  pillClass: string;
  barClass: string;
};

type PureApi = {
  DATA_ORIGIN: string;
  DEFAULT_DATA_URL: string;
  STALE_THRESHOLD_MS: number;
  CATEGORY_ORDER: string[];
  safeHttpsUrl: (raw: unknown, allowedHosts?: string[]) => string | null;
  resolveDataUrl: (search: string, origin: string) => string;
  el: (
    tag: string,
    attrs?: Record<string, unknown> | null,
    children?: unknown,
  ) => MockNode;
  deriveStatusMeta: (status: unknown) => StatusMeta;
  formatAge: (ms: number) => string;
  computeStale: (
    generatedAtIso: unknown,
    nowMs?: number,
  ) => { stale: boolean; ageMs: number | null; ageLabel: string };
  computeNextBackoffMs: (consecutiveErrors: number) => number;
  parseFilterHash: (hash: string) => {
    category: string;
    status: string;
    caOnly: boolean;
    query: string;
  };
  buildFilterHash: (state: {
    category: string;
    status: string;
    caOnly: boolean;
    query: string;
  }) => string;
  buildBadgeSnippets: (
    slug: string,
    displayName: string,
  ) => { slug: string; badgeUrl: string; markdown: string; html: string };
  normalizeBarStatus: (entry: unknown) => string;
  normalizeIncident: (
    raw: unknown,
    svc?: {
      slug: string;
      display_name: string;
      official_status_url: string;
      allowed_hosts?: string[];
    } | null,
  ) => {
    id: string;
    serviceSlug: string;
    serviceName: string;
    title: string;
    vendorUrl: string | null;
    caImpacted: boolean;
    resolvedAt: unknown;
  } | null;
  deriveCaIncidentCount: (
    payload: { ca_impacted_count?: number; summary?: { ca_impacted_incidents?: number } },
    incidents: Array<{ caImpacted: boolean; resolvedAt: unknown }>,
    fallbackMode: boolean,
  ) => number;
};

type MockNode = {
  tagName?: string;
  nodeType: number;
  attrs: Record<string, string>;
  children: MockNode[];
  textContent?: string;
  setAttribute: (k: string, v: string) => void;
  appendChild: (c: MockNode) => MockNode;
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const SITE_DIR = join(REPO_ROOT, "site");
const JS_PATH = join(SITE_DIR, "assets", "js", "eyeeh.js");
const CSS_PATH = join(SITE_DIR, "assets", "css", "eyeeh.css");
const INDEX_PATH = join(SITE_DIR, "index.html");
const NOT_FOUND_PATH = join(SITE_DIR, "404.html");
const HEADERS_PATH = join(SITE_DIR, "_headers");
const FALLBACK_PATH = join(SITE_DIR, "assets", "data", "catalog-fallback.json");
const SERVICES_PATH = join(REPO_ROOT, "config", "services.json");
const SITEMAP_PATH = join(SITE_DIR, "sitemap.xml");

function createMockDocument() {
  return {
    createElement(tag: string): MockNode {
      return {
        tagName: tag.toUpperCase(),
        nodeType: 1,
        attrs: {},
        children: [],
        setAttribute(k: string, v: string) {
          this.attrs[k] = v;
        },
        appendChild(c: MockNode) {
          this.children.push(c);
          return c;
        },
      };
    },
    createTextNode(text: string): MockNode {
      return {
        nodeType: 3,
        attrs: {},
        children: [],
        textContent: text,
        setAttribute() {
          throw new Error("Text node has no attributes");
        },
        appendChild() {
          throw new Error("Text node cannot append children");
        },
      };
    },
  };
}

function loadPureApi(withMockDoc = false): PureApi {
  const code = readFileSync(JS_PATH, "utf8");
  const sandbox: Record<string, unknown> = {
    URL,
    URLSearchParams,
    Date,
    Number,
    Math,
    String,
    Array,
    Object,
  };
  sandbox.globalThis = sandbox;
  if (withMockDoc) {
    sandbox.document = createMockDocument();
  }
  vm.runInNewContext(code, sandbox, { filename: "eyeeh.js" });
  const api = sandbox.__EYEEH_PURE__ as PureApi | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_PURE__ to be exposed");
  return api;
}

function walkFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      out.push(...walkFiles(full));
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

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
  assert.equal(block.startsWith(prefix), true, `${label} script tag must be exact external deferred ${scriptFile}`);
  assert.equal(block.endsWith(suffix), true, `${label} script tag must be exact external deferred ${scriptFile}`);
  const query = block.slice(prefix.length, block.length - suffix.length);
  assert.equal(
    query === "" || /^\?v=\d+$/.test(query),
    true,
    `${label} script tag query must be empty or ?v=<digits>`,
  );
}

describe("EyeEh pure-static frontend security & invariants", () => {
  it("contains zero Worker shims, zero BOM/CRLF, zero forbidden sinks, and exact script tags", () => {
    assert.equal(existsSync(join(SITE_DIR, "_worker.js")), false);
    assert.equal(existsSync(join(SITE_DIR, "functions")), false);

    const forbiddenSinks = [
      "inner" + "HTML",
      "outer" + "HTML",
      "insertAdjacent" + "HTML",
      "document." + "write",
      "ev" + "al(",
      "new " + "Function",
    ];
    const forbiddenTitle = new RegExp(
      "\\b(?:" + "eng" + "ineer\\w*|ing" + "[e\\u00e9]nieur\\w*|ing" + "[e\\u00e9]nierie\\w*)",
      "i",
    );
    const forbiddenPhone = "416" + "-" + "276" + "-" + "2021";
    const uuidRe = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i;
    const hex32Re = /\b[0-9a-f]{32}\b/i;

    for (const filePath of walkFiles(SITE_DIR)) {
      const raw = readFileSync(filePath);
      assert.equal(raw[0] === 0xef && raw[1] === 0xbb && raw[2] === 0xbf, false, `BOM in ${filePath}`);
      assert.equal(raw.includes(0x0d), false, `CR found in ${filePath}`);
      const text = raw.toString("utf8");
      assert.equal(forbiddenTitle.test(text), false, `Protected title in ${filePath}`);
      assert.equal(text.includes(forbiddenPhone), false, `Forbidden phone in ${filePath}`);
      assert.equal(uuidRe.test(text), false, `Raw UUID in ${filePath}`);
      assert.equal(hex32Re.test(text), false, `Raw 32-hex ID in ${filePath}`);

      if (filePath.endsWith(".html") || filePath.endsWith(".js")) {
        for (const sink of forbiddenSinks) {
          assert.equal(text.includes(sink), false, `Forbidden sink ${sink} in ${filePath}`);
        }
      }
      if (filePath.endsWith(".html")) {
        assert.equal(/\sstyle\s*=/i.test(text), false, `Inline style attribute in ${filePath}`);
        assert.equal(/\son[a-z]+\s*=/i.test(text), false, `Inline event handler in ${filePath}`);
      }
    }

    const indexHtml = readFileSync(INDEX_PATH, "utf8");
    assertSingleDeferredScript(indexHtml, "eyeeh.js", "index.html");

    const builderHtml = readFileSync(join(SITE_DIR, "builder", "index.html"), "utf8");
    assertSingleDeferredScript(builderHtml, "builder.js", "builder/index.html");

    for (const filePath of walkFiles(join(SITE_DIR, "sectors"))) {
      if (!filePath.endsWith(".html")) continue;
      const html = readFileSync(filePath, "utf8");
      assertSingleDeferredScript(html, "sector.js", filePath);
    }

    for (const filePath of walkFiles(join(SITE_DIR, "knowledge"))) {
      if (!filePath.endsWith(".html")) continue;
      const html = readFileSync(filePath, "utf8");
      assertSingleDeferredScript(html, "knowledge.js", filePath);
    }

    const reportHtml = readFileSync(join(SITE_DIR, "breaches", "report", "index.html"), "utf8");
    assertSingleDeferredScript(reportHtml, "breach-report.js", "breaches/report/index.html");

    const notFoundHtml = readFileSync(NOT_FOUND_PATH, "utf8");
    assert.equal(/<script\b/i.test(notFoundHtml), false, "404.html must contain zero script tags");
    const regionUnavailableHtml = readFileSync(join(SITE_DIR, "region-unavailable", "index.html"), "utf8");
    assert.equal(/<script\b/i.test(regionUnavailableHtml), false, "region-unavailable/index.html must contain zero script tags");

    const sitemapXml = readFileSync(SITEMAP_PATH, "utf8");
    const locMatches = [...sitemapXml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
    assert.deepEqual(locMatches, [
      "https://eyeeh.ca/",
      "https://eyeeh.ca/sectors/",
      "https://eyeeh.ca/sectors/financial-services/",
      "https://eyeeh.ca/sectors/healthcare/",
      "https://eyeeh.ca/sectors/retail-hospitality/",
      "https://eyeeh.ca/sectors/public-sector/",
      "https://eyeeh.ca/sectors/logistics-supply-chain/",
      "https://eyeeh.ca/sectors/professional-services/",
      "https://eyeeh.ca/sectors/telecom-msp/",
      "https://eyeeh.ca/sectors/education-research/",
      "https://eyeeh.ca/sectors/energy-utilities/",
      "https://eyeeh.ca/sectors/saas-digital-commerce/",
      "https://eyeeh.ca/network/",
      "https://eyeeh.ca/breaches/",
      "https://eyeeh.ca/breaches/report/",
      "https://eyeeh.ca/knowledge/",
      "https://eyeeh.ca/knowledge/registries/",
      "https://eyeeh.ca/knowledge/funding/",
      "https://eyeeh.ca/knowledge/medical-it/",
      "https://eyeeh.ca/knowledge/financial-services/",
      "https://eyeeh.ca/knowledge/public-sector/",
      "https://eyeeh.ca/knowledge/legal-accounting/",
      "https://eyeeh.ca/knowledge/energy-utilities/",
      "https://eyeeh.ca/knowledge/telecom-msp/",
      "https://eyeeh.ca/knowledge/education-research/",
      "https://eyeeh.ca/intelligence/",
      "https://eyeeh.ca/builder/",
    ]);
    const locPaths = new Set(
      locMatches.map((loc) => {
        const parsed = new URL(loc);
        assert.equal(parsed.origin, "https://eyeeh.ca");
        return parsed.pathname;
      }),
    );
    assert.equal(locPaths.has("/sectors/custom/"), false);
    assert.equal(locPaths.has("/region-unavailable/"), false);
  });

  it("enforces Modern Web Guidance native dialog, dark mode, and strict CSP headers", () => {
    const indexHtml = readFileSync(INDEX_PATH, "utf8");
    const notFoundHtml = readFileSync(NOT_FOUND_PATH, "utf8");
    const css = readFileSync(CSS_PATH, "utf8");
    const headers = readFileSync(HEADERS_PATH, "utf8");

    assert.ok(indexHtml.includes('<meta name="color-scheme" content="light dark">'));
    assert.ok(notFoundHtml.includes('<meta name="color-scheme" content="light dark">'));
    assert.equal(/role\s*=\s*"dialog"/i.test(indexHtml), false, "No role=dialog on native <dialog>");
    assert.equal(/aria-modal/i.test(indexHtml), false, "No aria-modal on native <dialog>");

    const dialogs = [...indexHtml.matchAll(/<dialog\b[^>]*>[\s\S]*?<\/dialog>/gi)];
    assert.equal(dialogs.length, 2, "Expected incident-dialog and embed-dialog");
    for (const [markup] of dialogs) {
      assert.ok(markup.includes('closedby="any"'), "Dialog must set closedby=any");
      assert.ok(markup.includes("aria-labelledby="), "Dialog must have aria-labelledby");
      assert.ok(markup.includes('<form method="dialog">'), "Dialog must include form method=dialog close");
    }

    assert.match(css, /dialog:modal\s*\{[^}]*overscroll-behavior:\s*contain/s);
    assert.match(css, /dialog::backdrop\s*\{[^}]*overflow:\s*hidden[^}]*overscroll-behavior:\s*contain/s);
    assert.ok(css.includes("color-scheme: light dark"));
    assert.ok(css.includes("prefers-color-scheme: dark"));
    assert.ok(css.includes('html[data-theme="dark"]'));
    assert.ok(css.includes('html[data-theme="light"]'));
    assert.ok(css.includes("--st-degraded-bg: #eab308"));
    assert.ok(css.includes("--st-degraded-fg: #0f172a"));
    assert.ok(css.includes("prefers-reduced-motion: reduce"));

    for (const directive of [
      "default-src 'self'",
      "script-src 'self' https://static.cloudflareinsights.com",
      "script-src-attr 'none'",
      "style-src 'self'",
      "img-src 'self' https://data.eyeeh.ca",
      "connect-src 'self' https://data.eyeeh.ca https://intake.eyeeh.ca https://cloudflareinsights.com",
      "object-src 'none'",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "form-action 'none'",
    ]) {
      assert.ok(headers.includes(directive), `Missing CSP directive: ${directive}`);
    }
    for (const routeRule of ["/breaches/*", "/sectors/", "/sectors/*", "/knowledge/", "/knowledge/*", "/builder/", "/builder/index.html"]) {
      assert.ok(headers.includes(routeRule), `Missing _headers route rule: ${routeRule}`);
    }
    assert.equal(headers.includes("'unsafe-inline'"), false, "CSP must not allow 'unsafe-inline'");
  });

  it("validates safeHttpsUrl against adversarial inputs", () => {
    const api = loadPureApi(false);

    assert.equal(
      api.safeHttpsUrl("https://status.example.com/incidents/1"),
      "https://status.example.com/incidents/1",
    );
    assert.equal(
      api.safeHttpsUrl("https://STATUS.Example.COM:443/ok", ["status.example.com"]),
      "https://status.example.com/ok",
    );

    const rejected: Array<[unknown, string[] | undefined]> = [
      ["javascript:alert(1)", undefined],
      ["JAVASCRIPT:alert(1)", undefined],
      ["data:text/html,<b>x</b>", undefined],
      ["vbscript:msgbox(1)", undefined],
      ["http://status.example.com/", undefined],
      ["ftp://status.example.com/", undefined],
      ["//status.example.com/x", undefined],
      ["https://user:pass@status.example.com/", undefined],
      ["https://user@status.example.com/", undefined],
      ["https://:pass@status.example.com/", undefined],
      ["https://status.example.com:8443/", undefined],
      ["https://status.example.com:80/", undefined],
      ["https://evil.example/x", ["status.example.com"]],
      ["https://status.example.com.evil.example/x", ["status.example.com"]],
      ["https://sub.status.example.com/x", ["status.example.com"]],
      ["https://status.example.com/", []],
      ["https://127.0.0.1/", undefined],
      ["https://10.0.0.1/", undefined],
      ["https://172.16.0.1/", undefined],
      ["https://192.168.1.1/", undefined],
      ["https://169.254.169.254/latest/meta-data", undefined],
      ["https://2130706433/", undefined],
      ["https://0x7f000001/", undefined],
      ["https://[::1]/", undefined],
      ["https://[fc00::1]/", undefined],
      ["https://[fe80::1]/", undefined],
      ["https://localhost/", undefined],
      ["https://printer.local/", undefined],
      ["https://status.example.com./", undefined],
      ["https://status.example.com/a\\b", undefined],
      ["https://status.example.com/\nfoo", undefined],
      ["", undefined],
      [null, undefined],
    ];

    for (const [input, allow] of rejected) {
      assert.equal(
        api.safeHttpsUrl(input, allow),
        null,
        `Expected safeHttpsUrl to reject ${String(input)}`,
      );
    }
  });

  it("restricts ?data= override strictly to safe same-origin relative paths", () => {
    const api = loadPureApi(false);
    const origin = "https://eyeeh.ca";

    assert.equal(api.resolveDataUrl("?data=/fixtures/status.json", origin), "/fixtures/status.json");
    assert.equal(api.resolveDataUrl("?data=/v1/status.json?v=1", origin), "/v1/status.json?v=1");
    assert.equal(api.resolveDataUrl("", origin), api.DEFAULT_DATA_URL);
    assert.equal(api.resolveDataUrl("?data=https://evil.example/s.json", origin), api.DEFAULT_DATA_URL);
    assert.equal(api.resolveDataUrl("?data=//evil.example/s.json", origin), api.DEFAULT_DATA_URL);
    assert.equal(api.resolveDataUrl("?data=/../secret.json", origin), api.DEFAULT_DATA_URL);
    assert.equal(api.resolveDataUrl("?data=/\\evil.json", origin), api.DEFAULT_DATA_URL);
    assert.equal(api.resolveDataUrl("?data=/" + "a".repeat(260), origin), api.DEFAULT_DATA_URL);
  });

  it("hardens el() against unsafe tags, attributes, and URLs", () => {
    const api = loadPureApi(true);

    const anchor = api.el("a", { href: "#main-content", class: "skip-link" }, "Skip <b>raw</b>");
    assert.equal(anchor.tagName, "A");
    assert.equal(anchor.attrs.href, "#main-content");
    assert.equal(anchor.children.length, 1);
    assert.equal(anchor.children[0].nodeType, 3);
    assert.equal(anchor.children[0].textContent, "Skip <b>raw</b>");

    const ext = api.el("a", {
      href: "https://status.cloudflare.com/",
      rel: "noopener noreferrer",
    });
    assert.equal(ext.attrs.href, "https://status.cloudflare.com/");

    const img = api.el("img", {
      src: "https://data.eyeeh.ca/badges/cloudflare.svg",
      alt: "Cloudflare status",
    });
    assert.equal(img.attrs.src, "https://data.eyeeh.ca/badges/cloudflare.svg");

    assert.throws(() => api.el("div", { onclick: "alert(1)" }));
    assert.throws(() => api.el("div", { ONERROR: "alert(1)" }));
    assert.throws(() => api.el("div", { style: "color:red" }));
    assert.throws(() => api.el("div", { srcdoc: "<p>x</p>" }));
    assert.throws(() => api.el("button", { formaction: "https://evil.example" }));
    assert.throws(() => api.el("script", null, "alert(1)"));
    assert.throws(() => api.el("style", null, "body{}"));
    assert.throws(() => api.el("iframe", { src: "https://example.com/" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }));
    assert.throws(() => api.el("a", { href: "http://example.com/" }));
    assert.throws(() => api.el("a", { href: "//evil.example/" }));
    assert.throws(() => api.el("img", { src: "data:image/svg+xml,<svg/>" }));
    assert.throws(() => api.el("img", { src: "#not-allowed-for-src" }));
  });

  it("derives exact 7-state metadata, staleness, backoff, filter hash, and badge snippets", () => {
    const api = loadPureApi(false);

    assert.deepEqual(
      [
        "operational",
        "degraded",
        "partial_outage",
        "major_outage",
        "maintenance",
        "unknown",
        "link_only",
      ].map((s) => api.deriveStatusMeta(s).label),
      [
        "Operational",
        "Degraded",
        "Partial Outage",
        "Major Outage",
        "Maintenance",
        "Unknown",
        "See vendor",
      ],
    );
    assert.equal(api.deriveStatusMeta("unexpected").key, "unknown");

    const baseNow = Date.parse("2026-12-20T00:00:00.000Z");
    assert.equal(api.computeStale("2026-12-19T23:45:01.000Z", baseNow).stale, false);
    assert.equal(api.computeStale("2026-12-19T23:45:00.000Z", baseNow).stale, false);
    assert.equal(api.computeStale("2026-12-19T23:44:59.000Z", baseNow).stale, true);
    assert.equal(api.computeStale(null, baseNow).stale, true);
    assert.equal(api.computeStale("not-a-date", baseNow).stale, true);
    assert.equal(api.formatAge(30_000), "just now");
    assert.equal(api.formatAge(12 * 60_000), "12m ago");
    assert.equal(api.formatAge(125 * 60_000), "2h 5m ago");
    assert.equal(api.formatAge(48 * 3_600_000), "2d ago");

    assert.deepEqual(
      [1, 2, 3, 4, 8].map((n) => api.computeNextBackoffMs(n)),
      [30_000, 60_000, 120_000, 300_000, 300_000],
    );

    const hash = api.buildFilterHash({
      category: "Canadian POS, Payments & E-Commerce",
      status: "degraded",
      caOnly: true,
      query: "moneris",
    });
    assert.deepEqual(
      { ...api.parseFilterHash(hash) },
      {
        category: "Canadian POS, Payments & E-Commerce",
        status: "degraded",
        caOnly: true,
        query: "moneris",
      },
    );
    assert.deepEqual(
      { ...api.parseFilterHash("#cat=bad&status=nope&ca=0") },
      {
        category: "all",
        status: "all",
        caOnly: false,
        query: "",
      },
    );

    const snippet = api.buildBadgeSnippets("cloudflare", 'A "quoted" <name>');
    assert.equal(snippet.badgeUrl, "https://data.eyeeh.ca/badges/cloudflare.svg");
    assert.ok(snippet.html.includes("&quot;quoted&quot; &lt;name&gt;"));
    assert.equal(api.buildBadgeSnippets("../bad", "Bad").slug, "cloudflare");
  });

  it("handles N2/N3/N5 backend contract parity (incident_id/slug, summary.ca_impacted_incidents, no_data, lazy badge)", () => {
    const api = loadPureApi(false);
    const indexHtml = readFileSync(INDEX_PATH, "utf8");
    const css = readFileSync(CSS_PATH, "utf8");

    assert.equal(api.normalizeBarStatus("no_data"), "no_data");
    assert.equal(api.normalizeBarStatus({ status: "no_data" }), "no_data");
    assert.equal(api.normalizeBarStatus({ status: "operational" }), "operational");
    assert.equal(api.normalizeBarStatus(null), "no_data");
    assert.match(css, /\.spark-bar\s*\{[^}]*background-color:\s*var\(--spark-empty\)/s);

    const inc = api.normalizeIncident(
      {
        incident_id: "aws:abc-1",
        slug: "aws",
        title: "Montreal elevated errors",
        impact: "degraded",
        vendor_url: "https://status.aws.amazon.com/",
        ca_impacted: true,
      },
      {
        slug: "aws",
        display_name: "Amazon Web Services (AWS)",
        official_status_url: "https://health.aws.amazon.com/health/status",
        allowed_hosts: ["health.aws.amazon.com", "status.aws.amazon.com"],
      },
    );
    assert.ok(inc);
    assert.equal(inc.id, "aws:abc-1");
    assert.equal(inc.serviceSlug, "aws");
    assert.equal(inc.vendorUrl, "https://status.aws.amazon.com/");

    const legacyInc = api.normalizeIncident({
      id: "legacy-1",
      service_slug: "cloudflare",
      title: "Legacy shape",
      vendor_url: "javascript:alert(1)",
    });
    assert.ok(legacyInc);
    assert.equal(legacyInc.id, "legacy-1");
    assert.equal(legacyInc.serviceSlug, "cloudflare");
    assert.equal(legacyInc.vendorUrl, null);

    assert.equal(
      api.deriveCaIncidentCount(
        { ca_impacted_count: 1, summary: { ca_impacted_incidents: 4 } },
        [{ caImpacted: true, resolvedAt: null }],
        false,
      ),
      4,
    );
    assert.equal(
      api.deriveCaIncidentCount(
        { ca_impacted_count: 9 },
        [
          { caImpacted: true, resolvedAt: null },
          { caImpacted: true, resolvedAt: "2026-12-19T00:00:00Z" },
        ],
        false,
      ),
      1,
    );

    assert.match(indexHtml, /<img\b[^>]*id="badge-preview-img"[^>]*loading="lazy"/);
  });

  it("keeps catalog-fallback.json in exact 33-service parity without internal fields", () => {
    const servicesCfg = JSON.parse(readFileSync(SERVICES_PATH, "utf8")) as {
      schema_version: number;
      services: Array<Record<string, unknown>>;
    };
    const fallback = JSON.parse(readFileSync(FALLBACK_PATH, "utf8")) as {
      schema_version: number;
      services: Array<Record<string, unknown>>;
    };

    assert.equal(fallback.schema_version, 4);
    assert.equal(fallback.services.length, 33);
    assert.equal(fallback.services.length, servicesCfg.services.length);

    const allowedKeys = [
      "adapter",
      "ca_cloud_regions",
      "canadian_focus",
      "category",
      "display_name",
      "has_vendor_advisory_feed",
      "network",
      "official_status_url",
      "probe_docs_url",
      "probe_endpoint",
      "probe_type",
      "region_filters",
      "sector_tags",
      "slug",
    ];
    const forbiddenKeys = [
      "feed_url",
      "incidents_url",
      "wave1_probe_required",
      "probe_config",
      "advisory_config",
      "notes",
      "shard",
      "allowed_hosts",
    ];

    for (let i = 0; i < servicesCfg.services.length; i += 1) {
      const expected = servicesCfg.services[i];
      const actual = fallback.services[i];
      assert.deepEqual(Object.keys(actual).sort(), allowedKeys);
      for (const bad of forbiddenKeys) {
        assert.equal(bad in actual, false, `Internal field ${bad} leaked into fallback catalog`);
      }
      for (const key of allowedKeys) {
        const expectedVal = key === "has_vendor_advisory_feed"
          ? expected.advisory_config !== null
          : expected[key];
        assert.deepEqual(actual[key], expectedVal, `Mismatch on ${expected.slug}.${key}`);
      }
    }
  });
});
