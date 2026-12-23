import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type IntelPure = {
  safeHttpsUrl: (raw: unknown) => string | null;
  csvCell: (raw: unknown) => string;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => {
    tagName: string;
    attrs: Record<string, string>;
  };
  parseHash: (h: string) => { tab: string; sector: string; pt: string; topic: string; q: string };
  filterEntities: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterCases: (list: Array<Record<string, unknown>>, opts?: Record<string, unknown>) => Array<Record<string, unknown>>;
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "intelligence.js");

function loadPure(): IntelPure {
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
    Promise,
    document: {
      createElement(tag: string) {
        return {
          tagName: tag.toUpperCase(),
          attrs: {} as Record<string, string>,
          children: [] as unknown[],
          setAttribute(k: string, v: string) {
            this.attrs[k] = v;
          },
          appendChild(c: unknown) {
            this.children.push(c);
            return c;
          },
        };
      },
      createTextNode(text: string) {
        return { tagName: "#TEXT", textContent: text };
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "intelligence.js" });
  const api = sandbox.__EYEEH_INTEL_PURE__ as IntelPure | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_INTEL_PURE__");
  return api;
}

describe("EyeEh /intelligence/ frontend", () => {
  it("enforces Zero-XSS helpers, CSV neutralization, filters, hash parsing, and i18n parity", () => {
    const api = loadPure();
    assert.equal(api.safeHttpsUrl("https://www.canlii.org/en/"), "https://www.canlii.org/en/");
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/"), null);
    assert.equal(api.csvCell("=SUM(A1)"), "\"'=SUM(A1)\"");
    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("div", { onclick: "x()" }));

    const h = api.parseHash("#tab=litigation&topic=data_breach&pt=on&q=bank");
    assert.equal(h.tab, "litigation");
    assert.equal(h.topic, "data_breach");
    assert.equal(h.pt, "ON");
    assert.equal(h.q, "bank");

    const ents = [
      { name: "Example Bank", sector: "financial-services", jurisdiction: "CA", jurisdictions: ["CA"], impact_score: 22, registry_source: "osfi_frfi", asns: [], lei: "549300HGQ43STJLLP808", sec_cik: "0001000275", tickers: ["RY"] },
      { name: "Quiet ISP", sector: "telecom-msp", jurisdiction: "BC", jurisdictions: ["BC"], impact_score: 0, registry_source: "eyeeh_networks", asns: [12345] },
    ];
    assert.equal(api.filterEntities(ents, { impactedOnly: true }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "12345" }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "549300HGQ43STJLLP808" }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "0001000275" }).length, 1);
    assert.equal(api.filterEntities(ents, { q: "RY" }).length, 1);

    const cases = [
      { title: "Bank breach case", summary: "PIPEDA", citation: "2026 ONCA 1", court_name: "ONCA", jurisdiction: "ON", topic_tags: ["data_breach"], matched_entities: [{ id: "e1", name: "Example Bank" }] },
      { title: "C-8: Cyber security bill", summary: "Telecommunications Act", citation: "Bill C-8 (45-1)", court_name: "LEGISinfo", jurisdiction: "CA", topic_tags: ["legislation"], matched_entities: [] },
    ];
    assert.equal(api.filterCases(cases, { topic: "data_breach", matchedOnly: true }).length, 1);
    assert.equal(api.filterCases(cases, { topic: "legislation" }).length, 1);
    assert.equal(api.filterCases(cases, { pt: "QC" }).length, 0);

    const html = readFileSync(join(REPO_ROOT, "site", "intelligence", "index.html"), "utf8");
    const js = readFileSync(JS_PATH, "utf8");
    const missing = [...html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)]
      .map((m) => m[1])
      .filter((k) => !js.includes(`${k}:`));
    assert.deepEqual([...new Set(missing)], []);
  });
});
