import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type MockNode = {
  tagName: string;
  attrs: Record<string, string>;
  children: MockNode[];
  textContent?: string;
  value?: string;
  checked?: boolean;
  disabled?: boolean;
  hidden?: boolean;
  selected?: boolean;
  setAttribute: (k: string, v: string) => void;
  appendChild: (c: MockNode) => MockNode;
};

type KbPureApi = {
  VALID_TABS: string[];
  safeHttpsUrl: (raw: unknown, allowedHosts?: string[]) => string | null;
  safeHref: (raw: unknown) => string | null;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => MockNode;
  formatCad: (amount: unknown) => string;
  formatCadShort: (amount: unknown) => string;
  parseTabHash: (hash: string) => string;
  parseContextHash: (hash: string, validTabs: string[], defaultTab: string) => { tab: string; sector: string; pt: string };
  filterIndustries: (list: Array<Record<string, unknown>>, status: string, q: string) => Array<Record<string, unknown>>;
  filterCorporateRegistries: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterSectorRegisters: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterApprovedOperators: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  filterFundingPrograms: (list: Array<Record<string, unknown>>, opts: Record<string, unknown>) => Array<Record<string, unknown>>;
  computeTriage: (
    questions: Array<{ id: string; tier: number }>,
    answers: Record<string, string>,
  ) => {
    total: number;
    answered: number;
    yesCount: number;
    gapCount: number;
    tierGaps: Record<number, Array<{ id: string; tier: number }>>;
  };
  filterAwards: (
    awards: Array<Record<string, unknown>>,
    opts: Record<string, unknown>,
  ) => Array<Record<string, unknown>>;
  filterPrograms: (
    programs: Array<Record<string, unknown>>,
    query: string,
  ) => Array<Record<string, unknown>>;
  resolveLabels: (data: Record<string, unknown>) => Record<string, string>;
  isProgramsMode: (funding: Record<string, unknown>) => boolean;
  getStorageKeys: (slug: string) => { assessment: string; vendor: string };
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "knowledge.js");
const REGISTRY_PATH = join(REPO_ROOT, "site", "assets", "data", "knowledgebase.json");
const MEDICAL_IT_PATH = join(REPO_ROOT, "site", "assets", "data", "kb-medical-it.json");

function loadKbPure(): KbPureApi {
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
    document: {
      createElement(tag: string): MockNode {
        return {
          tagName: tag.toUpperCase(),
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
          tagName: "#TEXT",
          attrs: {},
          children: [],
          textContent: text,
          setAttribute() {
            throw new Error("Text node has no attrs");
          },
          appendChild() {
            throw new Error("Text node cannot append");
          },
        };
      },
    },
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(code, sandbox, { filename: "knowledge.js" });
  const api = sandbox.__EYEEH_KB_PURE__ as KbPureApi | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_KB_PURE__");
  return api;
}

describe("EyeEh regulated-industry knowledgebase frontend", () => {
  it("enforces safeHttpsUrl, safeHref, and el() hardening", () => {
    const api = loadKbPure();

    assert.equal(api.safeHttpsUrl("https://www.ontario.ca/laws/statute/04p03"), "https://www.ontario.ca/laws/statute/04p03");
    assert.equal(api.safeHttpsUrl("http://www.ontario.ca/"), null);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/"), null);
    assert.equal(api.safeHttpsUrl("https://192.168.1.1/"), null);
    assert.equal(api.safeHttpsUrl("https://user:pass@example.com/"), null);
    assert.equal(api.safeHttpsUrl("https://example.com:8443/"), null);
    assert.equal(api.safeHttpsUrl("https://evil.example/", ["www.ontario.ca"]), null);

    assert.equal(api.safeHref("/knowledge/medical-it/"), "/knowledge/medical-it/");
    assert.equal(api.safeHref("#tab=funding"), "#tab=funding");
    assert.equal(api.safeHref("//evil.example/"), null);
    assert.equal(api.safeHref("javascript:void(0)"), null);

    const link = api.el("a", { href: "https://www.ipc.on.ca/", rel: "noopener noreferrer" }, "IPC <safe>");
    assert.equal(link.tagName, "A");
    assert.equal(link.children[0].textContent, "IPC <safe>");

    assert.throws(() => api.el("script", null, "alert(1)"));
    assert.throws(() => api.el("style", null, "body{}"));
    assert.throws(() => api.el("div", { onclick: "x()" }));
    assert.throws(() => api.el("div", { style: "color:red" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }));
  });

  it("parses tab hashes, filters industries, and computes self-assessment triage accurately", () => {
    const api = loadKbPure();
    assert.equal(api.parseTabHash("#tab=funding"), "funding");
    assert.equal(api.parseTabHash("#assessment"), "assessment");
    assert.equal(api.parseTabHash("#tab=invalid"), "overview");
    assert.equal(api.parseTabHash(""), "overview");

    const registry = JSON.parse(readFileSync(REGISTRY_PATH, "utf8")) as {
      industries: Array<Record<string, unknown>>;
    };
    assert.equal(api.filterIndustries(registry.industries, "active", "").length, 9);
    assert.equal(api.filterIndustries(registry.industries, "planned", "OSFI").length, 0);
    assert.equal(api.filterIndustries(registry.industries, "active", "PHIPA")[0]?.slug, "medical-it");

    const ctx = api.parseContextHash("#tab=operators&sector=healthcare&pt=ON", ["overview", "sectors", "operators"], "overview");
    assert.deepEqual({ ...ctx }, { tab: "operators", sector: "healthcare", pt: "ON" });

    const regData = JSON.parse(readFileSync(join(REPO_ROOT, "site", "assets", "data", "kb-registries.json"), "utf8")) as {
      corporate_registries: Array<Record<string, unknown>>;
      sector_registers: Array<Record<string, unknown>>;
      approved_operators: Array<Record<string, unknown>>;
    };
    assert.equal(api.filterCorporateRegistries(regData.corporate_registries, { pt: "ON", access: "all", query: "" }).length, 1);
    assert.ok(api.filterSectorRegisters(regData.sector_registers, { sector: "financial-services", pt: "CA", query: "RPAA" }).length >= 1);
    assert.equal(api.filterApprovedOperators(regData.approved_operators, { sector: "healthcare", pt: "ON", query: "Accuro" }).length, 1);

    const fundData = JSON.parse(readFileSync(join(REPO_ROOT, "site", "assets", "data", "kb-funding.json"), "utf8")) as {
      programs: Array<Record<string, unknown>>;
    };
    assert.equal(api.filterFundingPrograms(fundData.programs, { level: "federal", pt: "all", sector: "all", instrument: "all", query: "" }).length, 23);
    assert.equal(api.filterFundingPrograms(fundData.programs, { level: "provincial", pt: "ON", sector: "all", instrument: "all", query: "" }).length, 5);
    assert.ok(api.filterFundingPrograms(fundData.programs, { level: "all", pt: "QC", sector: "healthcare", instrument: "all", query: "" }).length >= 3);

    const medical = JSON.parse(readFileSync(MEDICAL_IT_PATH, "utf8")) as {
      self_assessment: { questions: Array<{ id: string; tier: number }> };
      funding: { awards: Array<Record<string, unknown>>; summary: { verified_awards: number; verified_cad_total: number } };
    };
    assert.equal(api.isProgramsMode(medical.funding as unknown as Record<string, unknown>), false);
    assert.deepEqual({ ...api.getStorageKeys("medical-it") }, {
      assessment: "eyeeh-kb-med-assessment-v1",
      vendor: "eyeeh-kb-med-vendor-v1",
    });
    assert.deepEqual({ ...api.getStorageKeys("financial-services") }, {
      assessment: "eyeeh-kb-financial-services-assessment-v1",
      vendor: "eyeeh-kb-financial-services-vendor-v1",
    });

    const newSlugs = [
      "financial-services",
      "public-sector",
      "legal-accounting",
      "energy-utilities",
      "telecom-msp",
      "education-research",
    ];
    for (const slug of newSlugs) {
      const bundle = JSON.parse(
        readFileSync(join(REPO_ROOT, "site", "assets", "data", `kb-${slug}.json`), "utf8"),
      ) as Record<string, unknown>;
      const funding = bundle.funding as Record<string, unknown>;
      assert.equal(api.isProgramsMode(funding), true, `${slug} must use programs mode`);
      const resolved = api.resolveLabels(bundle);
      assert.equal(resolved.translator_heading.includes("Doctor"), false, `${slug} leaked Doctor heading`);
      assert.equal(resolved.myth_label.includes("Cloud EMR"), false, `${slug} leaked Cloud EMR label`);
      assert.equal(resolved.signoff_right_label.includes("Clinic HIC"), false, `${slug} leaked Clinic HIC label`);
      const programs = funding.programs as Array<Record<string, unknown>>;
      assert.ok(api.filterPrograms(programs, "").length >= 5);
    }
    const triage = api.computeTriage(medical.self_assessment.questions, {
      q1: "no",
      q2: "yes",
      q3: "no",
      q6: "no",
      q9: "no",
    });
    assert.equal(triage.total, 10);
    assert.equal(triage.answered, 5);
    assert.equal(triage.yesCount, 1);
    assert.equal(triage.gapCount, 4);
    assert.equal(triage.tierGaps[1].length, 2);
    assert.equal(triage.tierGaps[2].length, 1);
    assert.equal(triage.tierGaps[3].length, 1);

    assert.equal(api.formatCad(307935281), "$307,935,281 CAD");
    assert.equal(api.formatCadShort(307935281), "$307.9M");
    assert.equal(api.formatCadShort(2700000000), "$2.7B");

    const onAwards = api.filterAwards(medical.funding.awards, { pt: "ON", program: "all", cls: "all", healthItOnly: false, query: "" });
    assert.equal(onAwards.length, 65);
    const vitalAwards = api.filterAwards(medical.funding.awards, { pt: "ON", program: "all", cls: "all", healthItOnly: true, query: "vital" });
    assert.ok(vitalAwards.length >= 2);
  });
});
