import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, it } from "node:test";
import vm from "node:vm";

type BreachReportPure = {
  INTAKE_ORIGIN: string;
  safeHttpsUrl: (raw: unknown) => string | null;
  detectClientPiiOrSecrets: (draft: Record<string, unknown>) => string[];
  validateDraft: (draft: Record<string, unknown>) => {
    ok: boolean;
    errors: string[];
    piiReasons: string[];
  };
  solvePowChallenge: (token: string, bits: number) => Promise<string>;
  countLeadingZeroBits: (bytes: Uint8Array) => number;
  buildFallbackReportText: (draft: Record<string, unknown>) => string;
  el: (tag: string, attrs?: Record<string, unknown> | null, children?: unknown) => {
    tagName: string;
    attrs: Record<string, string>;
  };
};

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");
const JS_PATH = join(REPO_ROOT, "site", "assets", "js", "breach-report.js");

function loadPure(): BreachReportPure {
  const code = readFileSync(JS_PATH, "utf8");
  const sandbox: Record<string, unknown> = {
    URL,
    TextEncoder,
    Uint8Array,
    Date,
    Number,
    Math,
    String,
    Array,
    Object,
    Promise,
    setTimeout,
    crypto: globalThis.crypto,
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
  vm.runInNewContext(code, sandbox, { filename: "breach-report.js" });
  const api = sandbox.__EYEEH_BREACH_REPORT_PURE__ as BreachReportPure | undefined;
  assert.ok(api, "Expected globalThis.__EYEEH_BREACH_REPORT_PURE__");
  return api;
}

describe("EyeEh public breach report frontend (site/breaches/report/)", () => {
  it("enforces safeHttpsUrl, el() hardening, PII blocking, validation, PoW solving, and fallback export", async () => {
    const api = loadPure();
    assert.equal(api.INTAKE_ORIGIN, "https://intake.eyeeh.ca");

    assert.equal(api.safeHttpsUrl("https://example.ca/notice"), "https://example.ca/notice");
    assert.equal(api.safeHttpsUrl("http://example.ca/notice"), null);
    assert.equal(api.safeHttpsUrl("https://127.0.0.1/notice"), null);
    assert.equal(api.safeHttpsUrl("javascript:alert(1)"), null);

    assert.throws(() => api.el("script", null, "x"));
    assert.throws(() => api.el("div", { onclick: "x()" }));
    assert.throws(() => api.el("a", { href: "javascript:alert(1)" }));

    const cleanDraft = {
      entity_name: "Sample Co.",
      entity_domain: "sample.ca",
      sector_slug: "saas-digital-commerce",
      jurisdiction: "ON",
      incident_category: "suspected_exposure",
      severity: "high",
      summary: "Observed official vendor notice describing unauthorized access to non-payment metadata.",
      affected_data_types: ["email_addresses"],
      evidence_urls: ["https://sample.ca/security-notice"],
      reporter_role: "public_observer",
    };
    const okCheck = api.validateDraft(cleanDraft);
    assert.equal(okCheck.ok, true);
    assert.equal(okCheck.piiReasons.length, 0);

    const sinCheck = api.validateDraft({
      ...cleanDraft,
      summary: "Do not paste real SINs like 130-692-544 into this public breach report form.",
    });
    assert.equal(sinCheck.ok, false);
    assert.ok(sinCheck.piiReasons.length >= 1);

    const keyCheck = api.detectClientPiiOrSecrets({
      summary: "-----BEGIN" + " PRIVATE KEY-----",
    });
    assert.ok(keyCheck.length >= 1);

    const nonce = await api.solvePowChallenge("v1.test.8.9999999999.sig", 8);
    const digest = await crypto.subtle.digest(
      "SHA-256",
      new TextEncoder().encode(`v1.test.8.9999999999.sig:${nonce}`),
    );
    assert.ok(api.countLeadingZeroBits(new Uint8Array(digest)) >= 8);

    const fallback = api.buildFallbackReportText(cleanDraft);
    assert.ok(fallback.includes("Sample Co."));
    assert.ok(
      fallback.split("\n").includes("Evidence URLs: https://sample.ca/security-notice"),
    );

    // CRA Business Number must not trigger false-positive SIN warning
    assert.equal(
      api.detectClientPiiOrSecrets({
        summary: "Public filing cited BN 130692544RC0001 with zero personal records.",
      }).length,
      0,
    );
    // RAMQ / PHN health card identifiers must be blocked client-side too
    assert.ok(
      api.detectClientPiiOrSecrets({ summary: "Exposed RAMQ: ABCD 1234 5678 in log." }).length >= 1,
    );

    // Every data-i18n key in site/breaches/report/index.html must exist in breach-report.js
    const html = readFileSync(join(REPO_ROOT, "site", "breaches", "report", "index.html"), "utf8");
    const js = readFileSync(JS_PATH, "utf8");
    const missing = [...html.matchAll(/data-i18n(?:-aria)?="([^"]+)"/g)]
      .map((m) => m[1])
      .filter((k) => !js.includes(`${k}:`));
    assert.deepEqual([...new Set(missing)], []);
  });
});
