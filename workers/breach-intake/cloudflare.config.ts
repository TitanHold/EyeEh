import { bindings, defineConfig } from "cf/config";

// Standalone public breach-tip intake Worker ($0/mo Cloudflare Free tier):
// - Zero cron triggers (does not consume the account's 5-cron Free-tier limit)
// - Zero Durable Objects, zero R2, zero Workers AI
// - D1-backed staging queue isolated from public eyeeh-snapshots
export default defineConfig({
  worker: {
    name: "eyeeh-breach-intake",
    compatibilityDate: "2026-12-19",
    entrypoint: "src/index.ts",
    workersDev: false,
    previewUrls: false,
    observability: {
      enabled: true,
      headSamplingRate: 1,
      traces: {
        enabled: true,
        headSamplingRate: 0.05,
      },
    },
    domains: ["intake.eyeeh.ca"],
    env: {
      POW_DIFFICULTY_BITS: bindings.text("18"),
      POW_TTL_SECONDS: bindings.text("600"),
      MAX_BODY_BYTES: bindings.text("32768"),
      ALLOWED_ORIGIN: bindings.text("https://eyeeh.ca"),
      DB: bindings.d1({
        name: "eyeeh-breach-intake",
        ...(process.env.BREACH_INTAKE_D1_DATABASE_ID
          ? { id: process.env.BREACH_INTAKE_D1_DATABASE_ID }
          : {}),
      }),
    },
  },
});
