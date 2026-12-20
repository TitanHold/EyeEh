import { bindings, defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "eyeeh-poller",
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
    triggers: [triggers.scheduled({ schedule: "*/2 * * * *" })],
    env: {
      EYEEH_DB: bindings.d1({
        name: "eyeeh-db",
        ...(process.env.D1_DATABASE_ID ? { id: process.env.D1_DATABASE_ID } : {}),
      }),
      EYEEH_SNAPSHOTS: bindings.r2({ name: "eyeeh-snapshots" }),
      AI: bindings.ai(),
      PUBLIC_DATA_ORIGIN: bindings.text("https://eyeeh-data.titanhold.ca"),
      PUBLIC_SITE_ORIGIN: bindings.text("https://eyeeh.titanhold.ca"),
      SHARD_COUNT: bindings.text("3"),
    },
  },
});
