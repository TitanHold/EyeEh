/**
 * EyeEh Route-less Single-Cron Poller (Wave 1 Skeleton)
 *
 * Enforces E2 (route-less, 1 Cron Trigger), E3 (deterministic 3-shard polling),
 * and E5 (coalesced D1 + delta-gated R2 writes).
 */

export interface Env {
  EYEEH_DB: unknown;
  EYEEH_SNAPSHOTS: unknown;
  PUBLIC_DATA_ORIGIN: string;
  PUBLIC_SITE_ORIGIN: string;
  SHARD_COUNT: string;
}

interface ScheduledEventController {
  scheduledTime: number;
  cron: string;
  noRetry?: () => void;
}

interface ExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

export default {
  async fetch(_request: Request, _env: Env, _ctx: ExecutionContext): Promise<Response> {
    // Defense-in-depth: eyeeh-poller is route-less (workersDev: false, previewUrls: false).
    return new Response("Not Found", {
      status: 404,
      headers: {
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'; sandbox",
        "Cache-Control": "no-store",
      },
    });
  },

  async scheduled(
    controller: ScheduledEventController,
    env: Env,
    _ctx: ExecutionContext
  ): Promise<void> {
    const shardCount = Math.max(1, Number.parseInt(env.SHARD_COUNT || "3", 10) || 3);
    const shard = Math.floor(controller.scheduledTime / 120_000) % shardCount;

    // Wave 2 will implement:
    // 1. Load 11 services for `shard` from bundled catalog.
    // 2. Bounded concurrent fetch (max 4, AbortSignal.timeout(4000), body?.cancel()).
    // 3. Coalesced D1 state + rollup updates + quota_ledger tracking.
    // 4. SHA-256 delta-gated R2 put() with RFC 9111 Cache-Control headers.
    console.log(
      JSON.stringify({
        event: "poll_tick_stub",
        shard,
        scheduledTime: controller.scheduledTime,
        status: "wave2_pending",
      })
    );
  },
};
