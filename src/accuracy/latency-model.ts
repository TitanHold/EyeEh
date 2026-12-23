/**
 * Adaptive log-space EWMA latency baseline and anomaly detection engine for EyeEh.
 *
 * Uses log-latency (ln(ms)) because HTTP TTFB distributions are right-skewed and
 * multiplicative across Cloudflare Worker colos. Baseline updates freeze during
 * active anomalies and winsorize upper outliers at +4 sigma so spikes do not
 * corrupt the learned distribution.
 *
 * Pure zero-I/O module; Node 22+ native-TS-strippable syntax only.
 */

import type { LatencyEvaluation, LatencyModelState } from "./types.ts";

export const LATENCY_ALPHA_SLOW = 0.02;
export const LATENCY_ALPHA_FAST = 0.3;
export const LATENCY_INIT_VAR = 0.04;
export const LATENCY_MIN_SIGMA = 0.15;
export const LATENCY_WINSOR_Z = 4.0;
export const LATENCY_WARM_SAMPLES = 20;
export const LATENCY_MAX_SAMPLES = 10_000;
export const LATENCY_Z_THRESHOLD = 3.0;
export const LATENCY_Z_THRESHOLD_COLO_CHANGE = 4.0;
export const LATENCY_MIN_DELTA_MS = 150;
export const LATENCY_ANOMALY_SUSTAINED_MIN = 2;
export const LATENCY_RELEARN_STREAK = 240;
export const LATENCY_P95_Z = 1.645;
export const DEFAULT_HARD_LATENCY_THRESHOLD_MS = 2_500;

/**
 * Shadow mode switch: while true, sustained adaptive latency anomalies are
 * computed and published in ServiceAssessment.latency.anomalous without
 * overriding canonical service status (the fixed degraded_latency_ms ceiling
 * still applies). Flip to false after live calibration.
 */
export const LATENCY_ANOMALY_SHADOW_MODE = true;
export const LATENCY_ANOMALY_DRIVES_STATUS = !LATENCY_ANOMALY_SHADOW_MODE;

const CF_COLO_RE = /^[A-Z]{3}$/;
const CF_RAY_COLO_RE = /-([A-Z]{3})$/;

export function createInitialLatencyState(): LatencyModelState {
  return {
    ewma_ln: null,
    ewmv_ln: null,
    fast_ln: null,
    samples: 0,
    anomaly_streak: 0,
  };
}

export function normalizeLatencyState(
  raw: Partial<LatencyModelState> | null | undefined,
): LatencyModelState {
  if (!raw) {
    return createInitialLatencyState();
  }
  const ewma = typeof raw.ewma_ln === "number" && Number.isFinite(raw.ewma_ln) ? raw.ewma_ln : null;
  const ewmv =
    typeof raw.ewmv_ln === "number" && Number.isFinite(raw.ewmv_ln) && raw.ewmv_ln >= 0
      ? raw.ewmv_ln
      : null;
  const fast = typeof raw.fast_ln === "number" && Number.isFinite(raw.fast_ln) ? raw.fast_ln : null;
  const samples =
    typeof raw.samples === "number" && Number.isFinite(raw.samples) && raw.samples > 0
      ? Math.min(LATENCY_MAX_SAMPLES, Math.trunc(raw.samples))
      : 0;
  const streak =
    typeof raw.anomaly_streak === "number" &&
    Number.isFinite(raw.anomaly_streak) &&
    raw.anomaly_streak > 0
      ? Math.trunc(raw.anomaly_streak)
      : 0;

  if (ewma === null || ewmv === null || fast === null || samples === 0) {
    return createInitialLatencyState();
  }
  return {
    ewma_ln: ewma,
    ewmv_ln: ewmv,
    fast_ln: fast,
    samples,
    anomaly_streak: streak,
  };
}

function round2(value: number): number {
  return Math.round(value * 100) / 100;
}

/**
 * Extracts and validates the 3-letter IATA colo suffix from a Cloudflare
 * `cf-ray` response header (e.g., "8f1234abcd567890-YYZ" -> "YYZ").
 */
export function extractCfRayColo(cfRay: string | null | undefined): string | null {
  if (typeof cfRay !== "string") {
    return null;
  }
  const trimmed = cfRay.trim().toUpperCase();
  const match = CF_RAY_COLO_RE.exec(trimmed);
  if (!match) {
    return null;
  }
  return CF_COLO_RE.test(match[1]) ? match[1] : null;
}

/**
 * Selects the modal (most frequent) valid 3-letter IATA colo observed across a
 * poll tick, breaking ties alphabetically for determinism.
 */
export function selectTickColo(colos: readonly (string | null | undefined)[]): string | null {
  const counts = new Map<string, number>();
  for (const raw of colos) {
    if (typeof raw !== "string") continue;
    const code = raw.trim().toUpperCase();
    if (!CF_COLO_RE.test(code)) continue;
    counts.set(code, (counts.get(code) ?? 0) + 1);
  }
  let bestCode: string | null = null;
  let bestCount = 0;
  for (const [code, count] of counts.entries()) {
    if (count > bestCount || (count === bestCount && bestCode !== null && code < bestCode)) {
      bestCode = code;
      bestCount = count;
    }
  }
  return bestCode;
}

/**
 * Reconstructs a public LatencyEvaluation from stored D1 LatencyModelState and
 * the service's latest observed latency (used at publish time for all 33 services).
 */
export function evaluateLatencyState(
  rawState: Partial<LatencyModelState> | null | undefined,
  currentMs: number | null,
): LatencyEvaluation {
  const state = normalizeLatencyState(rawState);
  const safeCurrentMs =
    typeof currentMs === "number" && Number.isFinite(currentMs) && currentMs >= 0
      ? Math.round(currentMs)
      : null;

  if (state.ewma_ln === null || state.ewmv_ln === null || state.fast_ln === null) {
    return {
      baseline_ms: null,
      p95_ms: null,
      current_ms: safeCurrentMs,
      ratio: null,
      z: null,
      anomalous: false,
      warm: false,
    };
  }

  const sigma = Math.max(LATENCY_MIN_SIGMA, Math.sqrt(Math.max(0, state.ewmv_ln)));
  const baselineRaw = Math.exp(state.ewma_ln);
  const baselineMs = Math.max(1, Math.round(baselineRaw));
  const p95Ms = Math.max(baselineMs, Math.round(Math.exp(state.ewma_ln + LATENCY_P95_Z * sigma)));
  const ratio = safeCurrentMs !== null ? round2(safeCurrentMs / baselineRaw) : null;
  const z = round2((state.fast_ln - state.ewma_ln) / sigma);
  const warm = state.samples >= LATENCY_WARM_SAMPLES;
  const anomalous = warm && state.anomaly_streak >= LATENCY_ANOMALY_SUSTAINED_MIN;

  return {
    baseline_ms: baselineMs,
    p95_ms: p95Ms,
    current_ms: safeCurrentMs,
    ratio,
    z,
    anomalous,
    warm,
  };
}

export interface LatencySampleInput {
  readonly latencyMs: number | null;
  readonly probeOk: boolean;
  readonly isOutage?: boolean;
  readonly coloChanged?: boolean;
  readonly hardThresholdMs?: number;
  readonly shadowMode?: boolean;
}

export interface LatencyUpdateResult {
  readonly nextState: LatencyModelState;
  readonly evaluation: LatencyEvaluation;
  readonly sampleAnomalous: boolean;
  readonly sustainedAnomaly: boolean;
  readonly hardThresholdExceeded: boolean;
  readonly shouldDegradeStatus: boolean;
  readonly relearned: boolean;
}

/**
 * Advances a service's log-space EWMA latency model with one probe observation.
 *
 * - Failed probes leave the learned baseline and fast EWMA untouched so timeouts
 *   cannot poison the healthy latency distribution.
 * - While an anomaly is active, ewma_ln and ewmv_ln stay frozen until either
 *   latency normalizes or 240 consecutive non-outage anomalous checks (~24h)
 *   trigger an automatic re-baseline.
 */
export function updateLatencyModel(
  prevRaw: Partial<LatencyModelState> | null | undefined,
  input: LatencySampleInput,
): LatencyUpdateResult {
  const state = normalizeLatencyState(prevRaw);
  const hardThreshold = Math.max(
    100,
    typeof input.hardThresholdMs === "number" && Number.isFinite(input.hardThresholdMs)
      ? input.hardThresholdMs
      : DEFAULT_HARD_LATENCY_THRESHOLD_MS,
  );
  const shadowMode = input.shadowMode ?? LATENCY_ANOMALY_SHADOW_MODE;

  if (
    input.latencyMs === null ||
    typeof input.latencyMs !== "number" ||
    !Number.isFinite(input.latencyMs) ||
    input.latencyMs < 0
  ) {
    return {
      nextState: state,
      evaluation: evaluateLatencyState(state, null),
      sampleAnomalous: false,
      sustainedAnomaly: false,
      hardThresholdExceeded: false,
      shouldDegradeStatus: false,
      relearned: false,
    };
  }

  const clampedMs = Math.max(1, input.latencyMs);
  const hardThresholdExceeded = input.latencyMs > hardThreshold;

  // Never train or re-baseline on failed probes.
  if (!input.probeOk) {
    const evalReadOnly = evaluateLatencyState(state, input.latencyMs);
    return {
      nextState: state,
      evaluation: evalReadOnly,
      sampleAnomalous: false,
      sustainedAnomaly: false,
      hardThresholdExceeded,
      shouldDegradeStatus: hardThresholdExceeded,
      relearned: false,
    };
  }

  const x = Math.log(clampedMs);

  // Cold start seed on first healthy probe.
  if (
    state.samples === 0 ||
    state.ewma_ln === null ||
    state.ewmv_ln === null ||
    state.fast_ln === null
  ) {
    const seeded: LatencyModelState = {
      ewma_ln: x,
      ewmv_ln: LATENCY_INIT_VAR,
      fast_ln: x,
      samples: 1,
      anomaly_streak: 0,
    };
    return {
      nextState: seeded,
      evaluation: evaluateLatencyState(seeded, input.latencyMs),
      sampleAnomalous: false,
      sustainedAnomaly: false,
      hardThresholdExceeded,
      shouldDegradeStatus: hardThresholdExceeded,
      relearned: false,
    };
  }

  const prevEwma = state.ewma_ln;
  const prevEwmv = Math.max(0, state.ewmv_ln);
  const prevSigma = Math.max(LATENCY_MIN_SIGMA, Math.sqrt(prevEwmv));
  const fast = state.fast_ln + LATENCY_ALPHA_FAST * (x - state.fast_ln);

  const warm = state.samples >= LATENCY_WARM_SAMPLES;
  const zThreshold = input.coloChanged ? LATENCY_Z_THRESHOLD_COLO_CHANGE : LATENCY_Z_THRESHOLD;
  const zRaw = (fast - prevEwma) / prevSigma;
  const baselineMsRaw = Math.exp(prevEwma);
  const fastMsRaw = Math.exp(fast);

  const sampleAnomalous =
    warm && zRaw >= zThreshold && fastMsRaw - baselineMsRaw >= LATENCY_MIN_DELTA_MS;
  let nextStreak = sampleAnomalous ? state.anomaly_streak + 1 : 0;

  let nextEwma = prevEwma;
  let nextEwmv = prevEwmv;
  let nextSamples = state.samples;
  let relearned = false;

  if (nextStreak >= LATENCY_RELEARN_STREAK && !input.isOutage) {
    nextEwma = fast;
    nextEwmv = Math.max(LATENCY_INIT_VAR, prevEwmv);
    nextStreak = 0;
    relearned = true;
  } else if (nextStreak === 0) {
    const winsorizedX = Math.min(x, prevEwma + LATENCY_WINSOR_Z * prevSigma);
    const delta = winsorizedX - prevEwma;
    nextEwma = prevEwma + LATENCY_ALPHA_SLOW * delta;
    nextEwmv = (1 - LATENCY_ALPHA_SLOW) * (prevEwmv + LATENCY_ALPHA_SLOW * delta * delta);
    nextSamples = Math.min(LATENCY_MAX_SAMPLES, state.samples + 1);
  }
  // When nextStreak > 0 (active anomaly < 240 samples, or outage), ewma_ln/ewmv_ln/samples stay frozen.

  const nextState: LatencyModelState = {
    ewma_ln: nextEwma,
    ewmv_ln: nextEwmv,
    fast_ln: fast,
    samples: nextSamples,
    anomaly_streak: nextStreak,
  };

  const sustainedAnomaly =
    !relearned && nextState.samples >= LATENCY_WARM_SAMPLES && nextStreak >= LATENCY_ANOMALY_SUSTAINED_MIN;

  const evaluation = evaluateLatencyState(nextState, input.latencyMs);
  const shouldDegradeStatus = hardThresholdExceeded || (!shadowMode && sustainedAnomaly);

  return {
    nextState,
    evaluation,
    sampleAnomalous: !relearned && sampleAnomalous,
    sustainedAnomaly,
    hardThresholdExceeded,
    shouldDegradeStatus,
    relearned,
  };
}
