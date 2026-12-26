/**
 * Quarantined upstream HTTPS fetcher, retry/backoff calculator, and bounded concurrency pool.
 * Enforces invariants E3 (4 concurrent, 4s timeout, body.cancel) and E6 (SSRF, redirect cap, byte cap, 429 backoff).
 */

import { sha256Hex, validateHttpsUrl } from "./sanitize.ts";
import type { FetchLike } from "./types.ts";

export const USER_AGENT = "EyeEh-StatusMonitor/1.0 (+https://eyeeh.ca)";
export const MAX_RESPONSE_BYTES = 524_288;
export const MAX_LARGE_CATALOG_BYTES = 3_145_728;
export const FETCH_TIMEOUT_MS = 4_000;
export const MAX_REDIRECT_HOPS = 1;
export const MAX_CONCURRENCY = 4;

/** Exponential backoff steps in milliseconds: 6m -> 18m -> 60m (E6). */
export const BACKOFF_STEPS_MS = [6 * 60_000, 18 * 60_000, 60 * 60_000] as const;

const REDIRECT_STATUSES: ReadonlySet<number> = new Set([301, 302, 303, 307, 308]);
const DIGITS_ONLY_RE = /^\d+$/;
const DEFAULT_ACCEPT =
  "application/json, application/xml, text/xml, text/plain, text/html;q=0.8, */*;q=0.5";

export class QuarantineError extends Error {
  readonly code: string;
  readonly status?: number;
  readonly retryAfter: string | null;
  readonly latencyMs: number;

  constructor(
    code: string,
    message: string,
    status?: number,
    retryAfter: string | null = null,
    latencyMs = 0,
  ) {
    super(message);
    this.name = "QuarantineError";
    this.code = code;
    this.status = status;
    this.retryAfter = retryAfter;
    this.latencyMs = latencyMs;
  }
}

export type QuarantineHttpMethod = "GET" | "HEAD" | "OPTIONS";

export interface QuarantineFetchOptions {
  method?: QuarantineHttpMethod;
  etag?: string | null;
  lastModified?: string | null;
  accept?: string;
  fetchImpl?: FetchLike;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  acceptedStatuses?: readonly number[];
}

export interface QuarantineFetchResult {
  kind: "ok" | "not_modified";
  status: number;
  finalUrl: string;
  body: string;
  etag: string | null;
  lastModified: string | null;
  contentType: string;
  location: string | null;
  headers: Readonly<Record<string, string>>;
  contentSha256: string | null;
  byteLength: number;
  latencyMs: number;
}

async function cancelBody(res: Response): Promise<void> {
  if (!res.body) {
    return;
  }
  try {
    await res.body.cancel();
  } catch {
    // Ignore cancellation errors on aborted/errored response bodies.
  }
}

function concatChunks(chunks: readonly Uint8Array[], totalBytes: number): Uint8Array {
  if (chunks.length === 0) {
    return new Uint8Array(0);
  }
  if (chunks.length === 1 && chunks[0].byteLength === totalBytes) {
    return chunks[0];
  }
  const merged = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return merged;
}

export interface QuarantineFetchBytesResult {
  status: number;
  finalUrl: string;
  bytes: Uint8Array;
  contentType: string;
  byteLength: number;
  latencyMs: number;
}

async function readBoundedBytes(
  res: Response,
  maxBytes: number,
  latencyMs: number,
): Promise<{ bytes: Uint8Array; byteLength: number }> {
  if (!res.body) {
    return { bytes: new Uint8Array(0), byteLength: 0 };
  }

  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (!value || value.byteLength === 0) {
        continue;
      }
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        try {
          await reader.cancel("Response exceeded byte cap");
        } catch {
          // Best-effort abort.
        }
        throw new QuarantineError(
          "RESPONSE_TOO_LARGE",
          `Upstream response exceeded ${maxBytes} bytes`,
          res.status,
          null,
          latencyMs,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return { bytes: concatChunks(chunks, totalBytes), byteLength: totalBytes };
}

function normalizeFetchError(err: unknown, startedAtMs: number): QuarantineError {
  if (err instanceof QuarantineError) {
    return err;
  }
  const errLatencyMs = Math.max(0, Date.now() - startedAtMs);
  const errName = err instanceof Error ? err.name : "";
  const rawMsg = err instanceof Error ? err.message : String(err);
  const cleanMsg = rawMsg.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, 120) || "Network fetch failed";
  const isTimeout =
    errName === "TimeoutError" ||
    errName === "AbortError" ||
    /\btimeout\b|timed out|\babort(?:ed)?\b/i.test(cleanMsg);
  return new QuarantineError(
    isTimeout ? "TIMEOUT" : "NETWORK_ERROR",
    cleanMsg,
    undefined,
    null,
    errLatencyMs,
  );
}

/**
 * Fetches raw binary bytes from an allowlisted HTTPS port-443 endpoint (e.g. RFC 8484 DoH wireformat)
 * with the same timeout, zero-auth, zero-redirect, and streaming byte-cap guarantees.
 */
export async function fetchQuarantinedBytes(
  url: string,
  allowedHosts: readonly string[],
  opts: QuarantineFetchOptions = {},
): Promise<QuarantineFetchBytesResult> {
  const fetchFn: FetchLike = opts.fetchImpl ?? ((input, init) => fetch(input, init));
  const timeoutMs = Math.max(100, Math.min(FETCH_TIMEOUT_MS, Math.trunc(opts.timeoutMs ?? FETCH_TIMEOUT_MS)));
  const maxBytes = Math.max(1, Math.min(65_536, Math.trunc(opts.maxBytes ?? 16_384)));
  const acceptedStatuses = new Set<number>(opts.acceptedStatuses ?? [200]);
  const headers: Record<string, string> = {
    "User-Agent": USER_AGENT,
    Accept: opts.accept ?? "application/dns-message",
  };
  const validatedUrl = validateHttpsUrl(url, allowedHosts);
  if (validatedUrl === null) {
    throw new QuarantineError("DISALLOWED_URL", `Rejected disallowed URL: ${url}`);
  }
  const startedAtMs = Date.now();
  let res: Response;
  try {
    res = await fetchFn(validatedUrl, {
      method: "GET",
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (err) {
    throw normalizeFetchError(err, startedAtMs);
  }
  const latencyMs = Math.max(0, Date.now() - startedAtMs);
  const contentType = res.headers.get("content-type") ?? "";
  if (!acceptedStatuses.has(res.status)) {
    const retryAfter = res.headers.get("retry-after");
    await cancelBody(res);
    throw new QuarantineError(
      res.status === 429 ? "RATE_LIMITED" : "HTTP_ERROR",
      `Upstream returned HTTP ${res.status}`,
      res.status,
      retryAfter,
      latencyMs,
    );
  }
  const declaredLen = res.headers.get("content-length");
  if (declaredLen !== null && DIGITS_ONLY_RE.test(declaredLen.trim())) {
    const declaredBytes = Number(declaredLen.trim());
    if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
      await cancelBody(res);
      throw new QuarantineError(
        "RESPONSE_TOO_LARGE",
        `Declared Content-Length ${declaredBytes} exceeds ${maxBytes} bytes`,
        res.status,
        null,
        latencyMs,
      );
    }
  }
  const { bytes, byteLength } = await readBoundedBytes(res, maxBytes, latencyMs);
  return { status: res.status, finalUrl: validatedUrl, bytes, contentType, byteLength, latencyMs };
}

async function readBoundedText(
  res: Response,
  maxBytes: number,
  latencyMs: number,
): Promise<{ text: string; byteLength: number }> {
  const { bytes, byteLength } = await readBoundedBytes(res, maxBytes, latencyMs);
  const text = new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  return { text, byteLength };
}

function buildSafeHeaders(opts: QuarantineFetchOptions): Record<string, string> {
  // Zero Authorization, Cookie, or secret headers (E6).
  const headers: Record<string, string> = {
    "User-Agent": USER_AGENT,
    Accept: opts.accept ?? DEFAULT_ACCEPT,
  };
  if (opts.etag && opts.etag.trim().length > 0) {
    headers["If-None-Match"] = opts.etag.trim();
  }
  if (opts.lastModified && opts.lastModified.trim().length > 0) {
    headers["If-Modified-Since"] = opts.lastModified.trim();
  }
  return headers;
}

const ALLOWED_METHODS: ReadonlySet<QuarantineHttpMethod> = new Set(["GET", "HEAD", "OPTIONS"]);
const BLOCKED_RESPONSE_HEADERS: ReadonlySet<string> = new Set([
  "cookie",
  "set-cookie",
  "set-cookie2",
  "authorization",
  "proxy-authorization",
  "proxy-authenticate",
]);

function normalizeHttpMethod(method: unknown): QuarantineHttpMethod {
  if (method === undefined) {
    return "GET";
  }
  if (typeof method === "string" && ALLOWED_METHODS.has(method as QuarantineHttpMethod)) {
    return method as QuarantineHttpMethod;
  }
  throw new QuarantineError("DISALLOWED_METHOD", `Rejected disallowed HTTP method: ${String(method)}`);
}

function collectSafeResponseHeaders(raw: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  raw.forEach((value, key) => {
    const lowerKey = key.toLowerCase();
    if (BLOCKED_RESPONSE_HEADERS.has(lowerKey)) {
      return;
    }
    const cleanVal = String(value).replace(/[\u0000-\u001f\u007f]/g, " ").trim();
    if (cleanVal.length > 0) {
      out[lowerKey] = cleanVal.slice(0, 512);
    }
  });
  return out;
}

/**
 * Fetches an allowlisted HTTPS port-443 vendor endpoint with strict redirect, timeout,
 * latency measurement, streaming byte-cap, and mandatory body.cancel() quarantine rules.
 */
export async function fetchQuarantined(
  url: string,
  allowedHosts: readonly string[],
  opts: QuarantineFetchOptions = {},
): Promise<QuarantineFetchResult> {
  const fetchFn: FetchLike = opts.fetchImpl ?? ((input, init) => fetch(input, init));
  const method = normalizeHttpMethod(opts.method);
  const timeoutMs = Math.max(100, Math.min(FETCH_TIMEOUT_MS, Math.trunc(opts.timeoutMs ?? FETCH_TIMEOUT_MS)));
  const maxBytes = Math.max(1, Math.min(MAX_LARGE_CATALOG_BYTES, Math.trunc(opts.maxBytes ?? MAX_RESPONSE_BYTES)));
  const maxRedirects = Math.max(0, Math.min(MAX_REDIRECT_HOPS, Math.trunc(opts.maxRedirects ?? MAX_REDIRECT_HOPS)));
  const acceptedStatuses = new Set<number>(opts.acceptedStatuses ?? [200]);
  const headers = buildSafeHeaders(opts);

  const startedAtMs = Date.now();
  let currentUrl = url;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const validatedUrl = validateHttpsUrl(currentUrl, allowedHosts);
    if (validatedUrl === null) {
      throw new QuarantineError("DISALLOWED_URL", `Rejected disallowed URL: ${currentUrl}`);
    }

    let res: Response;
    try {
      res = await fetchFn(validatedUrl, {
        method,
        headers,
        redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (err) {
      throw normalizeFetchError(err, startedAtMs);
    }
    const latencyMs = Math.max(0, Date.now() - startedAtMs);
    const contentType = res.headers.get("content-type") ?? "";
    const location = res.headers.get("location");
    const safeHeaders = collectSafeResponseHeaders(res.headers);

    // HEAD responses and accepted 204 / 3xx statuses carry no response body to stream.
    if (
      acceptedStatuses.has(res.status) &&
      (method === "HEAD" || res.status === 204 || REDIRECT_STATUSES.has(res.status))
    ) {
      await cancelBody(res);
      return {
        kind: "ok",
        status: res.status,
        finalUrl: validatedUrl,
        body: "",
        etag: res.headers.get("etag"),
        lastModified: res.headers.get("last-modified"),
        contentType,
        location,
        headers: safeHeaders,
        contentSha256: null,
        byteLength: 0,
        latencyMs,
      };
    }

    if (REDIRECT_STATUSES.has(res.status)) {
      await cancelBody(res);
      if (hop >= maxRedirects) {
        throw new QuarantineError(
          "TOO_MANY_REDIRECTS",
          `Redirect hop limit (${maxRedirects}) exceeded`,
          res.status,
          null,
          latencyMs,
        );
      }
      if (!location || location.trim().length === 0) {
        throw new QuarantineError("INVALID_REDIRECT", "Redirect missing Location header", res.status, null, latencyMs);
      }
      let nextUrl: string;
      try {
        nextUrl = new URL(location.trim(), validatedUrl).href;
      } catch {
        throw new QuarantineError("INVALID_REDIRECT", "Malformed redirect Location URL", res.status, null, latencyMs);
      }
      if (validateHttpsUrl(nextUrl, allowedHosts) === null) {
        throw new QuarantineError(
          "DISALLOWED_REDIRECT",
          `Rejected redirect target: ${nextUrl}`,
          res.status,
          null,
          latencyMs,
        );
      }
      currentUrl = nextUrl;
      continue;
    }

    if (res.status === 304 && !acceptedStatuses.has(304)) {
      await cancelBody(res);
      return {
        kind: "not_modified",
        status: 304,
        finalUrl: validatedUrl,
        body: "",
        etag: res.headers.get("etag"),
        lastModified: res.headers.get("last-modified"),
        contentType,
        location,
        headers: safeHeaders,
        contentSha256: null,
        byteLength: 0,
        latencyMs,
      };
    }

    if (!acceptedStatuses.has(res.status)) {
      const retryAfter = res.headers.get("retry-after");
      await cancelBody(res);
      throw new QuarantineError(
        res.status === 429 ? "RATE_LIMITED" : "HTTP_ERROR",
        `Upstream returned HTTP ${res.status}`,
        res.status,
        retryAfter,
        latencyMs,
      );
    }

    const contentLengthHeader = res.headers.get("content-length");
    if (contentLengthHeader !== null) {
      const trimmedLen = contentLengthHeader.trim();
      if (DIGITS_ONLY_RE.test(trimmedLen)) {
        const declaredBytes = Number(trimmedLen);
        if (Number.isFinite(declaredBytes) && declaredBytes > maxBytes) {
          await cancelBody(res);
          throw new QuarantineError(
            "RESPONSE_TOO_LARGE",
            `Declared Content-Length ${declaredBytes} exceeds ${maxBytes} bytes`,
            res.status,
            null,
            latencyMs,
          );
        }
      }
    }

    const { text, byteLength } = await readBoundedText(res, maxBytes, latencyMs);
    const contentSha256 = await sha256Hex(text);

    return {
      kind: "ok",
      status: res.status,
      finalUrl: validatedUrl,
      body: text,
      etag: res.headers.get("etag"),
      lastModified: res.headers.get("last-modified"),
      contentType,
      location,
      headers: safeHeaders,
      contentSha256,
      byteLength,
      latencyMs,
    };
  }

  throw new QuarantineError("TOO_MANY_REDIRECTS", "Redirect hop limit exceeded");
}

/**
 * Computes the absolute epoch-ms backoff_until_ms using the 6m -> 18m -> 60m ladder,
 * honoring numeric seconds or HTTP-date Retry-After headers clamped to [base, 60m].
 */
export function computeBackoffMs(
  consecutiveFailures: number,
  retryAfterHeader: string | null | undefined,
  nowMs: number,
): number {
  const stepIndex = Math.max(0, Math.min(BACKOFF_STEPS_MS.length - 1, Math.trunc(consecutiveFailures) - 1));
  const baseDelayMs = BACKOFF_STEPS_MS[stepIndex];
  const maxDelayMs = BACKOFF_STEPS_MS[BACKOFF_STEPS_MS.length - 1];

  let requestedDelayMs = 0;
  if (typeof retryAfterHeader === "string") {
    const trimmed = retryAfterHeader.trim();
    if (trimmed.length > 0) {
      if (DIGITS_ONLY_RE.test(trimmed)) {
        const seconds = Number(trimmed);
        if (Number.isFinite(seconds) && seconds >= 0) {
          requestedDelayMs = seconds * 1000;
        }
      } else {
        const targetMs = Date.parse(trimmed);
        if (Number.isFinite(targetMs)) {
          requestedDelayMs = Math.max(0, targetMs - nowMs);
        }
      }
    }
  }

  const boundedDelayMs = Math.min(maxDelayMs, Math.max(baseDelayMs, requestedDelayMs));
  return nowMs + boundedDelayMs;
}

/**
 * Executes async work over items with concurrency clamped to [1, MAX_CONCURRENCY (4)].
 * Preserves input ordering in the returned array.
 */
export async function mapWithConcurrency<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) {
    return [];
  }
  const effectiveLimit = Math.max(1, Math.min(MAX_CONCURRENCY, Math.trunc(limit)));
  const results = new Array<R>(items.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (true) {
      const idx = nextIndex;
      if (idx >= items.length) {
        return;
      }
      nextIndex += 1;
      results[idx] = await fn(items[idx], idx);
    }
  }

  const workers: Promise<void>[] = [];
  const workerCount = Math.min(effectiveLimit, items.length);
  for (let i = 0; i < workerCount; i += 1) {
    workers.push(worker());
  }
  await Promise.all(workers);
  return results;
}
