/**
 * SHA-256 delta-gated R2 publisher for EyeEh static artifacts.
 * Enforces invariant E5 (zero R2.list(); put() only when content digest or HTTP metadata changes).
 */

import { sha256Hex } from "./sanitize.ts";
import type { ArtifactDigestRow, R2LikeBucket } from "./types.ts";

export interface PublishArtifactItem {
  key: string;
  body: string;
  contentType: string;
  cacheControl: string;
}

export interface PublishResult {
  uploaded: string[];
  skipped: string[];
  updatedDigests: ArtifactDigestRow[];
  r2ClassA: number;
}

const UTF8_ENCODER = new TextEncoder();

/** Normalizes a published artifact path (e.g. "/v1/status.json") into an R2 object key ("v1/status.json"). */
export function computeR2Key(artifactPath: string): string {
  return artifactPath.replace(/^\/+/, "");
}

/**
 * Computes SHA-256 hex digest for each artifact and calls bucket.put() ONLY when missing
 * from existingDigests or when digest, Content-Type, or Cache-Control changed.
 */
export async function publishArtifactsDelta(
  bucket: R2LikeBucket,
  existingDigests: ReadonlyMap<string, ArtifactDigestRow>,
  artifacts: readonly PublishArtifactItem[],
  nowMs: number,
): Promise<PublishResult> {
  const uploaded: string[] = [];
  const skipped: string[] = [];
  const updatedDigests: ArtifactDigestRow[] = [];
  const publishedAtMs = Math.trunc(nowMs);

  for (const item of artifacts) {
    const key = computeR2Key(item.key);
    if (key.length === 0) {
      continue;
    }

    const digest = await sha256Hex(item.body);
    const prev = existingDigests.get(key);
    if (
      prev !== undefined &&
      prev.content_sha256 === digest &&
      prev.cache_control === item.cacheControl &&
      prev.content_type === item.contentType
    ) {
      skipped.push(key);
      continue;
    }

    await bucket.put(key, item.body, {
      httpMetadata: {
        contentType: item.contentType,
        cacheControl: item.cacheControl,
      },
    });

    const byteLength = UTF8_ENCODER.encode(item.body).byteLength;
    uploaded.push(key);
    updatedDigests.push({
      artifact_key: key,
      content_sha256: digest,
      cache_control: item.cacheControl,
      content_type: item.contentType,
      byte_length: byteLength,
      published_at_ms: publishedAtMs,
    });
  }

  return {
    uploaded,
    skipped,
    updatedDigests,
    r2ClassA: uploaded.length,
  };
}
