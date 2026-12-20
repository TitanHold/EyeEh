/**
 * Validated service catalog and status display metadata for EyeEh.
 * Imports config/services.json directly using standard JSON import attributes.
 */

import rawCatalog from "../config/services.json" with { type: "json" };
import { ADAPTER_KINDS } from "./types.ts";
import type {
  AdapterKind,
  CanonicalStatus,
  ServiceConfig,
  ServicesCatalog,
  ShardIndex,
} from "./types.ts";

const EXPECTED_SCHEMA_VERSION = 2;
const EXPECTED_SERVICE_COUNT = 33;
const EXPECTED_SHARD_COUNT = 3;
const EXPECTED_PER_SHARD = 11;

const ADAPTER_SET: ReadonlySet<string> = new Set<string>(ADAPTER_KINDS);

function isShardIndex(value: unknown): value is ShardIndex {
  return value === 0 || value === 1 || value === 2;
}

function validateCatalog(input: unknown): ServicesCatalog {
  if (typeof input !== "object" || input === null) {
    throw new Error("services.json must be a JSON object");
  }
  const obj = input as Record<string, unknown>;
  if (obj.schema_version !== EXPECTED_SCHEMA_VERSION) {
    throw new Error(
      `Expected schema_version ${EXPECTED_SCHEMA_VERSION}, got ${String(obj.schema_version)}`,
    );
  }
  if (obj.shard_count !== EXPECTED_SHARD_COUNT) {
    throw new Error(
      `Expected shard_count ${EXPECTED_SHARD_COUNT}, got ${String(obj.shard_count)}`,
    );
  }
  if (!Array.isArray(obj.services) || obj.services.length !== EXPECTED_SERVICE_COUNT) {
    const count = Array.isArray(obj.services) ? obj.services.length : "non-array";
    throw new Error(`Expected ${EXPECTED_SERVICE_COUNT} services, got ${String(count)}`);
  }

  const seenSlugs = new Set<string>();
  const shardCounts: [number, number, number] = [0, 0, 0];

  for (const item of obj.services) {
    if (typeof item !== "object" || item === null) {
      throw new Error("Service entry must be an object");
    }
    const svc = item as Record<string, unknown>;
    const slug = svc.slug;
    if (typeof slug !== "string" || slug.length === 0) {
      throw new Error("Service entry missing valid slug");
    }
    if (seenSlugs.has(slug)) {
      throw new Error(`Duplicate service slug: ${slug}`);
    }
    seenSlugs.add(slug);

    if (!isShardIndex(svc.shard)) {
      throw new Error(`Invalid shard for ${slug}: ${String(svc.shard)}`);
    }
    shardCounts[svc.shard] += 1;

    if (typeof svc.adapter !== "string" || !ADAPTER_SET.has(svc.adapter)) {
      throw new Error(`Invalid adapter for ${slug}: ${String(svc.adapter)}`);
    }
    const adapter = svc.adapter as AdapterKind;
    if (adapter === "official_link_only") {
      if (svc.feed_url !== null || svc.incidents_url !== null) {
        throw new Error(`official_link_only service ${slug} must have null feed/incidents URLs`);
      }
    } else if (typeof svc.feed_url !== "string" || svc.feed_url.length === 0) {
      throw new Error(`Polled service ${slug} missing feed_url`);
    }
  }

  if (
    shardCounts[0] !== EXPECTED_PER_SHARD ||
    shardCounts[1] !== EXPECTED_PER_SHARD ||
    shardCounts[2] !== EXPECTED_PER_SHARD
  ) {
    throw new Error(
      `Expected shard counts ${EXPECTED_PER_SHARD}/${EXPECTED_PER_SHARD}/${EXPECTED_PER_SHARD}, got ${shardCounts.join("/")}`,
    );
  }

  return input as ServicesCatalog;
}

export const CATALOG: ServicesCatalog = validateCatalog(rawCatalog);

export const SERVICES: readonly ServiceConfig[] = CATALOG.services;

export const SERVICES_BY_SLUG: ReadonlyMap<string, ServiceConfig> = new Map(
  SERVICES.map((svc) => [svc.slug, svc]),
);

/** Returns the deterministic 11 services assigned to shard 0, 1, or 2. */
export function getShardServices(shard: number): ServiceConfig[] {
  const normalized = ((Math.trunc(shard) % EXPECTED_SHARD_COUNT) + EXPECTED_SHARD_COUNT) % EXPECTED_SHARD_COUNT;
  return SERVICES.filter((svc) => svc.shard === normalized);
}

/** Severity ranking used for rollup worst_status and global status calculation. */
export const STATUS_RANK: Readonly<Record<CanonicalStatus, number>> = {
  link_only: 0,
  operational: 1,
  unknown: 2,
  maintenance: 3,
  degraded: 4,
  partial_outage: 5,
  major_outage: 6,
};

/** Fixed trusted status labels (used for SVG badges and public snapshots). */
export const STATUS_LABELS: Readonly<Record<CanonicalStatus, string>> = {
  operational: "Operational",
  degraded: "Degraded",
  partial_outage: "Partial Outage",
  major_outage: "Major Outage",
  maintenance: "Maintenance",
  unknown: "Unknown",
  link_only: "See vendor",
};

/** WCAG-verified foreground/background badge color pairs. */
export const STATUS_COLORS: Readonly<
  Record<CanonicalStatus, { readonly bg: string; readonly fg: string }>
> = {
  operational: { bg: "#15803d", fg: "#ffffff" },
  degraded: { bg: "#eab308", fg: "#0f172a" },
  partial_outage: { bg: "#c2410c", fg: "#ffffff" },
  major_outage: { bg: "#b91c1c", fg: "#ffffff" },
  maintenance: { bg: "#1d4ed8", fg: "#ffffff" },
  unknown: { bg: "#475569", fg: "#ffffff" },
  link_only: { bg: "#334155", fg: "#ffffff" },
};
