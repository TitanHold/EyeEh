/**
 * Validated service catalog and status display metadata for EyeEh.
 * Imports config/services.json directly using standard JSON import attributes.
 */

import rawCatalog from "../config/services.json" with { type: "json" };
import { ADAPTER_KINDS, ADVISORY_ADAPTER_KINDS, ASN_ROLES, PROBE_TYPES } from "./types.ts";
import { validateHttpsUrl } from "./sanitize.ts";
import type {
  AdapterKind,
  CanonicalStatus,
  ServiceConfig,
  ServicesCatalog,
  ShardIndex,
} from "./types.ts";

const EXPECTED_SCHEMA_VERSION = 4;
const EXPECTED_SERVICE_COUNT = 33;
const EXPECTED_SHARD_COUNT = 3;
const EXPECTED_PER_SHARD = 11;

const ADAPTER_SET: ReadonlySet<string> = new Set<string>(ADAPTER_KINDS);
const ADVISORY_ADAPTER_SET: ReadonlySet<string> = new Set<string>(ADVISORY_ADAPTER_KINDS);
const PROBE_TYPE_SET: ReadonlySet<string> = new Set<string>(PROBE_TYPES);
const ASN_ROLE_SET: ReadonlySet<string> = new Set<string>(ASN_ROLES);
const ALLOWED_PROBE_METHODS: ReadonlySet<string> = new Set(["GET", "HEAD", "OPTIONS"]);


const STATUS_PAGE_HOST_SUBSTRINGS = [
  "statuspage.io",
  "status.io",
  "cloudflarestatus.com",
  "githubstatus.com",
  "slack-status.com",
  "statusgator",
  "instatus",
  "betterstack",
  "zoomstatus.com",
  "shopifystatus.com",
  "issquareup.com",
] as const;

function isShardIndex(value: unknown): value is ShardIndex {
  return value === 0 || value === 1 || value === 2;
}

function isStatusPageHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower.startsWith("status.")) {
    return true;
  }
  return STATUS_PAGE_HOST_SUBSTRINGS.some((needle) => lower.includes(needle));
}

function validateProbeUrl(url: unknown, allowedHosts: readonly string[], label: string): void {
  if (typeof url !== "string" || url.length === 0) {
    throw new Error(`${label} must be a non-empty HTTPS URL string`);
  }
  const validated = validateHttpsUrl(url, allowedHosts);
  if (validated === null) {
    throw new Error(`${label} rejected by HTTPS allowlist: ${url}`);
  }
  const parsed = new URL(validated);
  if (isStatusPageHost(parsed.hostname)) {
    throw new Error(`${label} must not target a status-page host: ${parsed.hostname}`);
  }
}

const BYOS_MAX_SERVICES = 45;
const BYOS_MAX_PER_SHARD = 15;
const MAX_STATIC_FETCHES_PER_SHARD = 30;

export interface CatalogValidationOptions {
  readonly allowByos?: boolean;
}

function validateProbeTargetRules(
  cfg: Record<string, unknown>,
  allowedHosts: readonly string[],
  labelPrefix: string,
): void {
  validateProbeUrl(cfg.url, allowedHosts, `${labelPrefix}.url`);
  if (typeof cfg.method !== "string" || !ALLOWED_PROBE_METHODS.has(cfg.method)) {
    throw new Error(`${labelPrefix}.method invalid: ${String(cfg.method)}`);
  }
  if (!Array.isArray(cfg.expect_status) || cfg.expect_status.length === 0) {
    throw new Error(`${labelPrefix}.expect_status must be non-empty`);
  }
  if (
    cfg.method === "HEAD" &&
    (cfg.expect_body_contains !== undefined ||
      cfg.expect_json_keys !== undefined ||
      cfg.expect_json_nonempty !== undefined ||
      cfg.expect_json_equals !== undefined)
  ) {
    throw new Error(`${labelPrefix} HEAD probe cannot define body or JSON assertions`);
  }
  const hasExpectHeaders =
    typeof cfg.expect_headers === "object" &&
    cfg.expect_headers !== null &&
    !Array.isArray(cfg.expect_headers) &&
    Object.keys(cfg.expect_headers as Record<string, unknown>).length > 0;
  const expectsAuth = cfg.expect_status.some((st) => st === 401 || st === 403);
  if (
    expectsAuth &&
    typeof cfg.expect_content_type !== "string" &&
    typeof cfg.expect_body_contains !== "string" &&
    !hasExpectHeaders
  ) {
    throw new Error(
      `${labelPrefix} accepting 401/403 must declare expect_content_type, expect_body_contains, or expect_headers`,
    );
  }
}

function validateNetworkMetadata(slug: string, network: unknown, isByos: boolean): void {
  if (typeof network !== "object" || network === null) {
    throw new Error(`Service ${slug} missing network metadata object`);
  }
  const net = network as Record<string, unknown>;
  if (!Array.isArray(net.service_hosts) || net.service_hosts.length === 0) {
    throw new Error(`Service ${slug} network.service_hosts must be non-empty array`);
  }
  if (!Array.isArray(net.asns) || (!isByos && net.asns.length === 0)) {
    throw new Error(`Service ${slug} network.asns must be ${isByos ? "an array" : "non-empty array"}`);
  }
  for (const asnItem of net.asns) {
    if (typeof asnItem !== "object" || asnItem === null) {
      throw new Error(`Service ${slug} has invalid ASN entry`);
    }
    const a = asnItem as Record<string, unknown>;
    if (typeof a.asn !== "number" || !Number.isInteger(a.asn) || a.asn <= 0) {
      throw new Error(`Service ${slug} has invalid ASN number: ${String(a.asn)}`);
    }
    if (typeof a.holder !== "string" || a.holder.length === 0) {
      throw new Error(`Service ${slug} AS${String(a.asn)} missing holder`);
    }
    if (typeof a.role !== "string" || !ASN_ROLE_SET.has(a.role)) {
      throw new Error(`Service ${slug} AS${String(a.asn)} invalid role: ${String(a.role)}`);
    }
  }
  if (!Array.isArray(net.observed_prefixes) || (!isByos && net.observed_prefixes.length === 0)) {
    throw new Error(`Service ${slug} network.observed_prefixes must be ${isByos ? "an array" : "non-empty"}`);
  }
  if (!Array.isArray(net.authoritative_ns) || (!isByos && net.authoritative_ns.length === 0)) {
    throw new Error(`Service ${slug} network.authoritative_ns must be ${isByos ? "an array" : "non-empty"}`);
  }
  if (!Array.isArray(net.dns_cert_targets) || (!isByos && net.dns_cert_targets.length === 0)) {
    throw new Error(`Service ${slug} network.dns_cert_targets must be ${isByos ? "an array" : "non-empty"}`);
  }
  if (typeof net.bgp_monitor_ready !== "boolean") {
    throw new Error(`Service ${slug} network.bgp_monitor_ready must be boolean`);
  }
}

export function validateCatalog(
  input: unknown,
  options: CatalogValidationOptions = {},
): ServicesCatalog {
  if (typeof input !== "object" || input === null) {
    throw new Error("services.json must be a JSON object");
  }
  const obj = input as Record<string, unknown>;
  const isByos =
    options.allowByos === true ||
    (typeof obj.edition_profile === "object" &&
      obj.edition_profile !== null &&
      !Array.isArray(obj.edition_profile));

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
  if (!Array.isArray(obj.services)) {
    throw new Error("Expected services array");
  }
  if (isByos) {
    if (obj.services.length < 1 || obj.services.length > BYOS_MAX_SERVICES) {
      throw new Error(
        `BYOS catalog must define 1..${BYOS_MAX_SERVICES} services, got ${obj.services.length}`,
      );
    }
  } else if (obj.services.length !== EXPECTED_SERVICE_COUNT) {
    throw new Error(`Expected ${EXPECTED_SERVICE_COUNT} services, got ${obj.services.length}`);
  }

  const seenSlugs = new Set<string>();
  const shardCounts: [number, number, number] = [0, 0, 0];
  const shardFetches: [number, number, number] = [0, 0, 0];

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
    const allowedHosts = Array.isArray(svc.allowed_hosts)
      ? svc.allowed_hosts.filter((h): h is string => typeof h === "string")
      : [];
    const adapter = svc.adapter as AdapterKind;

    if (adapter === "official_link_only") {
      if (svc.probe_config !== null || svc.probe_endpoint !== null || svc.probe_type !== null) {
        throw new Error(`official_link_only service ${slug} must have null probe fields`);
      }
    } else {
      if (typeof svc.probe_type !== "string" || !PROBE_TYPE_SET.has(svc.probe_type)) {
        throw new Error(`Service ${slug} has invalid probe_type: ${String(svc.probe_type)}`);
      }
      if (typeof svc.probe_config !== "object" || svc.probe_config === null) {
        throw new Error(`platform_probe service ${slug} missing probe_config`);
      }
      const cfg = svc.probe_config as Record<string, unknown>;
      validateProbeTargetRules(cfg, allowedHosts, `${slug}.probe_config`);
      if (svc.probe_endpoint !== cfg.url) {
        throw new Error(`Service ${slug} probe_endpoint must match probe_config.url`);
      }
      shardFetches[svc.shard] += 1;
      if (cfg.secondary_url !== undefined) {
        validateProbeUrl(cfg.secondary_url, allowedHosts, `${slug}.probe_config.secondary_url`);
        shardFetches[svc.shard] += 1;
      }
      if (cfg.confirm !== undefined) {
        if (typeof cfg.confirm !== "object" || cfg.confirm === null || Array.isArray(cfg.confirm)) {
          throw new Error(`Service ${slug} probe_config.confirm must be an object`);
        }
        validateProbeTargetRules(
          cfg.confirm as Record<string, unknown>,
          allowedHosts,
          `${slug}.probe_config.confirm`,
        );
      }
    }

    validateNetworkMetadata(slug, svc.network, isByos);

    if (svc.sector_tags !== undefined) {
      if (
        !Array.isArray(svc.sector_tags) ||
        !svc.sector_tags.every((t) => typeof t === "string" && t.length > 0)
      ) {
        throw new Error(`Service ${slug} sector_tags must be an array of non-empty strings`);
      }
    }
    if (svc.ca_cloud_regions !== undefined) {
      if (
        !Array.isArray(svc.ca_cloud_regions) ||
        !svc.ca_cloud_regions.every((r) => typeof r === "string" && r.length > 0)
      ) {
        throw new Error(`Service ${slug} ca_cloud_regions must be an array of non-empty strings`);
      }
    }

    if (svc.advisory_config !== null && svc.advisory_config !== undefined) {
      if (typeof svc.advisory_config !== "object") {
        throw new Error(`Service ${slug} advisory_config must be object or null`);
      }
      const adv = svc.advisory_config as Record<string, unknown>;
      if (typeof adv.adapter !== "string" || !ADVISORY_ADAPTER_SET.has(adv.adapter)) {
        throw new Error(`Service ${slug} invalid advisory_config.adapter: ${String(adv.adapter)}`);
      }
      if (typeof adv.url !== "string" || validateHttpsUrl(adv.url, allowedHosts) === null) {
        throw new Error(`Service ${slug} advisory_config.url rejected by HTTPS allowlist`);
      }
      shardFetches[svc.shard] += 2;
    }
  }

  if (isByos) {
    for (let s = 0; s < EXPECTED_SHARD_COUNT; s += 1) {
      if (shardCounts[s] > BYOS_MAX_PER_SHARD) {
        throw new Error(
          `BYOS shard ${s} has ${shardCounts[s]} services (max ${BYOS_MAX_PER_SHARD})`,
        );
      }
      if (shardFetches[s] > MAX_STATIC_FETCHES_PER_SHARD) {
        throw new Error(
          `BYOS shard ${s} has ${shardFetches[s]} static fetches (max ${MAX_STATIC_FETCHES_PER_SHARD})`,
        );
      }
    }
  } else if (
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
