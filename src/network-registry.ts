/**
 * Validated Canadian ISP, backbone, DNS resolver, and critical infrastructure ASN registry.
 * Every ASN in config/canadian-networks.json is verified against RIPEstat as-overview.
 */

import rawRegistry from "../config/canadian-networks.json" with { type: "json" };

import { validateHttpsUrl } from "./sanitize.ts";

export const CANADIAN_NETWORK_TIERS = [
  "national",
  "regional",
  "independent",
  "satellite_infra",
] as const;

export type CanadianNetworkTier = (typeof CANADIAN_NETWORK_TIERS)[number];

export const PROVINCE_CODES = [
  "BC",
  "AB",
  "SK",
  "MB",
  "ON",
  "QC",
  "NB",
  "NS",
  "PE",
  "NL",
  "YT",
  "NT",
  "NU",
] as const;

export type ProvinceCode = (typeof PROVINCE_CODES)[number];

export interface CanadianNetworkEntry {
  readonly asn: number;
  readonly slug: string;
  readonly name: string;
  readonly tier: CanadianNetworkTier;
  readonly region: string;
  readonly provinces: readonly ProvinceCode[];
  readonly notes: string;
}

export interface DnsResolverProbeEntry {
  readonly key: string;
  readonly label: string;
  readonly provider: string;
  readonly endpoint_url: string;
  readonly protocol: "doh_json" | "doh_wire";
  readonly target_qname: string;
  readonly target_qtype: string;
  readonly allowed_hosts: readonly string[];
}

export interface CanadianNetworksConfig {
  readonly schema_version: 1;
  readonly country: "CA";
  readonly networks: readonly CanadianNetworkEntry[];
  readonly dns_resolvers: readonly DnsResolverProbeEntry[];
}

const TIER_SET = new Set<string>(CANADIAN_NETWORK_TIERS);
const PROVINCE_SET = new Set<string>(PROVINCE_CODES);
const MAX_DOH_RESOLVERS = 4;

function validateRegistry(input: unknown): CanadianNetworksConfig {
  if (typeof input !== "object" || input === null) {
    throw new Error("canadian-networks.json must be an object");
  }
  const obj = input as Record<string, unknown>;
  if (obj.schema_version !== 1 || obj.country !== "CA") {
    throw new Error("canadian-networks.json must have schema_version=1 and country=CA");
  }
  if (!Array.isArray(obj.networks) || obj.networks.length < 15) {
    throw new Error("canadian-networks.json must define >= 15 Canadian networks");
  }
  const seenAsns = new Set<number>();
  const seenSlugs = new Set<string>();
  for (const item of obj.networks) {
    if (typeof item !== "object" || item === null) {
      throw new Error("Invalid network entry");
    }
    const n = item as Record<string, unknown>;
    if (typeof n.asn !== "number" || !Number.isInteger(n.asn) || n.asn <= 0) {
      throw new Error(`Invalid ASN in canadian-networks.json: ${String(n.asn)}`);
    }
    if (seenAsns.has(n.asn)) {
      throw new Error(`Duplicate ASN in canadian-networks.json: AS${n.asn}`);
    }
    seenAsns.add(n.asn);
    if (typeof n.slug !== "string" || !n.slug || seenSlugs.has(n.slug)) {
      throw new Error(`Invalid or duplicate slug for AS${n.asn}`);
    }
    seenSlugs.add(n.slug);
    if (typeof n.tier !== "string" || !TIER_SET.has(n.tier)) {
      throw new Error(`Invalid tier for AS${n.asn}: ${String(n.tier)}`);
    }
    if (!Array.isArray(n.provinces) || n.provinces.length === 0) {
      throw new Error(`AS${n.asn} must define non-empty provinces array`);
    }
    const seenProv = new Set<string>();
    for (const p of n.provinces) {
      if (typeof p !== "string" || !PROVINCE_SET.has(p) || seenProv.has(p)) {
        throw new Error(`Invalid or duplicate province code for AS${n.asn}: ${String(p)}`);
      }
      seenProv.add(p);
    }
  }
  if (!Array.isArray(obj.dns_resolvers) || obj.dns_resolvers.length === 0) {
    throw new Error("canadian-networks.json must define dns_resolvers");
  }
  if (obj.dns_resolvers.length > MAX_DOH_RESOLVERS) {
    throw new Error(`canadian-networks.json must define <= ${MAX_DOH_RESOLVERS} dns_resolvers`);
  }
  const seenResolverKeys = new Set<string>();
  for (const item of obj.dns_resolvers) {
    if (typeof item !== "object" || item === null) {
      throw new Error("Invalid dns_resolvers entry");
    }
    const r = item as Record<string, unknown>;
    if (typeof r.key !== "string" || !r.key || seenResolverKeys.has(r.key)) {
      throw new Error(`Invalid or duplicate resolver key: ${String(r.key)}`);
    }
    seenResolverKeys.add(r.key);
    if (r.protocol !== "doh_json" && r.protocol !== "doh_wire") {
      throw new Error(`Invalid resolver protocol for ${r.key}: ${String(r.protocol)}`);
    }
    if (!Array.isArray(r.allowed_hosts) || r.allowed_hosts.length === 0) {
      throw new Error(`Resolver ${r.key} must define non-empty allowed_hosts`);
    }
    const hosts = r.allowed_hosts.filter((h): h is string => typeof h === "string" && h.length > 0);
    if (hosts.length !== r.allowed_hosts.length) {
      throw new Error(`Resolver ${r.key} contains invalid allowed_hosts entry`);
    }
    if (typeof r.endpoint_url !== "string" || validateHttpsUrl(r.endpoint_url, hosts) === null) {
      throw new Error(`Resolver ${r.key} endpoint_url rejected by HTTPS allowlist`);
    }
  }
  return input as CanadianNetworksConfig;
}

export const CANADIAN_NETWORKS_CONFIG: CanadianNetworksConfig = validateRegistry(rawRegistry);
export const CANADIAN_NETWORKS: readonly CanadianNetworkEntry[] = CANADIAN_NETWORKS_CONFIG.networks;
export const CANADIAN_NETWORKS_BY_ASN: ReadonlyMap<number, CanadianNetworkEntry> = new Map(
  CANADIAN_NETWORKS.map((n) => [n.asn, n]),
);
export const CANADIAN_NETWORKS_BY_PROVINCE: ReadonlyMap<ProvinceCode, readonly CanadianNetworkEntry[]> = new Map(
  PROVINCE_CODES.map((code) => [
    code,
    CANADIAN_NETWORKS.filter((n) => n.provinces.includes(code)),
  ]),
);
export const DNS_RESOLVER_PROBES: readonly DnsResolverProbeEntry[] = CANADIAN_NETWORKS_CONFIG.dns_resolvers;

export interface AsnExternalLinks {
  readonly bgp_he: string;
  readonly radar: string;
  readonly ripestat: string;
  readonly peeringdb: string;
  readonly bgp_tools: string;
  readonly ioda: string;
  readonly ripe_atlas: string;
}

/** Builds verified HTTPS external research deep-links for an ASN (never scrapes bgp.he.net). */
export function buildAsnExternalLinks(asn: number): AsnExternalLinks {
  const safeAsn = Math.max(1, Math.trunc(asn));
  return {
    bgp_he: `https://bgp.he.net/AS${safeAsn}`,
    radar: `https://radar.cloudflare.com/as${safeAsn}`,
    ripestat: `https://stat.ripe.net/app/launchpad/AS${safeAsn}`,
    peeringdb: `https://www.peeringdb.com/asn/${safeAsn}`,
    bgp_tools: `https://bgp.tools/as/${safeAsn}`,
    ioda: `https://ioda.inetintel.cc.gatech.edu/asn/${safeAsn}`,
    ripe_atlas: `https://atlas.ripe.net/probes/?search=${safeAsn}`,
  };
}
