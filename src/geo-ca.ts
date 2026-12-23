/**
 * Canonical Canadian geography (10 provinces + 3 territories), cloud-region
 * mapping, Cloudflare Canadian PoP mapping, and deterministic province-level
 * ISP/access aggregation for EyeEh.
 *
 * Pure zero-I/O module; Node 22+ native-TS-strippable syntax only.
 */

import type { NetworkHealthStatus } from "./types.ts";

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
export type ProvinceKind = "province" | "territory";
export type ProvinceStatus = NetworkHealthStatus | "no_data";
export type IspTier = "national" | "regional" | "independent" | "satellite_infra";

const PROVINCE_CODE_SET: ReadonlySet<string> = new Set<string>(PROVINCE_CODES);

export function isProvinceCode(value: unknown): value is ProvinceCode {
  return typeof value === "string" && PROVINCE_CODE_SET.has(value);
}

export interface ProvinceMeta {
  readonly code: ProvinceCode;
  readonly kind: ProvinceKind;
  readonly name_en: string;
  readonly name_fr: string;
  readonly cloud_regions: readonly string[];
  readonly cf_pops: readonly string[];
}

export const CANADIAN_PROVINCES: readonly ProvinceMeta[] = [
  {
    code: "BC",
    kind: "province",
    name_en: "British Columbia",
    name_fr: "Colombie-Britannique",
    cloud_regions: ["aws:ca-west-1", "azure:canadacentral", "gcp:northamerica-northeast2"],
    cf_pops: ["YVR"],
  },
  {
    code: "AB",
    kind: "province",
    name_en: "Alberta",
    name_fr: "Alberta",
    cloud_regions: ["aws:ca-west-1", "azure:canadacentral"],
    cf_pops: ["YYC"],
  },
  {
    code: "SK",
    kind: "province",
    name_en: "Saskatchewan",
    name_fr: "Saskatchewan",
    cloud_regions: ["aws:ca-west-1", "azure:canadacentral"],
    cf_pops: ["YXE"],
  },
  {
    code: "MB",
    kind: "province",
    name_en: "Manitoba",
    name_fr: "Manitoba",
    cloud_regions: ["aws:ca-west-1", "aws:ca-central-1", "azure:canadacentral"],
    cf_pops: ["YWG"],
  },
  {
    code: "ON",
    kind: "province",
    name_en: "Ontario",
    name_fr: "Ontario",
    cloud_regions: ["azure:canadacentral", "gcp:northamerica-northeast2", "aws:ca-central-1"],
    cf_pops: ["YYZ", "YOW"],
  },
  {
    code: "QC",
    kind: "province",
    name_en: "Quebec",
    name_fr: "Qu\u00e9bec",
    cloud_regions: ["aws:ca-central-1", "azure:canadaeast", "gcp:northamerica-northeast1"],
    cf_pops: ["YUL"],
  },
  {
    code: "NB",
    kind: "province",
    name_en: "New Brunswick",
    name_fr: "Nouveau-Brunswick",
    cloud_regions: ["aws:ca-central-1", "azure:canadaeast", "gcp:northamerica-northeast1"],
    cf_pops: ["YHZ", "YUL"],
  },
  {
    code: "NS",
    kind: "province",
    name_en: "Nova Scotia",
    name_fr: "Nouvelle-\u00c9cosse",
    cloud_regions: ["aws:ca-central-1", "azure:canadaeast", "gcp:northamerica-northeast1"],
    cf_pops: ["YHZ"],
  },
  {
    code: "PE",
    kind: "province",
    name_en: "Prince Edward Island",
    name_fr: "\u00cele-du-Prince-\u00c9douard",
    cloud_regions: ["aws:ca-central-1", "azure:canadaeast", "gcp:northamerica-northeast1"],
    cf_pops: ["YHZ"],
  },
  {
    code: "NL",
    kind: "province",
    name_en: "Newfoundland and Labrador",
    name_fr: "Terre-Neuve-et-Labrador",
    cloud_regions: ["aws:ca-central-1", "azure:canadaeast", "gcp:northamerica-northeast1"],
    cf_pops: ["YHZ", "YUL"],
  },
  {
    code: "YT",
    kind: "territory",
    name_en: "Yukon",
    name_fr: "Yukon",
    cloud_regions: ["aws:ca-west-1", "azure:canadacentral"],
    cf_pops: ["YVR", "YYC"],
  },
  {
    code: "NT",
    kind: "territory",
    name_en: "Northwest Territories",
    name_fr: "Territoires du Nord-Ouest",
    cloud_regions: ["aws:ca-west-1", "azure:canadacentral"],
    cf_pops: ["YYC"],
  },
  {
    code: "NU",
    kind: "territory",
    name_en: "Nunavut",
    name_fr: "Nunavut",
    cloud_regions: ["aws:ca-central-1", "azure:canadacentral"],
    cf_pops: ["YOW", "YUL", "YYZ"],
  },
];

export const PROVINCE_BY_CODE: ReadonlyMap<ProvinceCode, ProvinceMeta> = new Map(
  CANADIAN_PROVINCES.map((p) => [p.code, p]),
);

export interface CloudRegionMeta {
  readonly key: string;
  readonly provider_slug: string;
  readonly region_code: string;
  readonly label: string;
  readonly province: ProvinceCode;
  readonly served_provinces: readonly ProvinceCode[];
}

export const CLOUD_REGIONS_CA: readonly CloudRegionMeta[] = [
  {
    key: "aws:ca-central-1",
    provider_slug: "aws",
    region_code: "ca-central-1",
    label: "AWS Canada Central (Montr\u00e9al)",
    province: "QC",
    served_provinces: ["QC", "ON", "NB", "NS", "PE", "NL", "NU"],
  },
  {
    key: "aws:ca-west-1",
    provider_slug: "aws",
    region_code: "ca-west-1",
    label: "AWS Canada West (Calgary)",
    province: "AB",
    served_provinces: ["AB", "BC", "SK", "MB", "YT", "NT"],
  },
  {
    key: "gcp:northamerica-northeast1",
    provider_slug: "google-cloud",
    region_code: "northamerica-northeast1",
    label: "Google Cloud Montr\u00e9al",
    province: "QC",
    served_provinces: ["QC", "NB", "NS", "PE", "NL"],
  },
  {
    key: "gcp:northamerica-northeast2",
    provider_slug: "google-cloud",
    region_code: "northamerica-northeast2",
    label: "Google Cloud Toronto",
    province: "ON",
    served_provinces: ["ON", "MB", "BC", "NU"],
  },
  {
    key: "azure:canadacentral",
    provider_slug: "microsoft-azure",
    region_code: "canadacentral",
    label: "Azure Canada Central (Toronto)",
    province: "ON",
    served_provinces: ["ON", "MB", "SK", "AB", "BC", "YT", "NT", "NU"],
  },
  {
    key: "azure:canadaeast",
    provider_slug: "microsoft-azure",
    region_code: "canadaeast",
    label: "Azure Canada East (Qu\u00e9bec City)",
    province: "QC",
    served_provinces: ["QC", "NB", "NS", "PE", "NL"],
  },
];

export const CLOUD_REGION_BY_KEY: ReadonlyMap<string, CloudRegionMeta> = new Map(
  CLOUD_REGIONS_CA.map((r) => [r.key, r]),
);

export const CLOUD_REGION_PROVINCE: Readonly<Record<string, ProvinceCode>> = Object.freeze(
  Object.fromEntries(CLOUD_REGIONS_CA.map((r) => [r.key, r.province])) as Record<string, ProvinceCode>,
);

export const CF_COLO_PROVINCE: Readonly<Record<string, ProvinceCode>> = Object.freeze({
  YVR: "BC",
  YYC: "AB",
  YXE: "SK",
  YWG: "MB",
  YYZ: "ON",
  YOW: "ON",
  YUL: "QC",
  YHZ: "NS",
});

const FILTER_TO_CLOUD_REGION: Readonly<Record<string, string>> = Object.freeze({
  "ca-central-1": "aws:ca-central-1",
  "ca-west-1": "aws:ca-west-1",
  "northamerica-northeast1": "gcp:northamerica-northeast1",
  "northamerica-northeast2": "gcp:northamerica-northeast2",
  "canada central": "azure:canadacentral",
  canadacentral: "azure:canadacentral",
  "canada east": "azure:canadaeast",
  canadaeast: "azure:canadaeast",
});

/**
 * Normalizes explicit ca_cloud_regions entries or infers canonical Canadian
 * cloud region keys from service region_filters.
 */
export function resolveCloudRegionKeys(
  explicitRegions: readonly string[] | undefined,
  regionFilters: readonly string[] | undefined,
): string[] {
  const seen = new Set<string>();
  const out: string[] = [];

  if (explicitRegions) {
    for (const raw of explicitRegions) {
      const key = raw.trim().toLowerCase();
      if (CLOUD_REGION_BY_KEY.has(key) && !seen.has(key)) {
        seen.add(key);
        out.push(key);
      }
    }
  }

  if (out.length === 0 && regionFilters) {
    for (const raw of regionFilters) {
      const normalized = raw.trim().toLowerCase();
      const mapped = FILTER_TO_CLOUD_REGION[normalized];
      if (mapped && !seen.has(mapped)) {
        seen.add(mapped);
        out.push(mapped);
      }
    }
  }

  return out;
}

export interface IspGeoObservation {
  readonly asn: number;
  readonly name: string;
  readonly tier: IspTier;
  readonly status: NetworkHealthStatus;
  readonly provinces?: readonly ProvinceCode[];
  readonly updated_at_ms?: number | null;
}

export interface ImpairedIspSummary {
  readonly asn: number;
  readonly name: string;
  readonly tier: IspTier;
  readonly status: NetworkHealthStatus;
  readonly provinces: ProvinceCode[];
}

export interface ProvinceImpact {
  readonly code: ProvinceCode;
  readonly name_en: string;
  readonly name_fr: string;
  readonly status: ProvinceStatus;
  readonly isps_total: number;
  readonly isps_measured: number;
  readonly isps_impaired: number;
  readonly impaired_asns: number[];
  readonly impaired_isps: ImpairedIspSummary[];
  readonly cloud_regions_impaired: string[];
  readonly services_at_risk: number;
  readonly summary: string;
}

export interface AggregateProvinceOptions {
  readonly asnProvinces?: ReadonlyMap<number, readonly ProvinceCode[]>;
  readonly cloudRegionsImpaired?: readonly string[];
  readonly servicesAtRiskByProvince?: ReadonlyMap<ProvinceCode, number>;
}

const NET_STATUS_RANK: Readonly<Record<NetworkHealthStatus, number>> = {
  unknown: 0,
  operational: 1,
  degraded: 2,
  partial_outage: 3,
  major_outage: 4,
};

function isImpairedNetworkStatus(status: NetworkHealthStatus): boolean {
  return status === "degraded" || status === "partial_outage" || status === "major_outage";
}

function getEffectiveProvinces(
  isp: IspGeoObservation,
  asnProvinces?: ReadonlyMap<number, readonly ProvinceCode[]>,
): ProvinceCode[] {
  const source = isp.provinces && isp.provinces.length > 0 ? isp.provinces : asnProvinces?.get(isp.asn);
  if (!source || source.length === 0) {
    return [];
  }
  const seen = new Set<ProvinceCode>();
  const valid: ProvinceCode[] = [];
  for (const code of source) {
    if (isProvinceCode(code) && !seen.has(code)) {
      seen.add(code);
      valid.push(code);
    }
  }
  return valid;
}

function deriveProvinceStatus(measured: readonly IspGeoObservation[]): ProvinceStatus {
  if (measured.length === 0) {
    return "no_data";
  }

  let majorCount = 0;
  let partialCount = 0;
  let degradedCount = 0;
  let hasPrimaryMajor = false;
  let hasPrimaryPartial = false;

  for (const isp of measured) {
    const isPrimaryTier = isp.tier === "national" || isp.tier === "regional";
    if (isp.status === "major_outage") {
      majorCount += 1;
      if (isPrimaryTier) hasPrimaryMajor = true;
    } else if (isp.status === "partial_outage") {
      partialCount += 1;
      if (isPrimaryTier) hasPrimaryPartial = true;
    } else if (isp.status === "degraded") {
      degradedCount += 1;
    }
  }

  if (hasPrimaryMajor || majorCount >= 2 || (majorCount > 0 && majorCount * 2 >= measured.length)) {
    return "major_outage";
  }
  if (hasPrimaryPartial || majorCount > 0 || partialCount >= 2 || (partialCount > 0 && partialCount * 2 >= measured.length)) {
    return "partial_outage";
  }
  if (partialCount > 0 || degradedCount > 0) {
    return "degraded";
  }
  return "operational";
}

function buildProvinceSummary(
  status: ProvinceStatus,
  ispsMeasured: number,
  ispsImpaired: number,
  impairedAsns: readonly number[],
  cloudRegionsImpaired: readonly string[],
): string {
  if (status === "no_data") {
    if (cloudRegionsImpaired.length > 0) {
      return `No measured ISP telemetry; cloud region impact (${cloudRegionsImpaired.join(", ")})`;
    }
    return "No measured ISP telemetry";
  }
  if (ispsImpaired === 0) {
    const base = `All ${ispsMeasured} measured ISP${ispsMeasured === 1 ? "" : "s"} operational`;
    if (cloudRegionsImpaired.length > 0) {
      return `${base}; cloud region impact (${cloudRegionsImpaired.join(", ")})`;
    }
    return base;
  }
  const asnPreview = impairedAsns
    .slice(0, 3)
    .map((a) => `AS${a}`)
    .join(", ");
  const more = impairedAsns.length > 3 ? ` +${impairedAsns.length - 3}` : "";
  const base = `${ispsImpaired} of ${ispsMeasured} measured ISP${ispsMeasured === 1 ? "" : "s"} impaired (${asnPreview}${more})`;
  if (cloudRegionsImpaired.length > 0) {
    return `${base}; cloud region impact (${cloudRegionsImpaired.join(", ")})`;
  }
  return base;
}

/**
 * Deterministically aggregates ISP BGP/telemetry rows and impaired Canadian cloud
 * regions into a fixed 13-element ProvinceImpact array (BC..NU).
 * Rule: isps_measured === 0 -> status "no_data" (never "operational").
 */
export function aggregateProvinceImpacts(
  isps: readonly IspGeoObservation[],
  options: AggregateProvinceOptions = {},
): ProvinceImpact[] {
  const byProvince = new Map<ProvinceCode, Array<{ isp: IspGeoObservation; provinces: ProvinceCode[] }>>();
  for (const code of PROVINCE_CODES) {
    byProvince.set(code, []);
  }

  for (const isp of isps) {
    const provs = getEffectiveProvinces(isp, options.asnProvinces);
    for (const code of provs) {
      byProvince.get(code)?.push({ isp, provinces: provs });
    }
  }

  const impairedRegionsSet = new Set<string>(
    (options.cloudRegionsImpaired ?? [])
      .map((r) => r.trim().toLowerCase())
      .filter((r) => CLOUD_REGION_BY_KEY.has(r)),
  );

  return CANADIAN_PROVINCES.map((meta) => {
    const mapped = byProvince.get(meta.code) ?? [];
    const measured = mapped.filter((entry) => entry.isp.status !== "unknown");
    const impaired = measured
      .filter((entry) => isImpairedNetworkStatus(entry.isp.status))
      .sort((a, b) => {
        const rankDiff = NET_STATUS_RANK[b.isp.status] - NET_STATUS_RANK[a.isp.status];
        return rankDiff !== 0 ? rankDiff : a.isp.asn - b.isp.asn;
      });

    const impairedAsns = impaired.map((entry) => entry.isp.asn);
    const impairedIsps: ImpairedIspSummary[] = impaired.map((entry) => ({
      asn: entry.isp.asn,
      name: entry.isp.name,
      tier: entry.isp.tier,
      status: entry.isp.status,
      provinces: [...entry.provinces],
    }));

    const cloudRegionsImpaired = meta.cloud_regions.filter((key) => impairedRegionsSet.has(key));
    const status = deriveProvinceStatus(measured.map((entry) => entry.isp));
    const servicesAtRisk = Math.max(0, Math.trunc(options.servicesAtRiskByProvince?.get(meta.code) ?? 0));

    return {
      code: meta.code,
      name_en: meta.name_en,
      name_fr: meta.name_fr,
      status,
      isps_total: mapped.length,
      isps_measured: measured.length,
      isps_impaired: impaired.length,
      impaired_asns: impairedAsns,
      impaired_isps: impairedIsps,
      cloud_regions_impaired: cloudRegionsImpaired,
      services_at_risk: servicesAtRisk,
      summary: buildProvinceSummary(
        status,
        measured.length,
        impaired.length,
        impairedAsns,
        cloudRegionsImpaired,
      ),
    };
  });
}
