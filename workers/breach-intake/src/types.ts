export interface D1Meta {
  rows_read?: number;
  rows_written?: number;
  changes?: number;
}

export interface D1Result<T = Record<string, unknown>> {
  success: boolean;
  results: T[];
  meta?: D1Meta;
}

export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
}

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  batch<T = Record<string, unknown>>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]>;
}

export interface Env {
  DB: D1Database;
  POW_SECRET: string;
  ADMIN_TOKEN?: string;
  POW_DIFFICULTY_BITS?: string;
  POW_TTL_SECONDS?: string;
  MAX_BODY_BYTES?: string;
  ALLOWED_ORIGIN?: string;
}

export type TipSector =
  | "financial-services"
  | "healthcare"
  | "retail-hospitality"
  | "public-sector"
  | "logistics-supply-chain"
  | "professional-services"
  | "telecom-msp"
  | "education-research"
  | "energy-utilities"
  | "saas-digital-commerce"
  | "other";

export type TipJurisdiction =
  | "CA"
  | "BC"
  | "AB"
  | "SK"
  | "MB"
  | "ON"
  | "QC"
  | "NB"
  | "NS"
  | "PE"
  | "NL"
  | "YT"
  | "NT"
  | "NU";

export type IncidentCategory =
  | "confirmed_breach"
  | "suspected_exposure"
  | "ransomware_claim"
  | "regulator_notice"
  | "vulnerability_disclosure";

export type TipSeverity = "low" | "medium" | "high" | "critical";

export type ReporterRole =
  | "affected_individual"
  | "employee_whistleblower"
  | "security_researcher"
  | "organization_representative"
  | "journalist"
  | "public_observer";

export type TipChannel = "private_triage" | "private_sensitive";

export type TipStatus =
  | "staged"
  | "reviewing"
  | "verified"
  | "duplicate"
  | "rejected"
  | "published";

export interface BreachTipSubmission {
  entity_name: string;
  entity_domain: string | null;
  sector_slug: TipSector;
  jurisdiction: TipJurisdiction;
  incident_category: IncidentCategory;
  severity: TipSeverity;
  incident_date: string | null;
  summary: string;
  affected_data_types: string[];
  evidence_urls: string[];
  reporter_role: ReporterRole;
  reporter_contact: string | null;
  pow: {
    challenge_token: string;
    nonce: string;
  };
}

export interface ObservedClientTelemetry {
  transport: "rest" | "mcp";
  user_agent: string | null;
  accept: string | null;
  cf_asn: number | null;
  cf_as_org: string | null;
  cf_country: string | null;
  cf_colo: string | null;
  cf_http_protocol: string | null;
  cf_tls_version: string | null;
  pow_difficulty_bits: number;
  payload_bytes: number;
}

export interface StoredTipOutcome {
  id: string;
  status: TipStatus;
  channel: TipChannel;
  deduplicated: boolean;
  corroborations: number;
  created_at: string;
  updated_at: string;
}

export interface PublicTipReceipt {
  id: string;
  status: TipStatus;
  channel: TipChannel;
  corroborations: number;
  created_at: string;
  updated_at: string;
}
