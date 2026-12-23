-- EyeEh Centralized Canadian Entity Impact & Legal Litigation Database (D1 Free Tier)
-- Stores canonical Canadian corporations/regulated entities, multi-source impacts
-- (breaches, ransomware claims, regulator notices, service advisories, litigation),
-- and metadata-only legal decisions from official courts, privacy tribunals, and CanLII.
-- Zero raw client IPs, zero full-text judgment mirroring, zero secrets.

CREATE TABLE IF NOT EXISTS entities (
  entity_id TEXT PRIMARY KEY,
  canonical_name TEXT NOT NULL,
  legal_name TEXT,
  aliases_json TEXT NOT NULL DEFAULT '[]',
  entity_type TEXT NOT NULL,
  sector_slug TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  jurisdictions_json TEXT NOT NULL DEFAULT '[]',
  primary_domain TEXT,
  asns_json TEXT NOT NULL DEFAULT '[]',
  registry_source TEXT NOT NULL,
  registry_id TEXT,
  standing TEXT NOT NULL DEFAULT 'active',
  verification_url TEXT,
  impact_score INTEGER NOT NULL DEFAULT 0,
  breach_count INTEGER NOT NULL DEFAULT 0,
  advisory_count INTEGER NOT NULL DEFAULT 0,
  litigation_count INTEGER NOT NULL DEFAULT 0,
  first_seen_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entity_identifiers (
  entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  id_type TEXT NOT NULL,
  id_value TEXT NOT NULL,
  PRIMARY KEY (id_type, id_value)
);

CREATE TABLE IF NOT EXISTS entity_impacts (
  impact_id TEXT PRIMARY KEY,
  entity_id TEXT NOT NULL REFERENCES entities(entity_id) ON DELETE CASCADE,
  impact_type TEXT NOT NULL CHECK (impact_type IN (
    'breach',
    'ransomware_claim',
    'regulator_notice',
    'service_advisory',
    'litigation'
  )),
  external_ref_id TEXT NOT NULL,
  source TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  verification TEXT NOT NULL,
  occurred_at TEXT NOT NULL,
  reference_url TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS legal_cases (
  case_id TEXT PRIMARY KEY,
  source_key TEXT NOT NULL,
  court_code TEXT NOT NULL,
  court_name TEXT NOT NULL,
  jurisdiction TEXT NOT NULL,
  citation TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  decision_date TEXT,
  published_at TEXT NOT NULL,
  topic_tags_json TEXT NOT NULL DEFAULT '[]',
  matched_entity_ids_json TEXT NOT NULL DEFAULT '[]',
  source_url TEXT NOT NULL,
  canlii_url TEXT,
  attribution TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS legal_sources_state (
  source_key TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL,
  last_synced_at TEXT NOT NULL,
  last_status INTEGER NOT NULL,
  item_count INTEGER NOT NULL DEFAULT 0,
  matched_count INTEGER NOT NULL DEFAULT 0,
  attribution TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_entities_sector_pt ON entities (sector_slug, jurisdiction);
CREATE INDEX IF NOT EXISTS idx_entities_impact_name ON entities (impact_score DESC, canonical_name);
CREATE INDEX IF NOT EXISTS idx_entity_impacts_entity_time ON entity_impacts (entity_id, occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_legal_cases_published ON legal_cases (published_at DESC);
CREATE INDEX IF NOT EXISTS idx_legal_cases_court_pt ON legal_cases (court_code, jurisdiction);
