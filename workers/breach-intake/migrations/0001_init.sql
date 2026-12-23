-- EyeEh Public Breach Intake D1 Schema (Cloudflare D1 Free Tier)
-- Stores quarantined, PII-screened public breach tips and corroborations.
-- Never auto-publishes to data.eyeeh.ca; zero raw client IPs are stored.

CREATE TABLE IF NOT EXISTS breach_tips (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  entity_name TEXT NOT NULL,
  entity_domain TEXT,
  sector_slug TEXT NOT NULL CHECK (sector_slug IN (
    'financial-services',
    'healthcare',
    'retail-hospitality',
    'public-sector',
    'logistics-supply-chain',
    'professional-services',
    'telecom-msp',
    'education-research',
    'energy-utilities',
    'saas-digital-commerce',
    'other'
  )),
  jurisdiction TEXT NOT NULL CHECK (jurisdiction IN (
    'CA', 'BC', 'AB', 'SK', 'MB', 'ON', 'QC', 'NB', 'NS', 'PE', 'NL', 'YT', 'NT', 'NU'
  )),
  incident_category TEXT NOT NULL CHECK (incident_category IN (
    'confirmed_breach',
    'suspected_exposure',
    'ransomware_claim',
    'regulator_notice',
    'vulnerability_disclosure'
  )),
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  incident_date TEXT,
  summary TEXT NOT NULL,
  affected_data_types_json TEXT NOT NULL DEFAULT '[]',
  evidence_urls_json TEXT NOT NULL DEFAULT '[]',
  reporter_role TEXT NOT NULL CHECK (reporter_role IN (
    'affected_individual',
    'employee_whistleblower',
    'security_researcher',
    'organization_representative',
    'journalist',
    'public_observer'
  )),
  reporter_contact TEXT,
  channel TEXT NOT NULL CHECK (channel IN ('private_triage', 'private_sensitive')),
  sensitivity_reasons_json TEXT NOT NULL DEFAULT '[]',
  observed_client_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL DEFAULT 'staged' CHECK (status IN (
    'staged',
    'reviewing',
    'verified',
    'duplicate',
    'rejected',
    'published'
  )),
  corroborations INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_breach_tips_channel_status ON breach_tips (channel, status, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_breach_tips_sector_pt ON breach_tips (sector_slug, jurisdiction, created_at DESC);

CREATE TABLE IF NOT EXISTS tip_corroborations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  tip_id TEXT NOT NULL REFERENCES breach_tips(id) ON DELETE CASCADE,
  reporter_role TEXT NOT NULL CHECK (reporter_role IN (
    'affected_individual',
    'employee_whistleblower',
    'security_researcher',
    'organization_representative',
    'journalist',
    'public_observer'
  )),
  reporter_contact TEXT,
  evidence_urls_json TEXT NOT NULL DEFAULT '[]',
  summary_note TEXT,
  observed_client_json TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tip_corroborations_tip_id ON tip_corroborations (tip_id, created_at DESC);

CREATE TABLE IF NOT EXISTS used_nonces (
  challenge_id TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_used_nonces_expires_at ON used_nonces (expires_at);
