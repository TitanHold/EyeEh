-- Additive D1 migration for EyeEh dedicated /breaches/ page and 8-source breach/cyber tracker.
-- SQLite cannot alter a CHECK constraint in place, so rebuild breaches preserving existing rows.

CREATE TABLE IF NOT EXISTS breaches_v2 (
  breach_id TEXT PRIMARY KEY,
  source TEXT NOT NULL CHECK (source IN ('hibp', 'ransomware_live', 'databreaches', 'bleepingcomputer', 'therecord', 'cccs', 'oipc_ab', 'cisa_kev')),
  entity_name TEXT NOT NULL,
  domain TEXT,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  breach_date TEXT,
  reported_at_ms INTEGER NOT NULL,
  pwn_count INTEGER,
  data_classes_json TEXT NOT NULL DEFAULT '[]',
  sector TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  verification TEXT NOT NULL DEFAULT 'confirmed_breach',
  is_canadian INTEGER NOT NULL DEFAULT 1,
  reference_url TEXT NOT NULL,
  attribution TEXT NOT NULL,
  ai_summary TEXT,
  updated_at_ms INTEGER NOT NULL
);

INSERT OR IGNORE INTO breaches_v2 (
  breach_id, source, entity_name, domain, title, summary,
  breach_date, reported_at_ms, pwn_count, data_classes_json,
  sector, severity, verification, is_canadian, reference_url, attribution, ai_summary, updated_at_ms
)
SELECT
  breach_id, source, entity_name, domain, title, summary,
  breach_date, reported_at_ms, pwn_count, data_classes_json,
  sector, severity,
  CASE source
    WHEN 'hibp' THEN 'confirmed_breach'
    WHEN 'oipc_ab' THEN 'regulator_notice'
    ELSE 'cyber_advisory'
  END,
  1, reference_url, attribution, ai_summary, updated_at_ms
FROM breaches;

DROP TABLE breaches;
ALTER TABLE breaches_v2 RENAME TO breaches;

CREATE INDEX IF NOT EXISTS idx_breaches_reported
  ON breaches (reported_at_ms DESC);
