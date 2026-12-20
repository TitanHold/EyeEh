-- Additive D1 migration for EyeEh Schema v4:
-- dual-signal vendor advisories, Workers AI outage analysis, and Canadian entity breaches.

ALTER TABLE incidents ADD COLUMN source TEXT NOT NULL DEFAULT 'platform_probe';
ALTER TABLE incidents ADD COLUMN ai_analysis_json TEXT;
ALTER TABLE incidents ADD COLUMN ai_analyzed_at_ms INTEGER;
ALTER TABLE quota_ledger ADD COLUMN ai_calls INTEGER NOT NULL DEFAULT 0;

CREATE TABLE IF NOT EXISTS breaches (
  breach_id TEXT PRIMARY KEY,
  source TEXT NOT NULL CHECK (source IN ('hibp', 'cccs', 'oipc_ab')),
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
  reference_url TEXT NOT NULL,
  attribution TEXT NOT NULL,
  ai_summary TEXT,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_breaches_reported
  ON breaches (reported_at_ms DESC);

CREATE TABLE IF NOT EXISTS feed_sync_state (
  feed_key TEXT PRIMARY KEY,
  etag TEXT,
  last_modified TEXT,
  content_sha256 TEXT,
  last_synced_at_ms INTEGER NOT NULL DEFAULT 0,
  last_status INTEGER
);
