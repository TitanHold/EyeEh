-- EyeEh D1 Coalesced Schema (Wave 1)
-- Enforces E5: no raw per-poll rows; coalesced state, rollups, and daily quota_ledger.

CREATE TABLE IF NOT EXISTS service_state (
  slug TEXT PRIMARY KEY,
  shard INTEGER NOT NULL,
  status TEXT NOT NULL,
  status_detail TEXT NOT NULL DEFAULT '',
  region_summary_json TEXT NOT NULL DEFAULT '{}',
  etag TEXT,
  last_modified TEXT,
  content_sha256 TEXT,
  last_checked_at_ms INTEGER NOT NULL,
  last_changed_at_ms INTEGER NOT NULL,
  consecutive_failures INTEGER NOT NULL DEFAULT 0,
  backoff_until_ms INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS incidents (
  incident_id TEXT PRIMARY KEY,
  slug TEXT NOT NULL,
  vendor_incident_id TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  impact TEXT NOT NULL,
  status TEXT NOT NULL,
  vendor_url TEXT NOT NULL,
  regions_json TEXT NOT NULL DEFAULT '[]',
  started_at_ms INTEGER NOT NULL,
  updated_at_ms INTEGER NOT NULL,
  resolved_at_ms INTEGER
);

CREATE TABLE IF NOT EXISTS state_transitions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  slug TEXT NOT NULL,
  from_status TEXT NOT NULL,
  to_status TEXT NOT NULL,
  observed_at_ms INTEGER NOT NULL,
  incident_id TEXT
);

CREATE TABLE IF NOT EXISTS hourly_rollups (
  slug TEXT NOT NULL,
  hour_bucket_ms INTEGER NOT NULL,
  checks_total INTEGER NOT NULL DEFAULT 0,
  checks_operational INTEGER NOT NULL DEFAULT 0,
  checks_degraded INTEGER NOT NULL DEFAULT 0,
  checks_outage INTEGER NOT NULL DEFAULT 0,
  checks_maintenance INTEGER NOT NULL DEFAULT 0,
  checks_unknown INTEGER NOT NULL DEFAULT 0,
  worst_status TEXT NOT NULL,
  PRIMARY KEY (slug, hour_bucket_ms)
);

CREATE TABLE IF NOT EXISTS daily_rollups (
  slug TEXT NOT NULL,
  utc_day TEXT NOT NULL,
  checks_total INTEGER NOT NULL DEFAULT 0,
  checks_operational INTEGER NOT NULL DEFAULT 0,
  checks_degraded INTEGER NOT NULL DEFAULT 0,
  checks_outage INTEGER NOT NULL DEFAULT 0,
  checks_maintenance INTEGER NOT NULL DEFAULT 0,
  checks_unknown INTEGER NOT NULL DEFAULT 0,
  worst_status TEXT NOT NULL,
  PRIMARY KEY (slug, utc_day)
);

CREATE TABLE IF NOT EXISTS artifact_digests (
  artifact_key TEXT PRIMARY KEY,
  content_sha256 TEXT NOT NULL,
  cache_control TEXT NOT NULL,
  content_type TEXT NOT NULL,
  byte_length INTEGER NOT NULL,
  published_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS quota_ledger (
  utc_day TEXT PRIMARY KEY,
  d1_reads INTEGER NOT NULL DEFAULT 0 CHECK (d1_reads >= 0 AND d1_reads <= 500000),
  d1_writes INTEGER NOT NULL DEFAULT 0 CHECK (d1_writes >= 0 AND d1_writes <= 25000),
  r2_class_a INTEGER NOT NULL DEFAULT 0 CHECK (r2_class_a >= 0 AND r2_class_a <= 5000),
  cron_runs INTEGER NOT NULL DEFAULT 0,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_slug_updated
  ON incidents (slug, updated_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_active
  ON incidents (resolved_at_ms, updated_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_transitions_slug_time
  ON state_transitions (slug, observed_at_ms DESC);

CREATE INDEX IF NOT EXISTS idx_hourly_bucket
  ON hourly_rollups (hour_bucket_ms DESC);

CREATE INDEX IF NOT EXISTS idx_daily_day
  ON daily_rollups (utc_day DESC);
