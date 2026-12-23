-- EyeEh Public Breach Intake daily write quota ledger (E5 shared-account protection)
CREATE TABLE IF NOT EXISTS intake_quota_ledger (
  utc_day TEXT PRIMARY KEY,
  submissions INTEGER NOT NULL DEFAULT 0,
  d1_writes INTEGER NOT NULL DEFAULT 0,
  updated_at TEXT NOT NULL
);
