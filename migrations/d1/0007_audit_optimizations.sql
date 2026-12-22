-- Additive D1 audit optimization migration:
-- 1) poll_cache stores immutable completed-hour rollups (previous 23 hours) so normal
--    2-minute ticks only read the current hour (~33 rows) instead of ~792 rows/tick,
--    preventing daily quota_ledger 500,000-read exhaustion.
-- 2) idx_incidents_updated eliminates full table scans + temp B-tree sorts in loadRecentIncidents().
-- 3) Remove pre-filter non-Canadian false-positive breach rows ingested prior to PR #2.

CREATE TABLE IF NOT EXISTS poll_cache (
  cache_key TEXT PRIMARY KEY,
  payload_json TEXT NOT NULL,
  updated_at_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_incidents_updated
  ON incidents (updated_at_ms DESC);

DELETE FROM breaches
WHERE domain IN (
  'goosecreek.com',
  'givesendgo.com',
  'eyeem.com',
  'pipingrock.com',
  'blackberryfans.org',
  'cannabis.com'
);
