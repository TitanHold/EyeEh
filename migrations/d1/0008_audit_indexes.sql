-- Additive D1 audit indexes and SQL quota_ledger AI cap guard (L2):
-- 1) idx_transitions_observed eliminates full table scans in pruneRetentionTick() for state_transitions.
-- 2) idx_breaches_source_reported accelerates pruneRetentionTick() rolling deletions and loadEnrichedRansomLookIds().
-- 3) trg_quota_ledger_ai_cap enforces ai_calls <= 25 in SQLite identically to CHECK bounds on d1_reads/d1_writes/r2_class_a.

CREATE INDEX IF NOT EXISTS idx_transitions_observed
  ON state_transitions (observed_at_ms);

CREATE INDEX IF NOT EXISTS idx_breaches_source_reported
  ON breaches (source, reported_at_ms);

CREATE TRIGGER IF NOT EXISTS trg_quota_ledger_ai_cap_insert
  BEFORE INSERT ON quota_ledger
  WHEN NEW.ai_calls < 0 OR NEW.ai_calls > 25
BEGIN
  SELECT RAISE(ABORT, 'CHECK constraint failed: quota_ledger.ai_calls');
END;

CREATE TRIGGER IF NOT EXISTS trg_quota_ledger_ai_cap_update
  BEFORE UPDATE OF ai_calls ON quota_ledger
  WHEN NEW.ai_calls < 0 OR NEW.ai_calls > 25
BEGIN
  SELECT RAISE(ABORT, 'CHECK constraint failed: quota_ledger.ai_calls');
END;
