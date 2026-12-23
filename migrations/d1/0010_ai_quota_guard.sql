-- Additive D1 DDL guard enforcing quota_ledger.ai_calls <= 25/day (Invariant E5)
-- without rebuilding quota_ledger.

CREATE TRIGGER IF NOT EXISTS trg_quota_ledger_ai_calls_insert
BEFORE INSERT ON quota_ledger
WHEN NEW.ai_calls < 0 OR NEW.ai_calls > 25
BEGIN
  SELECT RAISE(ABORT, 'quota_ledger.ai_calls must be between 0 and 25');
END;

CREATE TRIGGER IF NOT EXISTS trg_quota_ledger_ai_calls_update
BEFORE UPDATE OF ai_calls ON quota_ledger
WHEN NEW.ai_calls < 0 OR NEW.ai_calls > 25
BEGIN
  SELECT RAISE(ABORT, 'quota_ledger.ai_calls must be between 0 and 25');
END;
