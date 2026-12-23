-- Additive D1 migration for EyeEh Accuracy Engine & Tier B Hourly Compaction (E5).
-- Strict ALTER TABLE ADD COLUMN with constant defaults: zero new tables, zero new
-- indexes, zero row rewrites, and zero raw per-poll history rows.

-- 1) service_state: log-space EWMA latency baseline, probe confirmation/vantage state,
--    and Tier B current-hour rollup accumulators (flushed once per service-hour).
ALTER TABLE service_state ADD COLUMN lat_ewma_mu REAL;
ALTER TABLE service_state ADD COLUMN lat_ewma_var REAL;
ALTER TABLE service_state ADD COLUMN lat_ewma_fast REAL;
ALTER TABLE service_state ADD COLUMN lat_samples INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN lat_anomaly_streak INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN lat_relearn_streak INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN lat_last_colo TEXT;

ALTER TABLE service_state ADD COLUMN probe_phase TEXT NOT NULL DEFAULT 'ok';
ALTER TABLE service_state ADD COLUMN failure_class TEXT NOT NULL DEFAULT 'none';
ALTER TABLE service_state ADD COLUMN consecutive_successes INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN first_failure_at_ms INTEGER;
ALTER TABLE service_state ADD COLUMN recovery_started_at_ms INTEGER;
ALTER TABLE service_state ADD COLUMN probe_attempts INTEGER NOT NULL DEFAULT 1;
ALTER TABLE service_state ADD COLUMN checks_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE service_state ADD COLUMN dns_check_json TEXT;
ALTER TABLE service_state ADD COLUMN held_ticks INTEGER NOT NULL DEFAULT 0;

ALTER TABLE service_state ADD COLUMN hr_bucket_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_total INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_op INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_deg INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_out INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_maint INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_unk INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_worst TEXT NOT NULL DEFAULT 'unknown';
ALTER TABLE service_state ADD COLUMN hr_lat_sum INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_lat_cnt INTEGER NOT NULL DEFAULT 0;
ALTER TABLE service_state ADD COLUMN hr_lat_max INTEGER;
ALTER TABLE service_state ADD COLUMN hr_flaps INTEGER NOT NULL DEFAULT 0;

-- 2) hourly_rollups: per-hour latency summary and flap counters.
ALTER TABLE hourly_rollups ADD COLUMN avg_latency_ms INTEGER;
ALTER TABLE hourly_rollups ADD COLUMN max_latency_ms INTEGER;
ALTER TABLE hourly_rollups ADD COLUMN checks_flap INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hourly_rollups ADD COLUMN latency_sum_ms INTEGER NOT NULL DEFAULT 0;
ALTER TABLE hourly_rollups ADD COLUMN latency_count INTEGER NOT NULL DEFAULT 0;

-- 3) daily_rollups: per-day latency summary and flap counters.
ALTER TABLE daily_rollups ADD COLUMN avg_latency_ms INTEGER;
ALTER TABLE daily_rollups ADD COLUMN max_latency_ms INTEGER;
ALTER TABLE daily_rollups ADD COLUMN checks_flap INTEGER NOT NULL DEFAULT 0;

-- 4) incidents: confidence level, suspected cause, and corroboration metadata.
ALTER TABLE incidents ADD COLUMN confidence_level TEXT;
ALTER TABLE incidents ADD COLUMN suspected_cause TEXT;
ALTER TABLE incidents ADD COLUMN corroboration_json TEXT;

-- 5) state_transitions: failure taxonomy, confirmation phase, colo, and confidence score.
ALTER TABLE state_transitions ADD COLUMN failure_class TEXT;
ALTER TABLE state_transitions ADD COLUMN probe_phase TEXT;
ALTER TABLE state_transitions ADD COLUMN colo TEXT;
ALTER TABLE state_transitions ADD COLUMN confidence_score INTEGER;
