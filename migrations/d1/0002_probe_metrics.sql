-- Additive D1 migration for EyeEh Schema v3 direct platform/API probe metrics.
ALTER TABLE service_state ADD COLUMN last_latency_ms INTEGER;
ALTER TABLE service_state ADD COLUMN last_http_status INTEGER;
