# EyeEh Audit & Review Artifacts

This directory stores the read-only technical audit, verification logs, and structured live telemetry artifacts collected for `TitanHold/EyeEh` (`HEAD`: `6f0affdc370999f4bfec442733864ef4b8bd355335ed964fbe690cc9244b7c52`) on `2026-12-22`.

## Contents

- [`eyeeh_audit_report.md`](eyeeh_audit_report.md) — Full architecture review, `E1`–`E12` operating-invariant compliance matrix, severity-ranked findings (`H1`–`H2`, `M1`–`M4`, `L1`–`L3`), and recommended remediation order.
- [`artifacts/catalog_and_shard_metrics.json`](artifacts/catalog_and_shard_metrics.json) — Deterministic service, shard, subrequest, and Canadian network counts derived from [`config/services.json`](../config/services.json) and [`config/canadian-networks.json`](../config/canadian-networks.json).
- [`artifacts/live_telemetry_audit.json`](artifacts/live_telemetry_audit.json) — Structured snapshots captured from `https://data.eyeeh.ca/` (`/v1/status.json`, `/v1/network-ca.json`, `/v1/breaches.json`, `/v1/incidents.json`, and `OPTIONS /v1/status.json` preflight headers) demonstrating live evidence for `H1`, `H2`, `M2`, and `M4`.
- Logs under `logs/`:
  - [`logs/verify_repo.log`](logs/verify_repo.log) (`python3 scripts/verify_repo.py`)
  - [`logs/unittest.log`](logs/unittest.log) (`python3 -m unittest discover -s tests -v`)
  - [`logs/unittest_opt.log`](logs/unittest_opt.log) (`python3 -O -m unittest discover -s tests`)
  - [`logs/node_test.log`](logs/node_test.log) (`node --test tests/ts/*.test.ts`)
  - [`logs/verify_live_dry_run.log`](logs/verify_live_dry_run.log) (`python3 scripts/verify_live.py --dry-run`)
  - [`logs/verify_live.log`](logs/verify_live.log) (`python3 scripts/verify_live.py --timeout 5`)
  - [`logs/gh_repo_and_actions.log`](logs/gh_repo_and_actions.log) (`gh` repository metadata & Actions status)
