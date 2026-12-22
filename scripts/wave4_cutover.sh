#!/usr/bin/env bash
# EyeEh Wave 4 legacy scoped titanhold.ca edge cutover script for TitanHold-Cloudflare-agy.
# NOTE (E8): Live eyeeh.ca zone hardening uses TitanHold/cloudflare-edge-hardening/zones/eyeeh.ca.d/.
# Uses native `cf 1.1.0` OAuth directly; NEVER reads, extracts, or prints OAuth tokens.
# Defaults to dry-run / --validate-only unless --apply is explicitly passed.

set -euo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

ZONE_ID="${CF_ZONE_ID:-}"
ACCOUNT_ID="${CF_ACCOUNT_ID:-}"
PROFILE=""
BUNDLE=""
SERVICES="${REPO_ROOT}/config/services.json"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUPS_DIR="${HOME}/backups/eyeeh-wave4-${STAMP}"
WORK_DIR=""
APPLY=0
EXTRA_RENDER_ARGS=()

usage() {
  cat <<'EOF'
Usage: scripts/wave4_cutover.sh --bundle <waf_rules_bundle.json> [options]

Options:
  --zone-id <id>              titanhold.ca Cloudflare Zone ID (or CF_ZONE_ID env)
  --account-id <id>           Cloudflare Account ID (or CF_ACCOUNT_ID env)
  --profile <name>            Optional cf auth profile name
  --bundle <path>             Path to scoped waf_rules_bundle.json (required)
  --services <path>           Path to services.json (default: config/services.json)
  --backups-dir <dir>         Backup directory (default: ~/backups/eyeeh-wave4-<UTC>)
  --work-dir <dir>            Rendered JSON directory (default: <backups-dir>/rendered)
  --force-redirect-fallback   Force 88-char GET/HEAD-only ceh_waf_1 + Single Redirect fallback
  --omit-cache-key            Omit cache_key.custom_key on ceh_cache_eyeeh_data
  --apply                     Apply validated entrypoints live (default is validate-only)
  -h, --help                  Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --zone-id) ZONE_ID="${2:?missing value for --zone-id}"; shift 2 ;;
    --account-id) ACCOUNT_ID="${2:?missing value for --account-id}"; shift 2 ;;
    --profile) PROFILE="${2:?missing value for --profile}"; shift 2 ;;
    --bundle) BUNDLE="${2:?missing value for --bundle}"; shift 2 ;;
    --services) SERVICES="${2:?missing value for --services}"; shift 2 ;;
    --backups-dir) BACKUPS_DIR="${2:?missing value for --backups-dir}"; shift 2 ;;
    --work-dir) WORK_DIR="${2:?missing value for --work-dir}"; shift 2 ;;
    --force-redirect-fallback) EXTRA_RENDER_ARGS+=(--force-redirect-fallback); shift ;;
    --omit-cache-key) EXTRA_RENDER_ARGS+=(--omit-cache-key); shift ;;
    --apply) APPLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$ZONE_ID" || -z "$ACCOUNT_ID" || -z "$BUNDLE" ]]; then
  echo "ERROR: --zone-id (or CF_ZONE_ID), --account-id (or CF_ACCOUNT_ID), and --bundle are required." >&2
  usage >&2
  exit 2
fi
if [[ ! -f "$BUNDLE" ]]; then
  echo "ERROR: bundle file not found: $BUNDLE" >&2
  exit 2
fi
if [[ ! -f "$SERVICES" ]]; then
  echo "ERROR: services file not found: $SERVICES" >&2
  exit 2
fi

if [[ -n "${CLOUDFLARE_API_TOKEN:-}" ]]; then
  echo "WARNING: CLOUDFLARE_API_TOKEN is set in env and may shadow native cf OAuth." >&2
fi

command -v cf >/dev/null 2>&1 || { echo "ERROR: cf CLI not found on PATH." >&2; exit 127; }
command -v python3 >/dev/null 2>&1 || { echo "ERROR: python3 not found on PATH." >&2; exit 127; }

if [[ -z "$WORK_DIR" ]]; then
  WORK_DIR="${BACKUPS_DIR}/rendered"
fi

mkdir -p "$BACKUPS_DIR" "$WORK_DIR"
chmod 700 "$BACKUPS_DIR" "$WORK_DIR"

CF_PROFILE_ARGS=()
if [[ -n "$PROFILE" ]]; then
  CF_PROFILE_ARGS=(--profile "$PROFILE")
fi

# cf 1.2.x syntax: positional <phase>, --zone <id> (omit --zone for account scope;
# account ID comes from CLOUDFLARE_ACCOUNT_ID), and --body '<json>' (no --phase/--file/--account-id).
strip_readonly_to_rollback() {
  local in_file="$1"
  local out_file="$2"
  python3 - "$in_file" "$out_file" <<'PY'
import json
import sys
from pathlib import Path

src = Path(sys.argv[1])
dst = Path(sys.argv[2])
raw = json.loads(src.read_text(encoding="utf-8"))
if isinstance(raw, dict) and "result" in raw:
    result = raw["result"]
    rules = (result or {}).get("rules") or [] if isinstance(result, dict) else []
elif isinstance(raw, dict):
    rules = raw.get("rules") or []
else:
    rules = []

read_only = {"id", "version", "last_updated", "categories"}
clean_rules = [
    {k: v for k, v in rule.items() if k not in read_only}
    for rule in rules
    if isinstance(rule, dict)
]
with dst.open("w", encoding="utf-8", newline="\n") as fh:
    fh.write(json.dumps({"rules": clean_rules}, indent=2, ensure_ascii=False) + "\n")
print(len(clean_rules))
PY
  chmod 600 "$out_file"
}

backup_zone_phase() {
  local phase="$1"
  local required="$2"
  local backup_file="${BACKUPS_DIR}/titanhold-${phase}-backup.json"
  local rollback_file="${BACKUPS_DIR}/titanhold-${phase}-rollback.json"

  echo "[backup] zone ${phase}"
  if ! cf rulesets entrypoint get "$phase" --zone "$ZONE_ID" -q "${CF_PROFILE_ARGS[@]}" > "$backup_file"; then
    if [[ "$required" -eq 1 ]]; then
      echo "ERROR: failed to back up required zone phase ${phase}" >&2
      exit 1
    fi
    printf '{"rules": []}\n' > "$backup_file"
    echo "  (phase absent / empty; recorded empty stub)"
  fi
  chmod 600 "$backup_file"

  local count
  count="$(strip_readonly_to_rollback "$backup_file" "$rollback_file")"
  if [[ "$count" -gt 0 ]]; then
    echo "  [validate rollback] ${phase} (${count} rule(s))"
    cf rulesets entrypoint replace "$phase" \
      --zone "$ZONE_ID" \
      --body "$(cat "$rollback_file")" \
      --validate-only \
      "${CF_PROFILE_ARGS[@]}"
  fi
}

backup_account_redirect_phase() {
  local backup_file="${BACKUPS_DIR}/account-http_request_redirect-backup.json"
  local rollback_file="${BACKUPS_DIR}/account-http_request_redirect-rollback.json"

  echo "[backup] account http_request_redirect"
  if ! CLOUDFLARE_ACCOUNT_ID="$ACCOUNT_ID" cf rulesets entrypoint get "http_request_redirect" -q "${CF_PROFILE_ARGS[@]}" > "$backup_file"; then
    printf '{"rules": []}\n' > "$backup_file"
    echo "  (account http_request_redirect absent / empty; recorded empty stub)"
  fi
  chmod 600 "$backup_file"

  local count
  count="$(strip_readonly_to_rollback "$backup_file" "$rollback_file")"
  if [[ "$count" -gt 0 ]]; then
    echo "  [validate rollback] account http_request_redirect (${count} rule(s))"
    CLOUDFLARE_ACCOUNT_ID="$ACCOUNT_ID" cf rulesets entrypoint replace "http_request_redirect" \
      --body "$(cat "$rollback_file")" \
      --validate-only \
      "${CF_PROFILE_ARGS[@]}"
  fi
}

echo "=== Wave 4 Cutover Preflight (backups: ${BACKUPS_DIR}) ==="
backup_zone_phase "http_request_firewall_custom" 1
backup_zone_phase "http_response_headers_transform" 1
backup_zone_phase "http_config_settings" 1
backup_zone_phase "http_request_transform" 0
backup_zone_phase "http_request_cache_settings" 0
backup_zone_phase "http_request_dynamic_redirect" 0
backup_account_redirect_phase

echo "=== Rendering scoped titanhold.ca entrypoints ==="
python3 "${SCRIPT_DIR}/render_edge_rules.py" \
  --services "$SERVICES" \
  --backups-dir "$BACKUPS_DIR" \
  --bundle "$BUNDLE" \
  --output-dir "$WORK_DIR" \
  "${EXTRA_RENDER_ARGS[@]}"

# Apply/validate order ensures transform, cache, headers, config, and optional redirect
# are live BEFORE ceh_waf_1 locks down data.eyeeh.ca.
PHASES=(
  "http_request_transform"
  "http_request_cache_settings"
  "http_response_headers_transform"
  "http_config_settings"
  "http_request_dynamic_redirect"
  "http_request_firewall_custom"
)

echo "=== Server-side --validate-only on rendered entrypoints ==="
for phase in "${PHASES[@]}"; do
  out_file="${WORK_DIR}/titanhold-${phase}-entrypoint.json"
  if [[ ! -f "$out_file" ]]; then
    continue
  fi
  chmod 600 "$out_file"
  echo "  [validate] ${phase}"
  cf rulesets entrypoint replace "$phase" \
    --zone "$ZONE_ID" \
    --body "$(cat "$out_file")" \
    --validate-only \
    "${CF_PROFILE_ARGS[@]}"
done

if [[ "$APPLY" -ne 1 ]]; then
  echo "=== DRY-RUN / VALIDATE-ONLY COMPLETE ==="
  echo "Zero live Cloudflare mutations were performed."
  echo "Bulk Redirect entry #10 JSON: ${WORK_DIR}/pages-dev-redirect-entry.json"
  echo "Re-run with --apply after reviewing ${WORK_DIR}/render-summary.json."
  exit 0
fi

echo "=== Applying validated entrypoints live ==="
for phase in "${PHASES[@]}"; do
  out_file="${WORK_DIR}/titanhold-${phase}-entrypoint.json"
  if [[ ! -f "$out_file" ]]; then
    continue
  fi
  echo "  [apply] ${phase}"
  cf rulesets entrypoint replace "$phase" \
    --zone "$ZONE_ID" \
    --body "$(cat "$out_file")" \
    "${CF_PROFILE_ARGS[@]}"
done

echo "=== Cutover Applied ==="
echo "Next manual/separate steps:"
echo "  1. Append ${WORK_DIR}/pages-dev-redirect-entry.json to account Bulk Redirects list 'pages_dev_redirects'."
echo "  2. Run: python3 ${SCRIPT_DIR}/verify_live.py"
echo "Rollback payloads stored in: ${BACKUPS_DIR}/titanhold-*-rollback.json"
