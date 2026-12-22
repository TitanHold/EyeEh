#!/usr/bin/env python3
"""Compose legacy titanhold.ca phase entrypoints for EyeEh without deleting ceh_* rules.

NOTE (E8): Live eyeeh.ca zone hardening is managed via
`TitanHold/cloudflare-edge-hardening/zones/eyeeh.ca.d/` and
`compile_zone_entrypoints.py`; this script is retained as legacy fallback only.

Zero-dependency Python 3.10+ stdlib script enforcing EyeEh invariants E4 and E8:
- Preserves live ceh_waf_5 verbatim at rules[4]
- Preserves live intake.titanhold.ca / ops.titanhold.ca clauses in ceh_waf_1
- Ensures allow_zaraz_post (/cdn-cgi/zaraz/) is absent from ceh_waf_1
- Uses inline 44-path + GET/HEAD lock in ceh_waf_1, OR automatically falls back
  to the 88-char GET/HEAD-only lock + Single Redirect 44-path allowlist when
  len(ceh_waf_1) >= 4096 or --force-redirect-fallback is passed
- Appends data.eyeeh.ca to skip_hosts in ceh_waf_2..4
- Adds ceh_rw_eyeeh_strip_qs (http_request_transform)
- Adds ceh_cache_eyeeh_data (http_request_cache_settings, respect_origin)
- Adds ceh_hdr_2 strictly after ceh_hdr_1 (http_response_headers_transform)
- Preserves ceh_cfg_1 (disable_rum: true) and ceh_cfg_2 verbatim
- Refuses to proceed if live ceh_* refs are not a subset of desired ceh_* refs
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

from verify_repo import build_ceh_waf_1_expression  # noqa: E402

DATA_HOST = "data.eyeeh.ca"
SITE_HOST = "eyeeh.ca"
PAGES_DEV_HOST = "eyeeh.pages.dev"
NOT_FOUND_REDIRECT_URL = f"https://{SITE_HOST}/404"
WAF_EXPR_LIMIT = 4096

GET_HEAD_ONLY_LOCK = (
    f'(http.host eq "{DATA_HOST}" and not (http.request.method in {{"GET" "HEAD"}}))'
)
PRESERVED_WAF1_HOSTS = (
    "intake.titanhold.ca",
    "ops.titanhold.ca",
    "mcp-gemini.titanhold.ca",
    "mcp-eng.titanhold.ca",
    "mta-sts.",
)
PRESERVED_WAF1_PATTERNS = (
    "/oauth/authorize",
    "/.env.",
    "wlwmanifest.xml",
    "/scripts/",
)
ZARAZ_CLAUSE = 'starts_with(http.request.uri.path, "/cdn-cgi/zaraz/")'
READ_ONLY_RULE_KEYS = frozenset({"id", "version", "last_updated", "categories"})

PHASE_FIREWALL = "http_request_firewall_custom"
PHASE_TRANSFORM = "http_request_transform"
PHASE_CACHE = "http_request_cache_settings"
PHASE_RESP_HEADERS = "http_response_headers_transform"
PHASE_CONFIG = "http_config_settings"
PHASE_REDIRECT = "http_request_dynamic_redirect"

REQUIRED_BACKUP_PHASES = (PHASE_FIREWALL, PHASE_RESP_HEADERS, PHASE_CONFIG)
OPTIONAL_BACKUP_PHASES = (PHASE_TRANSFORM, PHASE_CACHE, PHASE_REDIRECT)


def _write_json_lf(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _strip_read_only(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        k: copy.deepcopy(v) for k, v in rule.items() if k not in READ_ONLY_RULE_KEYS
    }


def _extract_rules(data: Any, label: str) -> list[dict[str, Any]]:
    """Accept raw {"rules": [...]}, API {"result": {"rules": [...]}}, or null 404 stubs."""
    if data is None:
        return []
    if not isinstance(data, dict):
        raise ValueError(f"{label}: expected JSON object, got {type(data).__name__}")
    if "result" in data:
        result = data["result"]
        if result is None:
            return []
        if not isinstance(result, dict):
            raise ValueError(
                f"{label}: expected result object, got {type(result).__name__}"
            )
        rules = result.get("rules") or []
    else:
        rules = data.get("rules") or []
    if not isinstance(rules, list):
        raise ValueError(f"{label}: expected rules list, got {type(rules).__name__}")
    for idx, item in enumerate(rules):
        if not isinstance(item, dict):
            raise ValueError(f"{label}: rule[{idx}] is not an object")
    return rules


def _load_backup_rules(
    backups_dir: Path, phase: str, required: bool
) -> list[dict[str, Any]]:
    path = backups_dir / f"titanhold-{phase}-backup.json"
    if not path.is_file():
        if required:
            raise FileNotFoundError(f"Required backup file missing: {path}")
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    return _extract_rules(data, str(path))


def _ceh_refs(rules: list[dict[str, Any]]) -> set[str]:
    refs: set[str] = set()
    for rule in rules:
        ref = rule.get("ref")
        if isinstance(ref, str) and ref.startswith("ceh_"):
            refs.add(ref)
    return refs


def _assert_refs_preserved(
    phase: str, live_rules: list[dict[str, Any]], desired_rules: list[dict[str, Any]]
) -> None:
    live_refs = _ceh_refs(live_rules)
    desired_refs = _ceh_refs(desired_rules)
    missing = sorted(live_refs - desired_refs)
    if missing:
        raise ValueError(
            f"Refusing to overwrite {phase}: live ceh_* ref(s) would be deleted: {missing}"
        )


def _assert_expr_len(phase: str, rules: list[dict[str, Any]]) -> None:
    for idx, rule in enumerate(rules):
        expr = rule.get("expression")
        if not isinstance(expr, str) or not expr.strip():
            raise ValueError(
                f"{phase} rules[{idx}] ({rule.get('ref')}) missing expression"
            )
        if len(expr) >= WAF_EXPR_LIMIT:
            raise ValueError(
                f"{phase} rules[{idx}] ({rule.get('ref')}) expression length {len(expr)} >= {WAF_EXPR_LIMIT}"
            )


def _unwrap_outer_parens(expr: str) -> str:
    """Strip one or more redundant outer (...) pairs enclosing the entire expression."""
    s = expr.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        in_quote = False
        escaped = False
        closes_at_end = False
        for i, ch in enumerate(s):
            if in_quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_quote = False
                continue
            if ch == '"':
                in_quote = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    closes_at_end = i == len(s) - 1
                    break
        if closes_at_end:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top_level_keyword(expr: str, keyword: str) -> list[str]:
    """Split a Wirefilter expression on top-level ` or ` / ` and ` outside quotes/parens/braces."""
    parts: list[str] = []
    depth_paren = 0
    depth_brace = 0
    in_quote = False
    escaped = False
    start = 0
    kw = f" {keyword} "
    kw_len = len(kw)
    n = len(expr)
    i = 0
    while i < n:
        ch = expr[i]
        if in_quote:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quote = False
            i += 1
            continue
        if ch == '"':
            in_quote = True
            i += 1
            continue
        if ch == "(":
            depth_paren += 1
        elif ch == ")":
            depth_paren -= 1
        elif ch == "{":
            depth_brace += 1
        elif ch == "}":
            depth_brace -= 1
        elif (
            depth_paren == 0 and depth_brace == 0 and expr[i : i + kw_len].lower() == kw
        ):
            parts.append(expr[start:i].strip())
            start = i + kw_len
            i += kw_len
            continue
        i += 1
    parts.append(expr[start:].strip())
    return [p for p in parts if p]


def _strip_zaraz_post(expr: str) -> str:
    """Remove allow_zaraz_post clause from ceh_waf_1 and refuse if it still appears."""
    if "/cdn-cgi/zaraz/" not in expr:
        return expr
    cleaned = expr
    cleaned = cleaned.replace(f"({ZARAZ_CLAUSE} or ", "(")
    cleaned = cleaned.replace(f" or {ZARAZ_CLAUSE})", ")")
    cleaned = cleaned.replace(f"{ZARAZ_CLAUSE} or ", "")
    cleaned = cleaned.replace(f" or {ZARAZ_CLAUSE}", "")
    cleaned = re.sub(
        r'\s*and not \(http\.request\.method eq "POST" and '
        + re.escape(ZARAZ_CLAUSE)
        + r"\)?",
        "",
        cleaned,
    )
    if "/cdn-cgi/zaraz/" in cleaned:
        raise ValueError(
            "Unable to remove allow_zaraz_post (/cdn-cgi/zaraz/) from ceh_waf_1 cleanly"
        )
    return cleaned


def _extract_host_clauses_from_backup_waf1(
    backup_expr: str,
) -> tuple[list[str], list[str]]:
    """Return (top_level_or_clauses, post_exception_or_clauses) for intake/ops hosts."""
    or_clauses: list[str] = []
    post_clauses: list[str] = []

    inner = _unwrap_outer_parens(backup_expr)
    for branch in _split_top_level_keyword(inner, "or"):
        if DATA_HOST in branch:
            continue
        branch_unwrapped = _unwrap_outer_parens(branch)
        if 'http.request.method eq "POST"' in branch and any(
            h in branch for h in PRESERVED_WAF1_HOSTS
        ):
            match = re.search(
                r'not\s*\(\s*http\.request\.method\s+eq\s+"POST"\s+and\s+(.+)\s*\)\s*$',
                branch_unwrapped,
                re.IGNORECASE | re.DOTALL,
            )
            if match:
                post_inner = _unwrap_outer_parens(match.group(1))
                for pbranch in _split_top_level_keyword(post_inner, "or"):
                    if (
                        any(h in pbranch for h in PRESERVED_WAF1_HOSTS)
                        and pbranch not in post_clauses
                    ):
                        post_clauses.append(pbranch)
            continue
        if any(h in branch for h in PRESERVED_WAF1_HOSTS) and branch not in or_clauses:
            or_clauses.append(branch)

    # Also check top-level `and not (...)` guard clauses inside the unwrapped group.
    for and_branch in _split_top_level_keyword(inner, "and"):
        if DATA_HOST in and_branch:
            continue
        if and_branch.lower().startswith("not ") and any(
            h in and_branch for h in PRESERVED_WAF1_HOSTS
        ):
            if and_branch not in or_clauses:
                or_clauses.append(and_branch)

    return or_clauses, post_clauses


def _inject_post_exception_clauses(
    base_expr: str, post_clauses: list[str]
) -> tuple[str, list[str]]:
    """Merge preserved POST-exception clauses into base ceh_waf_1's POST guard if present."""
    if not post_clauses:
        return base_expr, []
    pattern = re.compile(
        r'(http\.request\.method\s+eq\s+"POST"\s+and\s+)(\([^()]*(?:\([^()]*\)[^()]*)*\)|http\.request\.uri\.path\s+eq\s+"[^"]+")',
        re.IGNORECASE,
    )
    match = pattern.search(base_expr)
    if not match:
        return base_expr, post_clauses
    existing_post = _unwrap_outer_parens(match.group(2))
    additions = [c for c in post_clauses if c not in existing_post]
    if not additions:
        return base_expr, []
    merged_post = "(" + " or ".join([existing_post, *additions]) + ")"
    updated = base_expr[: match.start(2)] + merged_post + base_expr[match.end(2) :]
    return updated, []


def _extract_skip_hosts(expr: str) -> list[str]:
    hosts: list[str] = []
    in_match = re.search(
        r"\bnot\s+(?:\(\s*http\.host\s+in\s+\{([^}]+)\}\s*\)|http\.host\s+in\s+\{([^}]+)\})",
        expr,
    )
    if in_match:
        group_body = (
            in_match.group(1) if in_match.group(1) is not None else in_match.group(2)
        )
        for h in re.findall(r'"([^"]+)"', group_body):
            hl = h.strip().lower()
            if hl and hl not in hosts:
                hosts.append(hl)
    for h in re.findall(r'\bhttp\.host\s+ne\s+"([^"]+)"', expr):
        hl = h.strip().lower()
        if hl and hl not in hosts:
            hosts.append(hl)
    return hosts


def ensure_skip_hosts(expr: str, required_hosts: list[str]) -> str:
    """Ensure every hostname in required_hosts is excluded via skip_hosts in a WAF expression."""
    existing = _extract_skip_hosts(expr)
    merged = list(existing)
    for host in required_hosts:
        hl = host.strip().lower()
        if hl and hl not in merged:
            merged.append(hl)
    if not merged:
        return expr

    if len(merged) == 1:
        guard = f'and http.host ne "{merged[0]}"'
    else:
        quoted = " ".join(f'"{h}"' for h in merged)
        guard = f"and not http.host in {{{quoted}}}"

    in_re = re.compile(
        r"and\s+not\s+(?:\(\s*http\.host\s+in\s+\{[^}]+\}\s*\)|http\.host\s+in\s+\{[^}]+\})"
    )
    if in_re.search(expr):
        return in_re.sub(guard, expr, count=1)

    ne_re = re.compile(r'and\s+http\.host\s+ne\s+"[^"]+"')
    if ne_re.search(expr):
        return ne_re.sub(guard, expr, count=1)

    bot_suffix = "and not cf.client.bot)"
    if expr.endswith(bot_suffix):
        return expr[: -len(bot_suffix)] + f"{guard} {bot_suffix}"

    if len(merged) == 1:
        return f'({expr} and http.host ne "{merged[0]}")'
    quoted = " ".join(f'"{h}"' for h in merged)
    return f"({expr} and not http.host in {{{quoted}}})"


def build_redirect_allowlist_rule(services_cfg: dict[str, Any]) -> dict[str, Any]:
    artifacts = list(services_cfg["published_artifacts"])
    badges = [f"/badges/{svc['slug']}.svg" for svc in services_cfg["services"]]
    all_paths = artifacts + badges
    if len(all_paths) != 44:
        raise ValueError(f"Expected 44 allowlisted paths, got {len(all_paths)}")
    quoted = " ".join(f'"{p}"' for p in all_paths)
    expr = (
        f'(http.host eq "{DATA_HOST}" and not (http.request.uri.path in {{{quoted}}}))'
    )
    if len(expr) >= WAF_EXPR_LIMIT:
        raise ValueError(
            f"Redirect allowlist expression length {len(expr)} >= {WAF_EXPR_LIMIT}"
        )
    return {
        "ref": "ceh_redir_eyeeh_allowlist",
        "action": "redirect",
        "action_parameters": {
            "from_value": {
                "target_url": {"value": NOT_FOUND_REDIRECT_URL},
                "status_code": 302,
                "preserve_query_string": False,
            }
        },
        "description": "Redirect unknown data.eyeeh.ca paths to EyeEh 404 page",
        "enabled": True,
        "expression": expr,
    }


def _upsert_rule_by_ref(
    existing_rules: list[dict[str, Any]],
    new_rule: dict[str, Any],
) -> list[dict[str, Any]]:
    target_ref = new_rule["ref"]
    out: list[dict[str, Any]] = []
    replaced = False
    for rule in existing_rules:
        if rule.get("ref") == target_ref:
            out.append(copy.deepcopy(new_rule))
            replaced = True
        else:
            out.append(_strip_read_only(rule))
    if not replaced:
        out.append(copy.deepcopy(new_rule))
    return out


def render_edge_rules(
    services_path: Path,
    backups_dir: Path,
    bundle_path: Path,
    output_dir: Path,
    force_redirect_fallback: bool = False,
    omit_cache_key: bool = False,
) -> dict[str, Any]:
    services_cfg = json.loads(services_path.read_text(encoding="utf-8"))
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))

    zones = bundle.get("zones")
    if not isinstance(zones, dict) or "titanhold.ca" not in zones:
        raise ValueError("waf_rules_bundle.json must contain zones['titanhold.ca']")
    bundle_waf = zones["titanhold.ca"]
    if not isinstance(bundle_waf, list) or len(bundle_waf) < 4:
        raise ValueError(
            f"zones['titanhold.ca'] must contain at least 4 rules, got {len(bundle_waf) if isinstance(bundle_waf, list) else type(bundle_waf).__name__}"
        )

    backups: dict[str, list[dict[str, Any]]] = {}
    for phase in REQUIRED_BACKUP_PHASES:
        backups[phase] = _load_backup_rules(backups_dir, phase, required=True)
    for phase in OPTIONAL_BACKUP_PHASES:
        backups[phase] = _load_backup_rules(backups_dir, phase, required=False)

    # 1. http_request_firewall_custom
    live_fw = backups[PHASE_FIREWALL]
    backup_by_ref = {r.get("ref"): r for r in live_fw if isinstance(r.get("ref"), str)}
    if "ceh_waf_5" not in backup_by_ref:
        raise ValueError(
            "Backup http_request_firewall_custom is missing required ceh_waf_5 rule"
        )
    live_waf5 = backup_by_ref["ceh_waf_5"]
    live_waf5_expr = live_waf5.get("expression")

    base_waf1 = _strip_read_only(bundle_waf[0])
    base_waf1["ref"] = "ceh_waf_1"
    base_waf1_expr = _strip_zaraz_post(str(base_waf1.get("expression") or ""))

    backup_waf1_expr = str(
        (backup_by_ref.get("ceh_waf_1") or {}).get("expression") or ""
    )
    preserved_or_clauses: list[str] = []
    preserved_post_clauses: list[str] = []
    if backup_waf1_expr:
        preserved_or_clauses, preserved_post_clauses = (
            _extract_host_clauses_from_backup_waf1(backup_waf1_expr)
        )
        # Filter out hosts already represented in the bundle expression.
        preserved_post_clauses = [
            c for c in preserved_post_clauses if c not in base_waf1_expr
        ]
        base_waf1_expr, unmerged_post = _inject_post_exception_clauses(
            base_waf1_expr, preserved_post_clauses
        )
        if unmerged_post:
            preserved_or_clauses.extend(
                f'not (http.request.method eq "POST" and {c})' for c in unmerged_post
            )
        extra_or: list[str] = []
        extra_and_not: list[str] = []
        for clause in preserved_or_clauses:
            clause_hosts = [h for h in PRESERVED_WAF1_HOSTS if h in clause]
            if clause_hosts and all(h in base_waf1_expr for h in clause_hosts):
                continue
            if clause.lower().startswith("not "):
                extra_and_not.append(clause)
            else:
                extra_or.append(clause)
        if extra_or:
            base_waf1_expr = f"({base_waf1_expr} or {' or '.join(extra_or)})"
        if extra_and_not:
            base_waf1_expr = f"({base_waf1_expr} and {' and '.join(extra_and_not)})"

    if "/cdn-cgi/zaraz/" in base_waf1_expr:
        raise ValueError(
            "allow_zaraz_post (/cdn-cgi/zaraz/) must not appear in ceh_waf_1"
        )

    full_eyeeh_lock = build_ceh_waf_1_expression(services_cfg)
    candidate_inline_expr = f"({base_waf1_expr} or {full_eyeeh_lock})"
    use_redirect_fallback = (
        force_redirect_fallback or len(candidate_inline_expr) >= WAF_EXPR_LIMIT
    )

    if use_redirect_fallback:
        composed_waf1_expr = f"({base_waf1_expr} or {GET_HEAD_ONLY_LOCK})"
        mode = "redirect_fallback"
    else:
        composed_waf1_expr = candidate_inline_expr
        mode = "inline_40_path"

    if "/cdn-cgi/zaraz/" in composed_waf1_expr:
        raise ValueError(
            "allow_zaraz_post (/cdn-cgi/zaraz/) leaked into final ceh_waf_1"
        )
    for host in PRESERVED_WAF1_HOSTS:
        if host in backup_waf1_expr and host not in composed_waf1_expr:
            raise ValueError(f"Live ceh_waf_1 clause for {host} was not preserved")
    for pattern in PRESERVED_WAF1_PATTERNS:
        if pattern in backup_waf1_expr and pattern not in composed_waf1_expr:
            raise ValueError(f"Live ceh_waf_1 pattern {pattern!r} was not preserved")

    base_waf1["expression"] = composed_waf1_expr

    composed_fw_rules: list[dict[str, Any]] = [base_waf1]
    for idx in (2, 3, 4):
        rule = _strip_read_only(bundle_waf[idx - 1])
        ref = f"ceh_waf_{idx}"
        rule["ref"] = ref
        required_skips = _extract_skip_hosts(
            str((backup_by_ref.get(ref) or {}).get("expression") or "")
        )
        if DATA_HOST not in required_skips:
            required_skips.append(DATA_HOST)
        rule["expression"] = ensure_skip_hosts(
            str(rule.get("expression") or ""), required_skips
        )
        composed_fw_rules.append(rule)

    composed_fw_rules.append(_strip_read_only(live_waf5))

    if len(composed_fw_rules) != 5:
        raise ValueError(f"Expected 5 WAF rules, got {len(composed_fw_rules)}")
    if composed_fw_rules[4].get("ref") != "ceh_waf_5":
        raise ValueError("rules[4] must have ref == 'ceh_waf_5'")
    if composed_fw_rules[4].get("expression") != live_waf5_expr:
        raise ValueError("ceh_waf_5 expression does not match backup verbatim")
    _assert_refs_preserved(PHASE_FIREWALL, live_fw, composed_fw_rules)
    _assert_expr_len(PHASE_FIREWALL, composed_fw_rules)

    # 2. http_request_transform (strip query strings on data.eyeeh.ca)
    rw_rule: dict[str, Any] = {
        "ref": "ceh_rw_eyeeh_strip_qs",
        "action": "rewrite",
        "action_parameters": {"uri": {"query": {"value": ""}}},
        "description": "Strip query strings on data.eyeeh.ca to prevent R2 cache busting",
        "enabled": True,
        "expression": f'(http.host eq "{DATA_HOST}")',
    }
    composed_transform = _upsert_rule_by_ref(backups[PHASE_TRANSFORM], rw_rule)
    _assert_refs_preserved(
        PHASE_TRANSFORM, backups[PHASE_TRANSFORM], composed_transform
    )
    _assert_expr_len(PHASE_TRANSFORM, composed_transform)

    # 3. http_request_cache_settings (respect_origin; never override_origin)
    cache_params: dict[str, Any] = {
        "cache": True,
        "edge_ttl": {"mode": "respect_origin"},
        "browser_ttl": {"mode": "respect_origin"},
    }
    if not omit_cache_key:
        # Ignore all query strings in cache key alongside http_request_transform stripping.
        cache_params["cache_key"] = {
            "custom_key": {
                "query_string": {
                    "exclude": {"all": True},
                }
            }
        }
    cache_rule: dict[str, Any] = {
        "ref": "ceh_cache_eyeeh_data",
        "action": "set_cache_settings",
        "action_parameters": cache_params,
        "description": "Cache data.eyeeh.ca respecting origin RFC 9111 Cache-Control",
        "enabled": True,
        "expression": f'(http.host eq "{DATA_HOST}")',
    }
    composed_cache = _upsert_rule_by_ref(backups[PHASE_CACHE], cache_rule)
    if cache_rule["action_parameters"]["edge_ttl"]["mode"] != "respect_origin":
        raise ValueError("edge_ttl.mode must be 'respect_origin'")
    if cache_rule["action_parameters"]["browser_ttl"]["mode"] != "respect_origin":
        raise ValueError("browser_ttl.mode must be 'respect_origin'")
    _assert_refs_preserved(PHASE_CACHE, backups[PHASE_CACHE], composed_cache)
    _assert_expr_len(PHASE_CACHE, composed_cache)

    # 4. http_response_headers_transform (ceh_hdr_2 strictly after ceh_hdr_1)
    live_hdr = backups[PHASE_RESP_HEADERS]
    hdr_rules = [_strip_read_only(r) for r in live_hdr if r.get("ref") != "ceh_hdr_2"]
    hdr1_indices = [i for i, r in enumerate(hdr_rules) if r.get("ref") == "ceh_hdr_1"]
    if not hdr1_indices:
        raise ValueError(
            "Backup http_response_headers_transform is missing required ceh_hdr_1 rule"
        )
    hdr2_rule: dict[str, Any] = {
        "ref": "ceh_hdr_2",
        "action": "rewrite",
        "action_parameters": {
            "headers": {
                "Cross-Origin-Resource-Policy": {
                    "operation": "set",
                    "value": "cross-origin",
                },
                "Access-Control-Allow-Origin": {"operation": "set", "value": "*"},
                "X-Content-Type-Options": {"operation": "set", "value": "nosniff"},
                "Content-Security-Policy": {
                    "operation": "set",
                    "value": "default-src 'none'; sandbox",
                },
                "Referrer-Policy": {"operation": "set", "value": "no-referrer"},
            }
        },
        "description": "Set cross-origin and sandbox security response headers on data.eyeeh.ca",
        "enabled": True,
        "expression": f'(http.host eq "{DATA_HOST}")',
    }
    hdr_rules.append(hdr2_rule)
    idx_hdr1 = next(i for i, r in enumerate(hdr_rules) if r.get("ref") == "ceh_hdr_1")
    idx_hdr2 = next(i for i, r in enumerate(hdr_rules) if r.get("ref") == "ceh_hdr_2")
    if idx_hdr2 <= idx_hdr1:
        raise ValueError("ceh_hdr_2 must be ordered strictly after ceh_hdr_1")
    _assert_refs_preserved(PHASE_RESP_HEADERS, live_hdr, hdr_rules)
    _assert_expr_len(PHASE_RESP_HEADERS, hdr_rules)

    # 5. http_config_settings (preserve ceh_cfg_1 and ceh_cfg_2 verbatim)
    live_cfg = backups[PHASE_CONFIG]
    composed_cfg = [_strip_read_only(r) for r in live_cfg]
    cfg_by_ref = {
        r.get("ref"): r for r in composed_cfg if isinstance(r.get("ref"), str)
    }
    if "ceh_cfg_1" not in cfg_by_ref:
        raise ValueError(
            "Backup http_config_settings is missing required ceh_cfg_1 rule"
        )
    cfg1 = cfg_by_ref["ceh_cfg_1"]
    if (
        cfg1.get("expression") != "true"
        or (cfg1.get("action_parameters") or {}).get("disable_rum") is not True
    ):
        raise ValueError(
            "ceh_cfg_1 must preserve disable_rum: true with expression 'true'"
        )
    if "ceh_cfg_2" in cfg_by_ref:
        cfg2_live = next(r for r in live_cfg if r.get("ref") == "ceh_cfg_2")
        if cfg_by_ref["ceh_cfg_2"].get("expression") != cfg2_live.get("expression"):
            raise ValueError("ceh_cfg_2 expression mismatch")
    _assert_refs_preserved(PHASE_CONFIG, live_cfg, composed_cfg)
    _assert_expr_len(PHASE_CONFIG, composed_cfg)

    output_dir.mkdir(parents=True, exist_ok=True)
    emitted: dict[str, str] = {}
    phase_payloads: dict[str, list[dict[str, Any]]] = {
        PHASE_FIREWALL: composed_fw_rules,
        PHASE_TRANSFORM: composed_transform,
        PHASE_CACHE: composed_cache,
        PHASE_RESP_HEADERS: hdr_rules,
        PHASE_CONFIG: composed_cfg,
    }

    if use_redirect_fallback:
        live_redir = backups[PHASE_REDIRECT]
        redir_rule = build_redirect_allowlist_rule(services_cfg)
        composed_redir = _upsert_rule_by_ref(live_redir, redir_rule)
        _assert_refs_preserved(PHASE_REDIRECT, live_redir, composed_redir)
        _assert_expr_len(PHASE_REDIRECT, composed_redir)
        phase_payloads[PHASE_REDIRECT] = composed_redir

    for phase, rules in phase_payloads.items():
        out_path = output_dir / f"titanhold-{phase}-entrypoint.json"
        _write_json_lf(out_path, {"rules": rules})
        emitted[phase] = str(out_path)

    pages_redirect_path = output_dir / "pages-dev-redirect-entry.json"
    pages_redirect_entry = {
        "redirect": {
            "source_url": f"{PAGES_DEV_HOST}/",
            "target_url": f"https://{SITE_HOST}/",
            "status_code": 301,
            "include_subdomains": True,
            "subpath_matching": True,
            "preserve_query_string": True,
            "preserve_path_suffix": True,
        }
    }
    _write_json_lf(pages_redirect_path, pages_redirect_entry)

    summary = {
        "mode": mode,
        "ceh_waf_1_length": len(composed_waf1_expr),
        "inline_candidate_length": len(candidate_inline_expr),
        "waf_rule_lengths": [len(r["expression"]) for r in composed_fw_rules],
        "cache_key_omitted": omit_cache_key,
        "emitted_phases": sorted(phase_payloads.keys()),
        "pages_dev_redirect_entry": str(pages_redirect_path),
    }
    _write_json_lf(output_dir / "render-summary.json", summary)
    return summary


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render scoped titanhold.ca phase entrypoints for EyeEh."
    )
    parser.add_argument("--services", type=Path, default=Path("config/services.json"))
    parser.add_argument("--backups-dir", type=Path, required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--force-redirect-fallback",
        action="store_true",
        help="Force 88-char GET/HEAD-only ceh_waf_1 lock + Single Redirect 44-path allowlist.",
    )
    parser.add_argument(
        "--omit-cache-key",
        action="store_true",
        help="Omit cache_key.custom_key and rely solely on http_request_transform query stripping.",
    )
    args = parser.parse_args(argv)

    summary = render_edge_rules(
        services_path=args.services.resolve(),
        backups_dir=args.backups_dir.resolve(),
        bundle_path=args.bundle.resolve(),
        output_dir=args.output_dir.resolve(),
        force_redirect_fallback=args.force_redirect_fallback,
        omit_cache_key=args.omit_cache_key,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
