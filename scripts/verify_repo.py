#!/usr/bin/env python3
"""Zero-dependency repository and wiki invariant verifier for EyeEh."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

REQUIRED_VENDOR_SLUGS = {
    "microsoft-365",
    "microsoft-azure",
    "google-workspace",
    "google-cloud",
    "ubiquiti",
    "synology",
    "ring",
    "clover",
}

REQUIRED_D1_TABLES = {
    "service_state",
    "incidents",
    "state_transitions",
    "hourly_rollups",
    "daily_rollups",
    "artifact_digests",
    "quota_ledger",
}

REQUIRED_SITE_FILES = {
    "index.html",
    "breaches/index.html",
    "network/index.html",
    "region-unavailable/index.html",
    "404.html",
    "assets/css/eyeeh.css",
    "assets/js/eyeeh.js",
    "assets/js/breaches.js",
    "assets/js/network.js",
    "assets/data/catalog-fallback.json",
    "sitemap.xml",
    "_headers",
    "robots.txt",
    "llms.txt",
    ".well-known/security.txt",
}

ALLOWED_INDEX_SCRIPT_TAG = '<script src="/assets/js/eyeeh.js" defer></script>'
ALLOWED_INDEX_SCRIPT_TAG_RE = re.compile(
    r'^<script src="/assets/js/eyeeh\.js(?:\?v=\d+)?" defer></script>$'
)
ALLOWED_BREACHES_SCRIPT_TAG_RE = re.compile(
    r'^<script src="/assets/js/breaches\.js(?:\?v=\d+)?" defer></script>$'
)
ALLOWED_NETWORK_SCRIPT_TAG_RE = re.compile(
    r'^<script src="/assets/js/network\.js(?:\?v=\d+)?" defer></script>$'
)
CATALOG_INTERNAL_FIELDS = frozenset(
    {"shard", "allowed_hosts", "probe_config", "advisory_config", "notes"}
)
SCRIPT_TAG_BLOCK_RE = re.compile(
    r"<script\b[^>]*>.*?</script\s*>", re.IGNORECASE | re.DOTALL
)
INLINE_STYLE_ATTR_RE = re.compile(r"<[a-zA-Z][^>]*\s+style\s*=", re.IGNORECASE)
INLINE_EVENT_ATTR_RE = re.compile(r"<[a-zA-Z][^>]*\s+on[a-zA-Z]+\s*=", re.IGNORECASE)
UNSAFE_SINKS = ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write")
EVAL_CALL_RE = re.compile(r"\beval\s*\(")

REQUIRED_WIKI_FILES = (
    "Home.md",
    "Architecture-and-Quota-Design.md",
    "UI-and-Data-Contracts.md",
    "Security-and-Edge-Hardening.md",
    "Canadian-Service-Catalog.md",
    "Implementation-Roadmap-and-Runbook.md",
    "Architecture-Decision-Records-and-Audits.md",
    "_Sidebar.md",
    "_Footer.md",
)

DEEP_WIKI_PAGES = (
    "Architecture-and-Quota-Design.md",
    "UI-and-Data-Contracts.md",
    "Security-and-Edge-Hardening.md",
    "Canadian-Service-Catalog.md",
    "Implementation-Roadmap-and-Runbook.md",
    "Architecture-Decision-Records-and-Audits.md",
)

ALLOWED_ADAPTERS = {"platform_probe", "official_link_only"}
ALLOWED_ADVISORY_ADAPTERS = {
    "statuspage_incidents",
    "statuspage_status",
    "rss_atom",
    "slack_json",
    "stripe_json",
}
ALLOWED_PROBE_TYPES = {
    "oidc_discovery",
    "jwks_keys",
    "api_health",
    "api_auth_gateway",
    "service_ping",
    "auth_portal",
    "http_head",
    "cors_preflight",
    "bgp_as_overview",
}
ALLOWED_PROBE_METHODS = {"GET", "HEAD", "OPTIONS"}
ALLOWED_ASN_ROLES = {"origin", "edge", "backbone", "dns", "byoip_origin"}
STATUS_PAGE_HOST_SUBSTRINGS = (
    "statuspage.io",
    "status.io",
    "cloudflarestatus.com",
    "githubstatus.com",
    "slack-status.com",
    "statusgator",
    "instatus",
    "betterstack",
    "zoomstatus.com",
    "shopifystatus.com",
    "issquareup.com",
)
MAX_EXTERNAL_FETCHES_PER_SHARD = 30
MIN_DEEP_WIKI_LINES = 100

BINARY_EXTENSIONS = {".png", ".ico", ".jpg", ".jpeg", ".gif", ".webp", ".woff2", ".pdf"}
SKIP_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".wrangler",
    ".cf",
    "dist",
    "output",
}
SKIP_ROOT_FILES = {"wrangler.deploy.jsonc"}

FORBIDDEN_PHONE_1 = "416" + "-" + "276" + "-" + "2021"
FORBIDDEN_PHONE_2 = "416" + "276" + "2021"
FORBIDDEN_TITLE_RE = re.compile(r"\b" + "eng" + "ineer" + r"\w*", re.IGNORECASE)
STALE_TERM_1 = "official_link_and_" + "reachability"
STALE_TERM_2 = "azurecomcdn." + "azureedge.net"
STALE_TERMS = (STALE_TERM_1, STALE_TERM_2)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
S_MAXAGE_RE = re.compile(r"\bs-maxage=\d+", re.IGNORECASE)


def _count_preceding_backslashes(line: str, index: int) -> int:
    count = 0
    pos = index - 1
    while pos >= 0 and line[pos] == "\\":
        count += 1
        pos -= 1
    return count


def find_unescaped_currency(text: str) -> list[tuple[int, str]]:
    """Return (1-based line, snippet) pairs for unescaped $<digit> outside Markdown code."""
    hits: list[tuple[int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    inline_tick_len = 0

    for line_no, line in enumerate(text.splitlines(), start=1):
        stripped = line.lstrip(" ")
        leading_spaces = len(line) - len(stripped)

        if fence_char is not None:
            if leading_spaces <= 3:
                marker_len = len(stripped) - len(stripped.lstrip(fence_char))
                if marker_len >= fence_len and stripped[marker_len:].strip() == "":
                    fence_char = None
                    fence_len = 0
            continue

        if leading_spaces <= 3 and stripped:
            first = stripped[0]
            if first in ("`", "~"):
                marker_len = len(stripped) - len(stripped.lstrip(first))
                if marker_len >= 3 and (
                    first == "~" or "`" not in stripped[marker_len:]
                ):
                    fence_char = first
                    fence_len = marker_len
                    inline_tick_len = 0
                    continue

        if stripped.strip() == "":
            inline_tick_len = 0
            continue

        i = 0
        n = len(line)
        while i < n:
            ch = line[i]
            if ch == "`":
                j = i
                while j < n and line[j] == "`":
                    j += 1
                run_len = j - i
                if inline_tick_len == 0:
                    if _count_preceding_backslashes(line, i) % 2 == 0:
                        inline_tick_len = run_len
                elif run_len == inline_tick_len:
                    inline_tick_len = 0
                i = j
                continue

            if (
                inline_tick_len == 0
                and ch == "$"
                and i + 1 < n
                and line[i + 1].isdigit()
            ):
                if _count_preceding_backslashes(line, i) % 2 == 0:
                    start = max(0, i - 10)
                    end = min(n, i + 12)
                    hits.append((line_no, line[start:end].strip()))
            i += 1

    return hits


def build_ceh_waf_1_expression(config: dict) -> str:
    """Build the 44-path ceh_waf_1 expression for data.eyeeh.ca."""
    artifacts = list(config["published_artifacts"])
    badges = [f"/badges/{svc['slug']}.svg" for svc in config["services"]]
    all_paths = artifacts + badges
    if len(all_paths) != 44:
        raise AssertionError(f"Expected 44 allowlisted paths, got {len(all_paths)}")
    quoted = " ".join(f'"{p}"' for p in all_paths)
    return (
        '(http.host eq "data.eyeeh.ca" and '
        '(not (http.request.method in {"GET" "HEAD"}) or '
        f"not (http.request.uri.path in {{{quoted}}})"
        "))"
    )


def _validate_https_url(url: str, allowed_hosts: list[str], label: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise AssertionError(f"{label} must use https://, got {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise AssertionError(f"{label} must not contain URL credentials: {url!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise AssertionError(f"{label} has invalid port: {url!r}") from exc
    if port not in (None, 443):
        raise AssertionError(f"{label} must use port 443, got {port!r} in {url!r}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise AssertionError(f"{label} missing hostname: {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise AssertionError(f"{label} must not use IP literal: {url!r}")
    if host not in [h.lower() for h in allowed_hosts]:
        raise AssertionError(
            f"{label} host {host!r} not in allowed_hosts {allowed_hosts!r}"
        )


def _validate_probe_url(
    url: str, official_url: str, allowed_hosts: list[str], label: str
) -> None:
    _validate_https_url(url, allowed_hosts, label)
    if url == official_url:
        raise AssertionError(f"{label} must not equal official_status_url: {url!r}")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    if host.startswith("status.") or any(
        s in host for s in STATUS_PAGE_HOST_SUBSTRINGS
    ):
        raise AssertionError(f"{label} must not target a status-page host: {host!r}")
    if host.startswith("www.") and parsed.path in ("", "/"):
        raise AssertionError(
            f"{label} must not target a bare www. marketing homepage: {url!r}"
        )


def _validate_network_metadata(network: object, slug: str) -> None:
    if not isinstance(network, dict):
        raise AssertionError(f"{slug}.network must be an object")
    for field in (
        "service_hosts",
        "observed_prefixes",
        "authoritative_ns",
        "dns_cert_targets",
    ):
        vals = network.get(field)
        if (
            not isinstance(vals, list)
            or not vals
            or not all(isinstance(v, str) and v for v in vals)
        ):
            raise AssertionError(
                f"{slug}.network.{field} must be a non-empty list of strings"
            )
    for prefix in network["observed_prefixes"]:
        try:
            ipaddress.ip_network(prefix, strict=True)
        except ValueError as exc:
            raise AssertionError(f"{slug}.network invalid CIDR {prefix!r}") from exc
    asns = network.get("asns")
    if not isinstance(asns, list) or not asns:
        raise AssertionError(f"{slug}.network.asns must be a non-empty list")
    for entry in asns:
        if not isinstance(entry, dict):
            raise AssertionError(f"{slug}.network.asns entry must be an object")
        asn = entry.get("asn")
        if not isinstance(asn, int) or isinstance(asn, bool) or asn <= 0:
            raise AssertionError(f"{slug}.network.asns invalid ASN {asn!r}")
        if not isinstance(entry.get("holder"), str) or not entry["holder"]:
            raise AssertionError(f"{slug}.network AS{asn} missing holder")
        if entry.get("role") not in ALLOWED_ASN_ROLES:
            raise AssertionError(
                f"{slug}.network AS{asn} invalid role {entry.get('role')!r}"
            )
    if not isinstance(network.get("bgp_monitor_ready"), bool):
        raise AssertionError(f"{slug}.network.bgp_monitor_ready must be boolean")
    for url_field in ("ip_ranges_url", "ip_ranges_docs_url"):
        val = network.get(url_field)
        if val is not None:
            parsed = urlparse(val) if isinstance(val, str) else None
            if parsed is None or parsed.scheme != "https" or not parsed.hostname:
                raise AssertionError(
                    f"{slug}.network.{url_field} must be null or https:// URL, got {val!r}"
                )


def verify_services_config(repo_root: Path) -> tuple[dict, str]:
    config_path = repo_root / "config" / "services.json"
    if not config_path.is_file():
        raise AssertionError("Missing config/services.json")
    config = json.loads(config_path.read_text(encoding="utf-8"))

    if config.get("schema_version") != 4:
        raise AssertionError(
            f"Expected schema_version == 4, got {config.get('schema_version')!r}"
        )

    services = config.get("services", [])
    if len(services) != 33:
        raise AssertionError(f"Expected 33 services, got {len(services)}")

    slugs = [s["slug"] for s in services]
    if len(set(slugs)) != 33:
        raise AssertionError("Duplicate slugs found in config/services.json")

    missing_required = REQUIRED_VENDOR_SLUGS - set(slugs)
    if missing_required:
        raise AssertionError(
            f"Missing required vendor slugs: {sorted(missing_required)}"
        )

    shard_counts = {0: 0, 1: 0, 2: 0}
    shard_fetches = {0: 0, 1: 0, 2: 0}
    for svc in services:
        slug = svc["slug"]
        shard = svc.get("shard")
        if shard not in shard_counts:
            raise AssertionError(f"Invalid shard {shard!r} for {slug}")
        shard_counts[shard] += 1
        adapter = svc.get("adapter")
        if adapter not in ALLOWED_ADAPTERS:
            raise AssertionError(f"Unknown adapter {adapter!r} for {slug}")
        allowed_hosts = svc.get("allowed_hosts", [])
        official_url = svc["official_status_url"]
        _validate_https_url(official_url, allowed_hosts, f"{slug}.official_status_url")
        probe_config = svc.get("probe_config")
        if adapter == "official_link_only":
            if (
                probe_config is not None
                or svc.get("probe_endpoint") is not None
                or svc.get("probe_type") is not None
            ):
                raise AssertionError(
                    f"{slug} is official_link_only and must have null probe fields"
                )
        else:
            if svc.get("probe_type") not in ALLOWED_PROBE_TYPES:
                raise AssertionError(
                    f"{slug} has invalid probe_type {svc.get('probe_type')!r}"
                )
            if not isinstance(probe_config, dict):
                raise AssertionError(
                    f"{slug} uses {adapter} and must define probe_config"
                )
            probe_url = probe_config.get("url")
            if not isinstance(probe_url, str) or svc.get("probe_endpoint") != probe_url:
                raise AssertionError(
                    f"{slug}.probe_endpoint must match probe_config.url"
                )
            _validate_probe_url(
                probe_url, official_url, allowed_hosts, f"{slug}.probe_config.url"
            )
            shard_fetches[shard] += 1
            secondary_url = probe_config.get("secondary_url")
            if secondary_url is not None:
                _validate_probe_url(
                    secondary_url,
                    official_url,
                    allowed_hosts,
                    f"{slug}.probe_config.secondary_url",
                )
                shard_fetches[shard] += 1
            method = probe_config.get("method")
            if method not in ALLOWED_PROBE_METHODS:
                raise AssertionError(
                    f"{slug}.probe_config.method must be one of {sorted(ALLOWED_PROBE_METHODS)}, got {method!r}"
                )
            if method == "HEAD" and any(
                probe_config.get(k) is not None
                for k in (
                    "expect_body_contains",
                    "expect_json_keys",
                    "expect_json_nonempty",
                    "expect_json_equals",
                )
            ):
                raise AssertionError(
                    f"{slug}.probe_config HEAD method must not define body or JSON assertions"
                )
            expect_status = probe_config.get("expect_status")
            if not isinstance(expect_status, list) or not expect_status:
                raise AssertionError(
                    f"{slug}.probe_config.expect_status must be non-empty"
                )
            expect_headers = probe_config.get("expect_headers")
            if expect_headers is not None and (
                not isinstance(expect_headers, dict)
                or not all(isinstance(k, str) and isinstance(v, str) for k, v in expect_headers.items())
            ):
                raise AssertionError(f"{slug}.probe_config.expect_headers must be string map")
            if any(st in (401, 403) for st in expect_status):
                if (
                    not probe_config.get("expect_content_type")
                    and not probe_config.get("expect_body_contains")
                    and not expect_headers
                ):
                    raise AssertionError(
                        f"{slug}.probe_config accepting 401/403 must set expect_content_type, expect_body_contains, or expect_headers"
                    )
        _validate_network_metadata(svc.get("network"), slug)
        adv = svc.get("advisory_config")
        if adv is not None:
            if not isinstance(adv, dict):
                raise AssertionError(f"{slug}.advisory_config must be object or null")
            if adv.get("adapter") not in ALLOWED_ADVISORY_ADAPTERS:
                raise AssertionError(
                    f"{slug}.advisory_config invalid adapter {adv.get('adapter')!r}"
                )
            adv_url = adv.get("url")
            if not isinstance(adv_url, str):
                raise AssertionError(f"{slug}.advisory_config.url must be string")
            _validate_https_url(adv_url, allowed_hosts, f"{slug}.advisory_config.url")
            shard_fetches[shard] += 2  # up to 1 redirect hop

    if shard_counts != {0: 11, 1: 11, 2: 11}:
        raise AssertionError(
            f"Expected shard counts {{0: 11, 1: 11, 2: 11}}, got {shard_counts}"
        )
    for shard, fetches in shard_fetches.items():
        if fetches > MAX_EXTERNAL_FETCHES_PER_SHARD:
            raise AssertionError(
                f"Shard {shard} worst-case subrequests {fetches} exceed {MAX_EXTERNAL_FETCHES_PER_SHARD}"
            )

    expr = build_ceh_waf_1_expression(config)
    if len(expr) >= 1500:
        raise AssertionError(f"ceh_waf_1 expression length {len(expr)} >= 1500")

    return config, expr


def verify_worker_configs(repo_root: Path) -> None:
    wrangler_path = repo_root / "wrangler.jsonc"
    if not wrangler_path.is_file():
        raise AssertionError("Missing wrangler.jsonc")
    wrangler = json.loads(wrangler_path.read_text(encoding="utf-8"))
    if wrangler.get("workers_dev") is not False:
        raise AssertionError("wrangler.jsonc workers_dev must be false")
    if wrangler.get("preview_urls") is not False:
        raise AssertionError("wrangler.jsonc preview_urls must be false")
    if "routes" in wrangler or "route" in wrangler:
        raise AssertionError("wrangler.jsonc must not define routes")
    crons = wrangler.get("triggers", {}).get("crons", [])
    if len(crons) > 1:
        raise AssertionError(
            f"wrangler.jsonc must have <= 1 cron trigger, got {len(crons)}"
        )
    d1_dbs = wrangler.get("d1_databases", [])
    if not d1_dbs or d1_dbs[0].get("database_id") != "<D1_DATABASE_ID>":
        raise AssertionError("wrangler.jsonc must use <D1_DATABASE_ID> placeholder")

    cf_config_path = repo_root / "cloudflare.config.ts"
    if not cf_config_path.is_file():
        raise AssertionError("Missing cloudflare.config.ts")
    cf_text = cf_config_path.read_text(encoding="utf-8")
    if "workersDev: false" not in cf_text or "previewUrls: false" not in cf_text:
        raise AssertionError(
            "cloudflare.config.ts must set workersDev: false and previewUrls: false"
        )
    if "domains:" in cf_text or "routes:" in cf_text:
        raise AssertionError("cloudflare.config.ts must not define domains or routes")

    gitignore_path = repo_root / ".gitignore"
    if not gitignore_path.is_file():
        raise AssertionError("Missing .gitignore")
    ignored = {
        line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()
    }
    for local_file in SKIP_ROOT_FILES:
        if local_file not in ignored:
            raise AssertionError(
                f".gitignore must exclude local deploy overlay {local_file}"
            )
        if (repo_root / ".git").exists():
            proc = subprocess.run(
                ["git", "-C", str(repo_root), "ls-files", "--", local_file],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                raise AssertionError(
                    f"git ls-files failed for {local_file}: {proc.stderr.strip()}"
                )
            if proc.stdout.strip():
                raise AssertionError(
                    f"Local deploy overlay {local_file} must not be tracked in Git"
                )


def verify_d1_migration(repo_root: Path) -> None:
    sql_path = repo_root / "migrations" / "d1" / "0001_init.sql"
    if not sql_path.is_file():
        raise AssertionError("Missing migrations/d1/0001_init.sql")
    sql = sql_path.read_text(encoding="utf-8")
    for table in REQUIRED_D1_TABLES:
        if f"CREATE TABLE IF NOT EXISTS {table}" not in sql:
            raise AssertionError(f"Missing D1 table {table} in 0001_init.sql")
    for limit in ("25000", "500000", "5000"):
        if limit not in sql:
            raise AssertionError(f"Missing quota_ledger limit {limit} in 0001_init.sql")
    mig2_path = repo_root / "migrations" / "d1" / "0002_probe_metrics.sql"
    if not mig2_path.is_file():
        raise AssertionError("Missing migrations/d1/0002_probe_metrics.sql")
    mig2 = mig2_path.read_text(encoding="utf-8")
    for col in ("last_latency_ms", "last_http_status"):
        if col not in mig2:
            raise AssertionError(f"Missing column {col} in 0002_probe_metrics.sql")
    mig3_path = repo_root / "migrations" / "d1" / "0003_advisories_ai_breaches.sql"
    if not mig3_path.is_file():
        raise AssertionError("Missing migrations/d1/0003_advisories_ai_breaches.sql")
    mig3 = mig3_path.read_text(encoding="utf-8")
    for token in (
        "ai_analysis_json",
        "ai_calls",
        "CREATE TABLE IF NOT EXISTS breaches",
        "CREATE TABLE IF NOT EXISTS feed_sync_state",
    ):
        if token not in mig3:
            raise AssertionError(
                f"Missing token {token!r} in 0003_advisories_ai_breaches.sql"
            )
    mig4_path = repo_root / "migrations" / "d1" / "0004_breach_sources.sql"
    if not mig4_path.is_file():
        raise AssertionError("Missing migrations/d1/0004_breach_sources.sql")
    mig4 = mig4_path.read_text(encoding="utf-8")
    for token in ("ransomware_live", "cisa_kev", "verification", "is_canadian"):
        if token not in mig4:
            raise AssertionError(f"Missing token {token!r} in 0004_breach_sources.sql")
    mig5_path = repo_root / "migrations" / "d1" / "0005_leak_ransom_feeds.sql"
    if not mig5_path.is_file():
        raise AssertionError("Missing migrations/d1/0005_leak_ransom_feeds.sql")
    mig5 = mig5_path.read_text(encoding="utf-8")
    for token in ("ransomfeed", "xposedornot", "ransomlook_leaks"):
        if token not in mig5:
            raise AssertionError(
                f"Missing token {token!r} in 0005_leak_ransom_feeds.sql"
            )
    mig6_path = repo_root / "migrations" / "d1" / "0006_network_health.sql"
    if not mig6_path.is_file():
        raise AssertionError("Missing migrations/d1/0006_network_health.sql")
    mig6 = mig6_path.read_text(encoding="utf-8")
    for token in (
        "network_isp_state",
        "network_dns_state",
        "network_events",
        "network_meta",
    ):
        if token not in mig6:
            raise AssertionError(f"Missing token {token!r} in 0006_network_health.sql")
    mig7_path = repo_root / "migrations" / "d1" / "0007_audit_optimizations.sql"
    if not mig7_path.is_file():
        raise AssertionError("Missing migrations/d1/0007_audit_optimizations.sql")
    mig7 = mig7_path.read_text(encoding="utf-8")
    for token in ("poll_cache", "idx_incidents_updated"):
        if token not in mig7:
            raise AssertionError(f"Missing token {token!r} in 0007_audit_optimizations.sql")
    mig8_path = repo_root / "migrations" / "d1" / "0008_audit_indexes.sql"
    if not mig8_path.is_file():
        raise AssertionError("Missing migrations/d1/0008_audit_indexes.sql")
    mig8 = mig8_path.read_text(encoding="utf-8")
    for token in (
        "idx_transitions_observed",
        "idx_breaches_source_reported",
        "trg_quota_ledger_ai_cap_update",
    ):
        if token not in mig8:
            raise AssertionError(f"Missing token {token!r} in 0008_audit_indexes.sql")


def verify_canadian_networks_config(repo_root: Path) -> None:
    cfg_path = repo_root / "config" / "canadian-networks.json"
    if not cfg_path.is_file():
        raise AssertionError("Missing config/canadian-networks.json")
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    if cfg.get("schema_version") != 1 or cfg.get("country") != "CA":
        raise AssertionError(
            "canadian-networks.json must have schema_version=1 and country=CA"
        )
    networks = cfg.get("networks")
    if not isinstance(networks, list) or len(networks) < 15:
        raise AssertionError("canadian-networks.json must define >= 15 networks")
    seen_asns: set[int] = set()
    seen_slugs: set[str] = set()
    allowed_tiers = {"national", "regional", "independent", "satellite_infra"}
    for entry in networks:
        asn = entry.get("asn")
        if (
            not isinstance(asn, int)
            or isinstance(asn, bool)
            or asn <= 0
            or asn in seen_asns
        ):
            raise AssertionError(
                f"Invalid or duplicate ASN in canadian-networks.json: {asn!r}"
            )
        seen_asns.add(asn)
        slug = entry.get("slug")
        if not isinstance(slug, str) or not slug or slug in seen_slugs:
            raise AssertionError(f"Invalid or duplicate slug for AS{asn}")
        seen_slugs.add(slug)
        if entry.get("tier") not in allowed_tiers:
            raise AssertionError(f"Invalid tier for AS{asn}: {entry.get('tier')!r}")
    resolvers = cfg.get("dns_resolvers")
    if not isinstance(resolvers, list) or not resolvers:
        raise AssertionError("canadian-networks.json must define dns_resolvers")
    for r in resolvers:
        _validate_https_url(
            r["endpoint_url"], r["allowed_hosts"], f"dns_resolvers.{r['key']}"
        )
        if r.get("protocol") not in {"doh_json", "doh_wire"}:
            raise AssertionError(f"Invalid DoH protocol for {r.get('key')!r}")


def verify_site(repo_root: Path, services_config: dict | None = None) -> None:
    site_dir = repo_root / "site"
    if not site_dir.is_dir():
        raise AssertionError("Missing site/ directory")
    if (site_dir / "_worker.js").exists() or (site_dir / "functions").exists():
        raise AssertionError("site/ must be pure-static (no _worker.js or functions/)")
    for rel in REQUIRED_SITE_FILES:
        if not (site_dir / rel).is_file():
            raise AssertionError(f"Missing required static file site/{rel}")
    for path in site_dir.rglob("*"):
        if not path.is_file():
            continue
        suffix = path.suffix.lower()
        if suffix not in {".html", ".js"}:
            continue
        text = path.read_text(encoding="utf-8")
        lower = text.lower()
        if path == site_dir / "index.html":
            blocks = SCRIPT_TAG_BLOCK_RE.findall(text)
            if (
                len(blocks) != 1
                or not ALLOWED_INDEX_SCRIPT_TAG_RE.match(blocks[0])
                or lower.count("<script") != 1
                or lower.count("</script") != 1
            ):
                raise AssertionError(
                    f"{path} must contain only {ALLOWED_INDEX_SCRIPT_TAG} (or ?v=<n>, no inline or extra <script>)"
                )
        elif path == site_dir / "breaches" / "index.html":
            blocks = SCRIPT_TAG_BLOCK_RE.findall(text)
            if (
                len(blocks) != 1
                or not ALLOWED_BREACHES_SCRIPT_TAG_RE.match(blocks[0])
                or lower.count("<script") != 1
                or lower.count("</script") != 1
            ):
                raise AssertionError(
                    f"{path} must contain only external deferred breaches.js (no inline or extra <script>)"
                )
        elif path == site_dir / "network" / "index.html":
            blocks = SCRIPT_TAG_BLOCK_RE.findall(text)
            if (
                len(blocks) != 1
                or not ALLOWED_NETWORK_SCRIPT_TAG_RE.match(blocks[0])
                or lower.count("<script") != 1
                or lower.count("</script") != 1
            ):
                raise AssertionError(
                    f"{path} must contain only external deferred network.js (no inline or extra <script>)"
                )
        elif "<script" in lower:
            raise AssertionError(f"Inline/external <script> not allowed in {path}")
        if suffix == ".html":
            if INLINE_STYLE_ATTR_RE.search(text):
                raise AssertionError(f"Inline style attribute not allowed in {path}")
            if INLINE_EVENT_ATTR_RE.search(text):
                raise AssertionError(
                    f"Inline event handler attribute not allowed in {path}"
                )
        for sink in UNSAFE_SINKS:
            if sink in text:
                raise AssertionError(f"Unsafe DOM sink {sink!r} found in {path}")
        if EVAL_CALL_RE.search(text):
            raise AssertionError(f"Unsafe eval() call found in {path}")

    if services_config is None:
        services_config = json.loads(
            (repo_root / "config" / "services.json").read_text(encoding="utf-8")
        )
    fallback_path = site_dir / "assets" / "data" / "catalog-fallback.json"
    fallback = json.loads(fallback_path.read_text(encoding="utf-8"))
    if fallback.get("schema_version") != 4:
        raise AssertionError(
            f"catalog-fallback.json expected schema_version == 4, got {fallback.get('schema_version')!r}"
        )
    fallback_services = fallback.get("services")
    if not isinstance(fallback_services, list) or len(fallback_services) != 33:
        raise AssertionError("catalog-fallback.json must contain 33 services")
    expected_slugs = [svc["slug"] for svc in services_config.get("services", [])]
    actual_slugs = [
        svc.get("slug") for svc in fallback_services if isinstance(svc, dict)
    ]
    if actual_slugs != expected_slugs:
        raise AssertionError(
            "catalog-fallback.json slugs do not match config/services.json (exact order)"
        )
    for svc in fallback_services:
        leaked = sorted(CATALOG_INTERNAL_FIELDS & set(svc.keys()))
        if leaked:
            raise AssertionError(
                f"catalog-fallback.json leaks internal field(s) {leaked} for {svc.get('slug')!r}"
            )
        _validate_network_metadata(svc.get("network"), str(svc.get("slug")))


def verify_wiki_completeness(wiki_root: Path, services_config: dict) -> None:
    """Verify wiki page presence, minimum technical page depth, and full slug coverage."""
    if not wiki_root.is_dir():
        raise AssertionError(f"Wiki directory not found: {wiki_root}")

    missing_files = [
        name for name in REQUIRED_WIKI_FILES if not (wiki_root / name).is_file()
    ]
    if missing_files:
        raise AssertionError(f"Missing required wiki files: {missing_files}")

    for page in DEEP_WIKI_PAGES:
        page_path = wiki_root / page
        line_count = len(page_path.read_text(encoding="utf-8").splitlines())
        if line_count < MIN_DEEP_WIKI_LINES:
            raise AssertionError(
                f"Wiki page {page} has {line_count} lines; expected >= {MIN_DEEP_WIKI_LINES}"
            )

    catalog_path = wiki_root / "Canadian-Service-Catalog.md"
    catalog_text = catalog_path.read_text(encoding="utf-8")
    missing_slugs: list[str] = []
    for svc in services_config.get("services", []):
        slug = svc["slug"]
        pattern = re.compile(rf"(?<![a-z0-9-]){re.escape(slug)}(?![a-z0-9-])")
        if not pattern.search(catalog_text):
            missing_slugs.append(slug)
    if missing_slugs:
        raise AssertionError(
            f"Service slugs missing from Canadian-Service-Catalog.md: {missing_slugs}"
        )


def scan_text_hygiene(
    root: Path,
    skip_wiki_dir: bool = True,
    is_wiki_root: bool = False,
) -> int:
    checked = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if len(rel_parts) == 1 and rel_parts[0] in SKIP_ROOT_FILES:
            continue
        if skip_wiki_dir and ".wiki-work" in rel_parts:
            continue
        if path.suffix.lower() in BINARY_EXTENSIONS:
            continue

        raw = path.read_bytes()
        if raw.startswith(b"\xef\xbb\xbf"):
            raise AssertionError(f"UTF-8 BOM found in {path}")
        if b"\r\n" in raw:
            raise AssertionError(f"CRLF line endings found in {path}")
        text = raw.decode("utf-8")
        if FORBIDDEN_PHONE_1 in text or FORBIDDEN_PHONE_2 in text:
            raise AssertionError(f"Forbidden phone number found in {path}")
        if FORBIDDEN_TITLE_RE.search(text):
            raise AssertionError(f"Forbidden title match found in {path}")
        if UUID_RE.search(text):
            raise AssertionError(f"Raw UUID found in {path}")
        if HEX32_RE.search(text):
            raise AssertionError(f"Raw 32-hex identifier found in {path}")
        for stale in STALE_TERMS:
            if stale in text:
                raise AssertionError(f"Stale reference {stale!r} found in {path}")
        if path.suffix.lower() == ".md":
            currency_hits = find_unescaped_currency(text)
            if currency_hits:
                line_no, snippet = currency_hits[0]
                raise AssertionError(
                    f"Unescaped currency found in {path}:{line_no}: {snippet!r}"
                )
        is_wiki_md = path.suffix.lower() == ".md" and (
            is_wiki_root or ".wiki-work" in rel_parts
        )
        if (
            path.name == "AGENTS.md"
            or path.name == "_headers"
            or "src" in rel_parts
            or "site" in rel_parts
            or is_wiki_md
        ):
            if S_MAXAGE_RE.search(text):
                raise AssertionError(f"RFC 9111 s-maxage directive found in {path}")
        checked += 1
    return checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify EyeEh repository invariants.")
    parser.add_argument(
        "--repo-root", type=Path, default=Path(__file__).resolve().parent.parent
    )
    parser.add_argument("--check-wiki", type=Path, default=None)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    config, expr = verify_services_config(repo_root)
    if (repo_root / "config" / "canadian-networks.json").is_file():
        verify_canadian_networks_config(repo_root)
    verify_worker_configs(repo_root)
    verify_d1_migration(repo_root)
    verify_site(repo_root, services_config=config)
    repo_files = scan_text_hygiene(repo_root, skip_wiki_dir=True)

    wiki_files = 0
    if args.check_wiki is not None:
        wiki_root = args.check_wiki.resolve()
        verify_wiki_completeness(wiki_root, config)
        wiki_files = scan_text_hygiene(
            wiki_root, skip_wiki_dir=False, is_wiki_root=True
        )

    print(
        f"verify_repo OK: 33 services (11/11/11 shards), ceh_waf_1={len(expr)} chars, "
        f"{repo_files} repo files, {wiki_files} wiki files checked."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
