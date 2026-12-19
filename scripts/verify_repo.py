#!/usr/bin/env python3
"""Zero-dependency repository and wiki invariant verifier for EyeEh."""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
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
    "404.html",
    "assets/css/eyeeh.css",
    "_headers",
    "robots.txt",
    "llms.txt",
    ".well-known/security.txt",
}

BINARY_EXTENSIONS = {".png", ".ico", ".jpg", ".jpeg", ".gif", ".webp", ".woff2", ".pdf"}
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".wrangler", ".cf", "dist", "output"}

FORBIDDEN_PHONE_1 = "416" + "-" + "276" + "-" + "2021"
FORBIDDEN_PHONE_2 = "416" + "276" + "2021"
FORBIDDEN_TITLE_RE = re.compile(r"\b" + "eng" + "ineer" + r"\w*", re.IGNORECASE)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
S_MAXAGE_RE = re.compile(r"max-age=\d+,\s*s-maxage=\d+", re.IGNORECASE)


def build_ceh_waf_1_expression(config: dict) -> str:
    """Build the 39-path ceh_waf_1 expression for eyeeh-data.titanhold.ca."""
    artifacts = list(config["published_artifacts"])
    badges = [f"/badges/{svc['slug']}.svg" for svc in config["services"]]
    all_paths = artifacts + badges
    if len(all_paths) != 39:
        raise AssertionError(f"Expected 39 allowlisted paths, got {len(all_paths)}")
    quoted = " ".join(f'"{p}"' for p in all_paths)
    return (
        '(http.host eq "eyeeh-data.titanhold.ca" and '
        '(not (http.request.method in {"GET" "HEAD"}) or '
        f'not (http.request.uri.path in {{{quoted}}})'
        "))"
    )


def _validate_https_url(url: str, allowed_hosts: list[str], label: str) -> None:
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise AssertionError(f"{label} must use https://, got {url!r}")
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
        raise AssertionError(f"{label} host {host!r} not in allowed_hosts {allowed_hosts!r}")


def verify_services_config(repo_root: Path) -> tuple[dict, str]:
    config_path = repo_root / "config" / "services.json"
    if not config_path.is_file():
        raise AssertionError("Missing config/services.json")
    config = json.loads(config_path.read_text(encoding="utf-8"))

    if config.get("schema_version") != 1:
        raise AssertionError(f"Expected schema_version == 1, got {config.get('schema_version')!r}")

    services = config.get("services", [])
    if len(services) != 33:
        raise AssertionError(f"Expected 33 services, got {len(services)}")

    slugs = [s["slug"] for s in services]
    if len(set(slugs)) != 33:
        raise AssertionError("Duplicate slugs found in config/services.json")

    missing_required = REQUIRED_VENDOR_SLUGS - set(slugs)
    if missing_required:
        raise AssertionError(f"Missing required vendor slugs: {sorted(missing_required)}")

    shard_counts = {0: 0, 1: 0, 2: 0}
    for svc in services:
        shard = svc.get("shard")
        if shard not in shard_counts:
            raise AssertionError(f"Invalid shard {shard!r} for {svc['slug']}")
        shard_counts[shard] += 1
        allowed_hosts = svc.get("allowed_hosts", [])
        _validate_https_url(svc["official_status_url"], allowed_hosts, f"{svc['slug']}.official_status_url")
        if svc.get("feed_url"):
            _validate_https_url(svc["feed_url"], allowed_hosts, f"{svc['slug']}.feed_url")

    if shard_counts != {0: 11, 1: 11, 2: 11}:
        raise AssertionError(f"Expected shard counts {{0: 11, 1: 11, 2: 11}}, got {shard_counts}")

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
        raise AssertionError(f"wrangler.jsonc must have <= 1 cron trigger, got {len(crons)}")
    d1_dbs = wrangler.get("d1_databases", [])
    if not d1_dbs or d1_dbs[0].get("database_id") != "<D1_DATABASE_ID>":
        raise AssertionError("wrangler.jsonc must use <D1_DATABASE_ID> placeholder")

    cf_config_path = repo_root / "cloudflare.config.ts"
    if not cf_config_path.is_file():
        raise AssertionError("Missing cloudflare.config.ts")
    cf_text = cf_config_path.read_text(encoding="utf-8")
    if "workersDev: false" not in cf_text or "previewUrls: false" not in cf_text:
        raise AssertionError("cloudflare.config.ts must set workersDev: false and previewUrls: false")
    if "domains:" in cf_text or "routes:" in cf_text:
        raise AssertionError("cloudflare.config.ts must not define domains or routes")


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


def verify_site(repo_root: Path) -> None:
    site_dir = repo_root / "site"
    if not site_dir.is_dir():
        raise AssertionError("Missing site/ directory")
    if (site_dir / "_worker.js").exists() or (site_dir / "functions").exists():
        raise AssertionError("site/ must be pure-static (no _worker.js or functions/)")
    for rel in REQUIRED_SITE_FILES:
        if not (site_dir / rel).is_file():
            raise AssertionError(f"Missing required static file site/{rel}")
    for path in site_dir.rglob("*"):
        if path.is_file() and path.suffix.lower() in {".html", ".js"}:
            text = path.read_text(encoding="utf-8")
            if "<script" in text.lower():
                raise AssertionError(f"Inline/external <script> not allowed in {path}")
            if "innerHTML" in text or "outerHTML" in text or "insertAdjacentHTML" in text:
                raise AssertionError(f"Unsafe DOM sink found in {path}")


def scan_text_hygiene(root: Path, skip_wiki_dir: bool = True) -> int:
    checked = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        rel_parts = path.relative_to(root).parts
        if any(part in SKIP_DIRS for part in rel_parts):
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
        if path.name == "AGENTS.md" or "src" in rel_parts:
            if S_MAXAGE_RE.search(text):
                raise AssertionError(f"RFC 9111 s-maxage paired with max-age found in {path}")
        checked += 1
    return checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify EyeEh repository invariants.")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--check-wiki", type=Path, default=None)
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    _, expr = verify_services_config(repo_root)
    verify_worker_configs(repo_root)
    verify_d1_migration(repo_root)
    verify_site(repo_root)
    repo_files = scan_text_hygiene(repo_root, skip_wiki_dir=True)

    wiki_files = 0
    if args.check_wiki is not None:
        wiki_root = args.check_wiki.resolve()
        if not wiki_root.is_dir():
            raise AssertionError(f"Wiki directory not found: {wiki_root}")
        wiki_files = scan_text_hygiene(wiki_root, skip_wiki_dir=False)

    print(
        f"verify_repo OK: 33 services (11/11/11 shards), ceh_waf_1={len(expr)} chars, "
        f"{repo_files} repo files, {wiki_files} wiki files checked."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
