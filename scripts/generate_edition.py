#!/usr/bin/env python3
"""Zero-dependency BYOS edition validator and scaffolder for EyeEh.

Generates a validated custom EyeEh Cloudflare Free-tier deployment bundle
from any canonical Canadian sector preset (`config/sectors.json`), a Builder
exported profile (`eyeeh-profile.json` / `eyeeh-edition/1`), and/or arbitrary
HTTPS (:443) endpoint definitions while strictly enforcing invariants E1-E12.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlparse

PUBLISHED_ARTIFACTS = [
    "/v1/status.json",
    "/v1/history-24h.json",
    "/v1/history-90d.json",
    "/v1/incidents.json",
    "/v1/catalog.json",
    "/feed.xml",
    "/rss.xml",
    "/v1/breaches.json",
    "/breaches.xml",
    "/v1/network-ca.json",
    "/network.xml",
]

ALLOWED_ADAPTERS = {"platform_probe", "official_link_only"}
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
ALLOWED_ADVISORY_ADAPTERS = {
    "statuspage_incidents",
    "statuspage_status",
    "rss_atom",
    "slack_json",
    "stripe_json",
}
PROVINCE_CODES = (
    "BC",
    "AB",
    "SK",
    "MB",
    "ON",
    "QC",
    "NB",
    "NS",
    "PE",
    "NL",
    "YT",
    "NT",
    "NU",
)
PROVINCE_SET = set(PROVINCE_CODES)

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

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
SECRET_QUERY_KEY_RE = re.compile(
    r"(?:^|[_-])(token|key|secret|sig|signature|auth|pass|password|apikey|bearer)(?:$|[_-])",
    re.IGNORECASE,
)
SECRET_QUERY_SUBSTR_RE = re.compile(
    r"(token|secret|password|apikey)",
    re.IGNORECASE,
)
IPV4_LABEL_RE = re.compile(r"^(?:\d+|0x[0-9a-f]+)$", re.IGNORECASE)
DISALLOWED_HOST_SUFFIXES = (".localhost", ".local", ".internal", ".home.arpa")
FORBIDDEN_TITLE_RE = re.compile(
    r"(?:\b" + "eng" + r"ineer\w*|ing" + r"[ée]nieur\w*|ing" + r"[ée]nierie\w*)",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
CSV_FORMULA_RE = re.compile(r"^[=+\-@\t\r]")

CATALOG_INTERNAL_FIELDS = frozenset(
    {"shard", "allowed_hosts", "probe_config", "advisory_config", "notes"}
)

MAX_BYOS_SERVICES = 45
MAX_SERVICES_PER_SHARD = 15
MAX_EXTERNAL_FETCHES_PER_SHARD = 30
MAX_WAF_EXPR_LEN = 4096
DEFAULT_SHARD_COUNT = 3


class EditionValidationError(ValueError):
    """Raised when an edition profile or endpoint violates E1-E12 contracts."""


def _check_hygiene(text: str, label: str) -> None:
    if "\r" in text or "\x00" in text:
        raise EditionValidationError(f"{label} contains forbidden CR or NUL character")
    if FORBIDDEN_TITLE_RE.search(text):
        raise EditionValidationError(f"{label} contains protected title term (E12)")
    if UUID_RE.search(text):
        raise EditionValidationError(f"{label} contains raw UUID (E11)")
    if HEX32_RE.search(text):
        raise EditionValidationError(f"{label} contains raw 32-hex identifier (E11)")


def _clean_text(raw: Any, max_len: int, label: str, fallback: str = "") -> str:
    text = raw if isinstance(raw, str) else fallback
    cleaned = re.sub(r"[\x00-\x1f\x7f<>]+", " ", text).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)[:max_len].strip()
    if cleaned:
        _check_hygiene(cleaned, label)
    return cleaned


def _slugify(raw: str, fallback: str = "custom-endpoint") -> str:
    s = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")[:48].strip("-")
    if not s or not SLUG_RE.match(s):
        return fallback
    return s


def _is_disallowed_hostname(host: str) -> bool:
    lower = host.lower().strip()
    if not lower or lower.endswith(".") or "%" in lower or "\\" in lower:
        return True
    if lower == "localhost" or any(lower.endswith(sfx) for sfx in DISALLOWED_HOST_SUFFIXES):
        return True
    if "[" in lower or "]" in lower or ":" in lower:
        return True
    try:
        ipaddress.ip_address(lower)
        return True
    except ValueError:
        pass
    labels = lower.split(".")
    if all(IPV4_LABEL_RE.match(lbl or "") for lbl in labels):
        return True
    try:
        ipaddress.ip_network(lower, strict=False)
        return True
    except ValueError:
        pass
    return False


def validate_https_url(
    url: Any,
    allowed_hosts: list[str] | None,
    label: str,
) -> str:
    if not isinstance(url, str) or not url.strip():
        raise EditionValidationError(f"{label} must be a non-empty HTTPS URL")
    trimmed = url.strip()
    if len(trimmed) > 2048 or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in trimmed):
        raise EditionValidationError(f"{label} exceeds length or contains control chars")
    if "\\" in trimmed:
        raise EditionValidationError(f"{label} must not contain backslashes: {trimmed!r}")
    _check_hygiene(trimmed, label)

    parsed = urlparse(trimmed)
    if parsed.scheme != "https":
        raise EditionValidationError(f"{label} must use https://, got {trimmed!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise EditionValidationError(f"{label} must not contain URL credentials: {trimmed!r}")
    try:
        port = parsed.port
    except ValueError as exc:
        raise EditionValidationError(f"{label} has invalid port: {trimmed!r}") from exc
    if port not in (None, 443):
        raise EditionValidationError(f"{label} must use port 443, got {port!r}")

    host = (parsed.hostname or "").lower()
    if _is_disallowed_hostname(host):
        raise EditionValidationError(f"{label} uses disallowed or IP-literal host: {host!r}")

    for q_key, _ in parse_qsl(parsed.query, keep_blank_values=True):
        if SECRET_QUERY_KEY_RE.search(q_key) or SECRET_QUERY_SUBSTR_RE.search(q_key):
            raise EditionValidationError(
                f"{label} must not embed credential-like query param {q_key!r} (E6)"
            )

    if allowed_hosts is not None:
        normalized_allow = {h.strip().lower() for h in allowed_hosts if isinstance(h, str) and h.strip()}
        if not normalized_allow or host not in normalized_allow:
            raise EditionValidationError(
                f"{label} host {host!r} not in allowed_hosts {sorted(normalized_allow)!r}"
            )
    return trimmed


def validate_probe_url(
    url: Any,
    official_url: str,
    allowed_hosts: list[str],
    label: str,
) -> str:
    cleaned = validate_https_url(url, allowed_hosts, label)
    if cleaned == official_url:
        raise EditionValidationError(f"{label} must not equal official_status_url: {cleaned!r}")
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if host.startswith("status.") or any(needle in host for needle in STATUS_PAGE_HOST_SUBSTRINGS):
        raise EditionValidationError(f"{label} must not target a status-page host: {host!r} (E10)")
    if host.startswith("www.") and parsed.path in ("", "/"):
        raise EditionValidationError(
            f"{label} must not target a bare www. marketing homepage: {cleaned!r} (E10)"
        )
    return cleaned


def _derive_distinct_official_url(probe_url: str) -> str:
    parsed = urlparse(probe_url)
    host = (parsed.hostname or "").lower()
    if parsed.path not in ("", "/") or parsed.query:
        return f"https://{host}/"
    return f"https://{host}/status"


def _normalize_network_metadata(raw_net: Any, primary_host: str, slug: str) -> dict[str, Any]:
    net = raw_net if isinstance(raw_net, dict) else {}
    service_hosts = [
        h.strip().lower()
        for h in (net.get("service_hosts") or [primary_host])
        if isinstance(h, str) and h.strip() and not _is_disallowed_hostname(h.strip())
    ]
    if not service_hosts:
        service_hosts = [primary_host]

    dns_targets = [
        h.strip().lower()
        for h in (net.get("dns_cert_targets") or [primary_host])
        if isinstance(h, str) and h.strip() and not _is_disallowed_hostname(h.strip())
    ]
    if not dns_targets:
        dns_targets = [primary_host]

    asns_out: list[dict[str, Any]] = []
    for entry in net.get("asns") or []:
        if not isinstance(entry, dict):
            continue
        asn = entry.get("asn")
        if not isinstance(asn, int) or isinstance(asn, bool) or asn <= 0:
            raise EditionValidationError(f"{slug}.network.asns invalid ASN {asn!r}")
        holder = _clean_text(entry.get("holder"), 120, f"{slug}.network.asns.holder")
        if not holder:
            raise EditionValidationError(f"{slug}.network AS{asn} missing holder")
        role = entry.get("role", "origin")
        if role not in ALLOWED_ASN_ROLES:
            raise EditionValidationError(f"{slug}.network AS{asn} invalid role {role!r}")
        asns_out.append({"asn": asn, "holder": holder, "role": role})

    prefixes_out: list[str] = []
    for cidr in net.get("observed_prefixes") or []:
        if not isinstance(cidr, str):
            raise EditionValidationError(f"{slug}.network CIDR must be string")
        try:
            ipaddress.ip_network(cidr, strict=True)
        except ValueError as exc:
            raise EditionValidationError(f"{slug}.network invalid CIDR {cidr!r}") from exc
        prefixes_out.append(cidr)

    auth_ns = [
        _clean_text(ns, 128, f"{slug}.network.authoritative_ns").lower()
        for ns in (net.get("authoritative_ns") or [])
        if isinstance(ns, str) and ns.strip()
    ]

    ip_ranges_url = net.get("ip_ranges_url")
    if ip_ranges_url is not None:
        ip_ranges_url = validate_https_url(ip_ranges_url, None, f"{slug}.network.ip_ranges_url")
    ip_ranges_docs_url = net.get("ip_ranges_docs_url")
    if ip_ranges_docs_url is not None:
        ip_ranges_docs_url = validate_https_url(
            ip_ranges_docs_url, None, f"{slug}.network.ip_ranges_docs_url"
        )

    return {
        "service_hosts": service_hosts,
        "asns": asns_out,
        "ip_ranges_url": ip_ranges_url,
        "ip_ranges_docs_url": ip_ranges_docs_url,
        "observed_prefixes": prefixes_out,
        "authoritative_ns": auth_ns,
        "dns_cert_targets": dns_targets,
        "bgp_monitor_ready": bool(net.get("bgp_monitor_ready", False)),
    }


def validate_and_normalize_service(raw: Any, default_latency_ms: int = 2500) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise EditionValidationError("Service definition must be a JSON object")

    raw_slug = raw.get("slug") or _slugify(str(raw.get("display_name") or raw.get("label") or ""))
    if not isinstance(raw_slug, str) or not SLUG_RE.match(raw_slug):
        raise EditionValidationError(f"Invalid service slug: {raw_slug!r}")
    slug = raw_slug
    _check_hygiene(slug, f"service.{slug}")

    display_name = _clean_text(
        raw.get("display_name") or raw.get("label") or slug,
        80,
        f"{slug}.display_name",
    )
    if not display_name:
        raise EditionValidationError(f"{slug} missing display_name")

    category = _clean_text(
        raw.get("category") or "Custom Services",
        80,
        f"{slug}.category",
    )
    canadian_focus = _clean_text(
        raw.get("canadian_focus") or raw.get("focus") or "Custom monitored endpoint",
        160,
        f"{slug}.canadian_focus",
    )

    adapter = raw.get("adapter", "platform_probe")
    if adapter not in ALLOWED_ADAPTERS:
        raise EditionValidationError(f"{slug} invalid adapter {adapter!r}")

    probe_cfg_in = raw.get("probe_config")
    probe_url_raw = (
        None
        if adapter == "official_link_only"
        else (
            (probe_cfg_in.get("url") if isinstance(probe_cfg_in, dict) else None)
            or raw.get("probe_endpoint")
            or raw.get("probe_url")
            or raw.get("url")
        )
    )

    official_raw = (
        raw.get("official_status_url")
        or raw.get("status_url")
        or (raw.get("url") if adapter == "official_link_only" else None)
    )
    if official_raw is None and isinstance(probe_url_raw, str) and probe_url_raw.strip():
        probe_parsed = urlparse(probe_url_raw.strip())
        if probe_parsed.scheme == "https" and probe_parsed.hostname and not _is_disallowed_hostname(probe_parsed.hostname):
            official_raw = _derive_distinct_official_url(probe_url_raw.strip())

    raw_allowed = raw.get("allowed_hosts")
    allowed_hosts: list[str] = []
    if isinstance(raw_allowed, list):
        for item in raw_allowed:
            if isinstance(item, str) and item.strip():
                h = item.strip().lower()
                if _is_disallowed_hostname(h):
                    raise EditionValidationError(f"{slug}.allowed_hosts contains disallowed host {h!r}")
                if h not in allowed_hosts:
                    allowed_hosts.append(h)

    for candidate_url in (official_raw, probe_url_raw):
        if isinstance(candidate_url, str) and candidate_url.strip():
            p = urlparse(candidate_url.strip())
            if p.hostname:
                ch = p.hostname.lower()
                if _is_disallowed_hostname(ch):
                    raise EditionValidationError(
                        f"{slug} uses disallowed or IP-literal host: {ch!r}"
                    )
                if not raw_allowed and ch not in allowed_hosts:
                    allowed_hosts.append(ch)

    if not allowed_hosts:
        raise EditionValidationError(f"{slug} missing valid allowed_hosts")

    official_url = validate_https_url(official_raw, allowed_hosts, f"{slug}.official_status_url")

    advisory_in = raw.get("advisory_config")
    advisory_url_raw = raw.get("advisory_url")
    advisory_out: dict[str, str] | None = None
    if advisory_in is not None:
        if not isinstance(advisory_in, dict):
            raise EditionValidationError(f"{slug}.advisory_config must be object or null")
        adv_adapter = advisory_in.get("adapter")
        if adv_adapter not in ALLOWED_ADVISORY_ADAPTERS:
            raise EditionValidationError(f"{slug}.advisory_config invalid adapter {adv_adapter!r}")
        adv_url = validate_https_url(
            advisory_in.get("url"),
            allowed_hosts,
            f"{slug}.advisory_config.url",
        )
        advisory_out = {"adapter": adv_adapter, "url": adv_url}
    elif isinstance(advisory_url_raw, str) and advisory_url_raw.strip():
        adv_adapter = str(raw.get("advisory_adapter") or "rss_atom")
        if adv_adapter not in ALLOWED_ADVISORY_ADAPTERS:
            raise EditionValidationError(f"{slug}.advisory_adapter invalid {adv_adapter!r}")
        adv_url = validate_https_url(advisory_url_raw, allowed_hosts, f"{slug}.advisory_url")
        advisory_out = {"adapter": adv_adapter, "url": adv_url}

    primary_host = urlparse(official_url).hostname.lower()  # type: ignore[union-attr]
    probe_docs_url = raw.get("probe_docs_url")
    if probe_docs_url is not None:
        probe_docs_url = validate_https_url(probe_docs_url, None, f"{slug}.probe_docs_url")

    probe_type: str | None = None
    probe_endpoint: str | None = None
    probe_config_out: dict[str, Any] | None = None

    if adapter == "official_link_only":
        if probe_cfg_in is not None or raw.get("probe_endpoint") is not None or raw.get("probe_type") is not None:
            raise EditionValidationError(
                f"{slug} is official_link_only and must not define probe_config/probe_endpoint/probe_type"
            )
    else:
        probe_type = str(raw.get("probe_type") or "api_health")
        if probe_type not in ALLOWED_PROBE_TYPES:
            raise EditionValidationError(f"{slug} invalid probe_type {probe_type!r}")
        pc = dict(probe_cfg_in) if isinstance(probe_cfg_in, dict) else {}
        if not probe_url_raw:
            raise EditionValidationError(f"{slug} missing probe_config.url / probe_endpoint")
        if raw.get("probe_endpoint") and pc.get("url") and raw["probe_endpoint"] != pc["url"]:
            raise EditionValidationError(f"{slug}.probe_endpoint must match probe_config.url")

        probe_endpoint = validate_probe_url(
            probe_url_raw,
            official_url,
            allowed_hosts,
            f"{slug}.probe_config.url",
        )
        primary_host = urlparse(probe_endpoint).hostname.lower()  # type: ignore[union-attr]

        method = str(pc.get("method") or raw.get("method") or ("HEAD" if probe_type == "http_head" else "OPTIONS" if probe_type == "cors_preflight" else "GET")).upper()
        if method not in ALLOWED_PROBE_METHODS:
            raise EditionValidationError(f"{slug}.probe_config.method invalid {method!r}")

        if method == "HEAD" and any(
            pc.get(k) is not None or raw.get(k) is not None
            for k in (
                "expect_body_contains",
                "expect_json_keys",
                "expect_json_nonempty",
                "expect_json_equals",
            )
        ):
            raise EditionValidationError(
                f"{slug}.probe_config HEAD method must not define body or JSON assertions"
            )

        expect_status = pc.get("expect_status") or raw.get("expect_status") or [200]
        if (
            not isinstance(expect_status, list)
            or not expect_status
            or not all(isinstance(st, int) and not isinstance(st, bool) and 100 <= st <= 599 for st in expect_status)
        ):
            raise EditionValidationError(f"{slug}.probe_config.expect_status must be non-empty HTTP status list")

        expect_ct = pc.get("expect_content_type") or raw.get("expect_content_type")
        if expect_ct is not None:
            expect_ct = _clean_text(expect_ct, 80, f"{slug}.expect_content_type")
        expect_body = pc.get("expect_body_contains") or raw.get("expect_body_contains")
        if expect_body is not None:
            if not isinstance(expect_body, str) or not expect_body:
                raise EditionValidationError(f"{slug}.expect_body_contains must be non-empty string")
            _check_hygiene(expect_body, f"{slug}.expect_body_contains")

        expect_headers = pc.get("expect_headers") or raw.get("expect_headers")
        if expect_headers is not None:
            if not isinstance(expect_headers, dict) or not all(
                isinstance(k, str) and k and isinstance(v, str) for k, v in expect_headers.items()
            ):
                raise EditionValidationError(f"{slug}.probe_config.expect_headers must be string map")
            for k, v in expect_headers.items():
                _check_hygiene(k + ":" + v, f"{slug}.expect_headers")

        if any(st in (401, 403) for st in expect_status):
            if not expect_ct and not expect_body and not expect_headers:
                raise EditionValidationError(
                    f"{slug}.probe_config accepting 401/403 must set expect_content_type, expect_body_contains, or expect_headers (E10)"
                )

        latency_raw = pc.get("degraded_latency_ms") or raw.get("degraded_latency_ms") or default_latency_ms
        if not isinstance(latency_raw, (int, float)) or isinstance(latency_raw, bool):
            raise EditionValidationError(f"{slug}.degraded_latency_ms must be numeric")
        degraded_latency_ms = max(100, min(10000, int(round(latency_raw))))

        probe_config_out = {
            "url": probe_endpoint,
            "method": method,
            "expect_status": expect_status,
            "degraded_latency_ms": degraded_latency_ms,
        }
        if pc.get("primary_label"):
            probe_config_out["primary_label"] = _clean_text(pc["primary_label"], 64, f"{slug}.primary_label")
        if pc.get("secondary_url") is not None:
            sec_url = validate_probe_url(
                pc["secondary_url"],
                official_url,
                allowed_hosts,
                f"{slug}.probe_config.secondary_url",
            )
            probe_config_out["secondary_url"] = sec_url
            if pc.get("secondary_label"):
                probe_config_out["secondary_label"] = _clean_text(
                    pc["secondary_label"], 64, f"{slug}.secondary_label"
                )
        if expect_ct:
            probe_config_out["expect_content_type"] = expect_ct
        if expect_body:
            probe_config_out["expect_body_contains"] = expect_body
        if expect_headers:
            probe_config_out["expect_headers"] = expect_headers
        for json_key in ("expect_json_keys", "expect_json_nonempty"):
            val = pc.get(json_key) or raw.get(json_key)
            if val is not None:
                if not isinstance(val, list) or not all(isinstance(x, str) and x for x in val):
                    raise EditionValidationError(f"{slug}.{json_key} must be list of strings")
                for x in val:
                    _check_hygiene(x, f"{slug}.{json_key}")
                probe_config_out[json_key] = val
        eq_val = pc.get("expect_json_equals") or raw.get("expect_json_equals")
        if eq_val is not None:
            if not isinstance(eq_val, dict) or not all(
                isinstance(k, str) and k and isinstance(v, (str, int, float, bool))
                for k, v in eq_val.items()
            ):
                raise EditionValidationError(f"{slug}.expect_json_equals must be primitive map")
            probe_config_out["expect_json_equals"] = eq_val

    region_filters = [
        _clean_text(r, 64, f"{slug}.region_filters")
        for r in (raw.get("region_filters") or [])
        if isinstance(r, str) and r.strip()
    ]
    notes = _clean_text(
        raw.get("notes") or f"Custom EyeEh probe for {display_name}.",
        240,
        f"{slug}.notes",
    )

    out: dict[str, Any] = {
        "slug": slug,
        "display_name": display_name,
        "category": category,
        "shard": raw.get("shard", 0),
        "canadian_focus": canadian_focus,
        "official_status_url": official_url,
        "allowed_hosts": allowed_hosts,
        "adapter": adapter,
        "probe_endpoint": probe_endpoint,
        "probe_type": probe_type,
        "probe_docs_url": probe_docs_url,
        "probe_config": probe_config_out,
        "network": _normalize_network_metadata(raw.get("network"), primary_host, slug),
        "region_filters": region_filters,
        "notes": notes,
        "advisory_config": advisory_out,
    }
    if isinstance(raw.get("tier"), str) and raw["tier"] in ("critical", "high", "supporting"):
        out["tier"] = raw["tier"]
    return out


def _estimate_subrequests(svc: dict[str, Any]) -> int:
    count = 0
    if svc.get("adapter") == "platform_probe" and isinstance(svc.get("probe_config"), dict):
        count += 1
        if svc["probe_config"].get("secondary_url"):
            count += 1
    if svc.get("advisory_config") is not None:
        count += 2
    return count


def assign_balanced_shards(services: list[dict[str, Any]], shard_count: int = DEFAULT_SHARD_COUNT) -> None:
    if not services:
        raise EditionValidationError("At least 1 service is required")
    if len(services) > MAX_BYOS_SERVICES:
        raise EditionValidationError(
            f"Too many services ({len(services)} > {MAX_BYOS_SERVICES} Free-tier limit)"
        )

    counts = [0] * shard_count
    fetches = [0] * shard_count
    indexed = sorted(
        enumerate(services),
        key=lambda item: (-_estimate_subrequests(item[1]), item[0]),
    )
    for idx, svc in indexed:
        cost = _estimate_subrequests(svc)
        best_shard = min(
            range(shard_count),
            key=lambda sh: (counts[sh] >= MAX_SERVICES_PER_SHARD, fetches[sh] + cost, counts[sh], sh),
        )
        services[idx]["shard"] = best_shard
        counts[best_shard] += 1
        fetches[best_shard] += cost

    for sh in range(shard_count):
        if counts[sh] > MAX_SERVICES_PER_SHARD:
            raise EditionValidationError(
                f"Shard {sh} has {counts[sh]} services (> {MAX_SERVICES_PER_SHARD})"
            )
        if fetches[sh] > MAX_EXTERNAL_FETCHES_PER_SHARD:
            raise EditionValidationError(
                f"Shard {sh} worst-case fetches {fetches[sh]} exceed {MAX_EXTERNAL_FETCHES_PER_SHARD} (E3)"
            )


def build_waf_expression(data_origin: str, services: list[dict[str, Any]]) -> str:
    data_host = urlparse(data_origin).hostname.lower()  # type: ignore[union-attr]
    paths = list(PUBLISHED_ARTIFACTS) + [f"/badges/{svc['slug']}.svg" for svc in services]
    quoted = " ".join(f'"{p}"' for p in paths)
    expr = (
        f'(http.host eq "{data_host}" and '
        '(not (http.request.method in {"GET" "HEAD" "OPTIONS"}) or '
        f"not (http.request.uri.path in {{{quoted}}})"
        "))"
    )
    if len(expr) >= MAX_WAF_EXPR_LEN:
        raise EditionValidationError(
            f"WAF allowlist expression length {len(expr)} >= {MAX_WAF_EXPR_LEN} Cloudflare Free limit"
        )
    return expr


def _csv_cell(val: Any) -> str:
    text = "" if val is None else str(val)
    if CSV_FORMULA_RE.match(text):
        text = "'" + text
    return '"' + text.replace('"', '""') + '"'


def _extract_sector_service_tiers(sector: dict[str, Any]) -> dict[str, list[str]]:
    tiers = {"critical": [], "high": [], "supporting": []}
    if isinstance(sector.get("service_tiers"), dict):
        for k in tiers:
            vals = sector["service_tiers"].get(k) or []
            tiers[k] = [s for s in vals if isinstance(s, str) and SLUG_RE.match(s)]
    elif isinstance(sector.get("services"), list):
        for item in sector["services"]:
            if isinstance(item, dict) and isinstance(item.get("slug"), str):
                t = item.get("tier", "supporting")
                if t in tiers and SLUG_RE.match(item["slug"]):
                    tiers[t].append(item["slug"])
    return tiers


def _find_sector(sectors_cfg: dict[str, Any], sector_slug: str) -> dict[str, Any]:
    for sec in sectors_cfg.get("sectors") or []:
        if isinstance(sec, dict) and sec.get("slug") == sector_slug:
            return sec
    raise EditionValidationError(f"Unknown sector slug: {sector_slug!r}")


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _strip_internal_service(svc: dict[str, Any]) -> dict[str, Any]:
    out = {k: v for k, v in svc.items() if k not in CATALOG_INTERNAL_FIELDS and k != "tier"}
    out["has_vendor_advisory_feed"] = svc.get("advisory_config") is not None
    return out


def generate_edition_bundle(
    *,
    base_services_cfg: dict[str, Any],
    base_networks_cfg: dict[str, Any] | None = None,
    sectors_cfg: dict[str, Any] | None = None,
    sector_slug: str | None = None,
    profile: dict[str, Any] | None = None,
    custom_endpoints: list[dict[str, Any]] | None = None,
    title: str | None = None,
    provinces: list[str] | None = None,
    asns: list[int] | None = None,
    sla_target_pct: float | None = None,
    latency_budget_ms: int | None = None,
    site_origin: str | None = None,
    data_origin: str | None = None,
    include_sector_byos_presets: bool = False,
) -> dict[str, Any]:
    base_by_slug = {
        svc["slug"]: dict(svc)
        for svc in base_services_cfg.get("services") or []
        if isinstance(svc, dict) and isinstance(svc.get("slug"), str)
    }

    eff_sector_slug = sector_slug or (profile.get("based_on") if profile else None) or (profile.get("sector") if profile else None)
    sector_obj: dict[str, Any] | None = None
    if eff_sector_slug:
        if not sectors_cfg:
            raise EditionValidationError(
                f"Sector {eff_sector_slug!r} requested but sectors.json was not loaded"
            )
        sector_obj = _find_sector(sectors_cfg, eff_sector_slug)

    eff_site_origin = validate_https_url(
        site_origin or (profile.get("site_origin") if profile else None) or "https://eyeeh.ca",
        None,
        "site_origin",
    ).rstrip("/")
    eff_data_origin = validate_https_url(
        data_origin or (profile.get("data_origin") if profile else None) or "https://data.eyeeh.ca",
        None,
        "data_origin",
    ).rstrip("/")

    raw_title = (
        title
        or (profile.get("title") if profile else None)
        or (
            profile["name"].get("en")
            if profile and isinstance(profile.get("name"), dict)
            else (profile.get("name") if profile else None)
        )
        or (
            sector_obj["name"]["en"]
            if sector_obj and isinstance(sector_obj.get("name"), dict)
            else (sector_obj.get("name_en") if sector_obj else None)
        )
        or "EyeEh Custom Edition"
    )
    eff_title = _clean_text(raw_title, 48, "title") or "EyeEh Custom Edition"

    sector_reg = sector_obj.get("regulatory") if sector_obj and isinstance(sector_obj.get("regulatory"), dict) else {}
    raw_sla = sla_target_pct if sla_target_pct is not None else (
        profile.get("sla_target_pct") if profile and profile.get("sla_target_pct") is not None else sector_reg.get("sla_target_pct", 99.9)
    )
    eff_sla = max(90.0, min(99.99, float(raw_sla)))

    raw_lat = latency_budget_ms if latency_budget_ms is not None else (
        profile.get("latency_budget_ms") if profile and profile.get("latency_budget_ms") is not None else sector_reg.get("latency_budget_ms", 2500)
    )
    eff_latency_ms = max(200, min(10000, int(round(float(raw_lat)))))

    raw_provs = provinces if provinces is not None else (
        profile.get("provinces") or profile.get("regions") if profile else None
    ) or (
        sector_obj.get("provinces") or sector_obj.get("focus_regions") if sector_obj else None
    ) or list(PROVINCE_CODES)
    eff_provinces: list[str] = []
    for p in raw_provs:
        up = str(p).strip().upper()
        if up == "ALL":
            eff_provinces = list(PROVINCE_CODES)
            break
        if up not in PROVINCE_SET:
            raise EditionValidationError(f"Invalid Canadian province/territory code: {p!r}")
        if up not in eff_provinces:
            eff_provinces.append(up)
    if not eff_provinces:
        eff_provinces = list(PROVINCE_CODES)

    raw_asns = asns if asns is not None else (
        profile.get("asns") or profile.get("networks") if profile else None
    ) or (
        sector_obj.get("priority_asns") if sector_obj else None
    ) or []
    eff_asns: list[int] = []
    for a in raw_asns:
        if not isinstance(a, int) or isinstance(a, bool) or a <= 0:
            raise EditionValidationError(f"Invalid ASN: {a!r}")
        if a not in eff_asns:
            eff_asns.append(a)

    tier_map: dict[str, str] = {}
    selected_slugs: list[str] = []

    if profile and isinstance(profile.get("services"), list):
        for entry in profile["services"]:
            if isinstance(entry, str) and entry in base_by_slug:
                if entry not in selected_slugs:
                    selected_slugs.append(entry)
                    tier_map[entry] = "supporting"
            elif isinstance(entry, dict) and isinstance(entry.get("slug"), str):
                s_slug = entry["slug"]
                if s_slug in base_by_slug:
                    if s_slug not in selected_slugs:
                        selected_slugs.append(s_slug)
                    t = entry.get("tier", "supporting")
                    tier_map[s_slug] = t if t in ("critical", "high", "supporting") else "supporting"
    elif profile and isinstance(profile.get("service_tiers"), dict):
        for tier_name in ("critical", "high", "supporting"):
            for s_slug in profile["service_tiers"].get(tier_name) or []:
                if s_slug in base_by_slug and s_slug not in selected_slugs:
                    selected_slugs.append(s_slug)
                    tier_map[s_slug] = tier_name
    elif sector_obj:
        s_tiers = _extract_sector_service_tiers(sector_obj)
        for tier_name in ("critical", "high", "supporting"):
            for s_slug in s_tiers[tier_name]:
                if s_slug in base_by_slug and s_slug not in selected_slugs:
                    selected_slugs.append(s_slug)
                    tier_map[s_slug] = tier_name
    elif not custom_endpoints and not (profile and profile.get("custom_endpoints")):
        for s_slug in base_by_slug:
            selected_slugs.append(s_slug)
            tier_map[s_slug] = "supporting"

    combined_services: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()

    for s_slug in selected_slugs:
        svc_copy = json.loads(json.dumps(base_by_slug[s_slug]))
        if svc_copy.get("probe_config"):
            svc_copy["probe_config"]["degraded_latency_ms"] = eff_latency_ms
        svc_copy["tier"] = tier_map.get(s_slug, "supporting")
        normalized = validate_and_normalize_service(svc_copy, default_latency_ms=eff_latency_ms)
        seen_slugs.add(normalized["slug"])
        combined_services.append(normalized)

    extra_endpoints: list[dict[str, Any]] = []
    if include_sector_byos_presets and sector_obj and isinstance(sector_obj.get("byos_presets"), list):
        extra_endpoints.extend(sector_obj["byos_presets"])
    if profile and isinstance(profile.get("custom_endpoints"), list):
        for ep in profile["custom_endpoints"]:
            if isinstance(ep, dict):
                if isinstance(ep.get("suggested_service"), dict):
                    merged_ep = dict(ep["suggested_service"])
                    if ep.get("label") and not merged_ep.get("display_name"):
                        merged_ep["display_name"] = ep["label"]
                    if ep.get("url") and not merged_ep.get("probe_endpoint"):
                        merged_ep["probe_endpoint"] = ep["url"]
                    if ep.get("tier") and not merged_ep.get("tier"):
                        merged_ep["tier"] = ep["tier"]
                    extra_endpoints.append(merged_ep)
                else:
                    extra_endpoints.append(ep)
    if custom_endpoints:
        extra_endpoints.extend(custom_endpoints)

    for raw_ep in extra_endpoints:
        normalized_ep = validate_and_normalize_service(raw_ep, default_latency_ms=eff_latency_ms)
        if normalized_ep["slug"] in seen_slugs:
            raise EditionValidationError(f"Duplicate service slug: {normalized_ep['slug']!r}")
        seen_slugs.add(normalized_ep["slug"])
        combined_services.append(normalized_ep)

    assign_balanced_shards(combined_services, DEFAULT_SHARD_COUNT)
    waf_expr = build_waf_expression(eff_data_origin, combined_services)

    edition_slug = _slugify(eff_title, "custom-edition")
    edition_profile = {
        "schema": "eyeeh-edition/1",
        "id": edition_slug,
        "title": eff_title,
        "based_on": eff_sector_slug,
        "sla_target_pct": eff_sla,
        "latency_budget_ms": eff_latency_ms,
        "provinces": eff_provinces,
        "asns": eff_asns,
        "site_origin": eff_site_origin,
        "data_origin": eff_data_origin,
        "services": [
            {"slug": svc["slug"], "tier": svc.get("tier", "supporting")}
            for svc in combined_services
        ],
    }

    services_json = {
        "schema_version": 4,
        "poll_cron": "*/2 * * * *",
        "shard_count": DEFAULT_SHARD_COUNT,
        "edition_profile": edition_profile,
        "published_artifacts": list(PUBLISHED_ARTIFACTS),
        "services": [
            {k: v for k, v in svc.items() if k != "tier"}
            for svc in combined_services
        ],
        "link_only_policy": "official_link_only services are never probed; they render as 'See vendor' with network/BGP metadata and link to the official vendor portal.",
    }

    fallback_json = {
        "schema_version": 4,
        "generated_at": "2026-12-19T00:00:00.000Z",
        "published_artifacts": list(PUBLISHED_ARTIFACTS),
        "link_only_policy": services_json["link_only_policy"],
        "services": [_strip_internal_service(svc) for svc in combined_services],
    }

    networks_json: dict[str, Any]
    if base_networks_cfg and isinstance(base_networks_cfg.get("networks"), list):
        all_nets = base_networks_cfg["networks"]
        if eff_asns:
            asn_rank = {asn: idx for idx, asn in enumerate(eff_asns)}
            filtered_nets = [n for n in all_nets if n.get("asn") in asn_rank]
            filtered_nets.sort(key=lambda n: asn_rank[n["asn"]])
            if not filtered_nets:
                filtered_nets = list(all_nets)
        else:
            filtered_nets = list(all_nets)
        networks_json = {
            "schema_version": 1,
            "country": "CA",
            "networks": filtered_nets,
            "dns_resolvers": list(base_networks_cfg.get("dns_resolvers") or []),
        }
    else:
        networks_json = {"schema_version": 1, "country": "CA", "networks": [], "dns_resolvers": []}

    wrangler_jsonc = {
        "$schema": "node_modules/wrangler/config-schema.json",
        "name": f"eyeeh-poller-{edition_slug[:24]}",
        "main": "src/index.ts",
        "compatibility_date": "2026-12-19",
        "workers_dev": False,
        "preview_urls": False,
        "observability": {
            "enabled": True,
            "head_sampling_rate": 1,
            "traces": {"enabled": True, "head_sampling_rate": 0.05},
        },
        "triggers": {"crons": ["*/2 * * * *"]},
        "d1_databases": [
            {
                "binding": "EYEEH_DB",
                "database_name": f"eyeeh-db-{edition_slug[:24]}",
                "database_id": "<D1_DATABASE_ID>",
                "migrations_dir": "migrations/d1",
            }
        ],
        "r2_buckets": [
            {
                "binding": "EYEEH_SNAPSHOTS",
                "bucket_name": f"eyeeh-snapshots-{edition_slug[:24]}",
            }
        ],
        "ai": {"binding": "AI"},
        "vars": {
            "PUBLIC_DATA_ORIGIN": eff_data_origin,
            "PUBLIC_SITE_ORIGIN": eff_site_origin,
            "SHARD_COUNT": str(DEFAULT_SHARD_COUNT),
        },
    }

    cf_config_ts = "\n".join(
        [
            'import { bindings, defineConfig, triggers } from "cf/config";',
            "",
            "export default defineConfig({",
            "  worker: {",
            f'    name: "eyeeh-poller-{edition_slug[:24]}",',
            '    compatibilityDate: "2026-12-19",',
            '    entrypoint: "src/index.ts",',
            "    workersDev: false,",
            "    previewUrls: false,",
            "    observability: {",
            "      enabled: true,",
            "      headSamplingRate: 1,",
            "      traces: { enabled: true, headSamplingRate: 0.05 },",
            "    },",
            '    triggers: [triggers.scheduled({ schedule: "*/2 * * * *" })],',
            "    env: {",
            "      EYEEH_DB: bindings.d1({",
            f'        name: "eyeeh-db-{edition_slug[:24]}",',
            "        ...(process.env.D1_DATABASE_ID ? { id: process.env.D1_DATABASE_ID } : {}),",
            "      }),",
            f'      EYEEH_SNAPSHOTS: bindings.r2({{ name: "eyeeh-snapshots-{edition_slug[:24]}" }}),',
            "      AI: bindings.ai(),",
            f'      PUBLIC_DATA_ORIGIN: bindings.text("{eff_data_origin}"),',
            f'      PUBLIC_SITE_ORIGIN: bindings.text("{eff_site_origin}"),',
            f'      SHARD_COUNT: bindings.text("{DEFAULT_SHARD_COUNT}"),',
            "    },",
            "  },",
            "});",
            "",
        ]
    )

    headers_txt = "\n".join(
        [
            f"# {eff_title} Pure-Static Pages Security & RFC 9111 Caching Headers",
            "/*",
            f"  Content-Security-Policy: default-src 'self'; script-src 'self' https://static.cloudflareinsights.com; script-src-attr 'none'; style-src 'self'; img-src 'self' {eff_data_origin}; connect-src 'self' {eff_data_origin} https://cloudflareinsights.com; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            "  X-Content-Type-Options: nosniff",
            "  Referrer-Policy: no-referrer",
            "  Permissions-Policy: camera=(), microphone=(), geolocation=()",
            "  X-Frame-Options: DENY",
            "  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload",
            "  Cross-Origin-Opener-Policy: same-origin",
            "  Cross-Origin-Resource-Policy: same-site",
            "",
            "/",
            "  ! Cache-Control",
            "  Cache-Control: public, max-age=300, stale-while-revalidate=3600, stale-if-error=86400",
            "",
            "/assets/css/*",
            "  ! Cache-Control",
            "  Cache-Control: public, max-age=604800, stale-while-revalidate=2592000, stale-if-error=86400",
            "",
            "/assets/js/*",
            "  ! Cache-Control",
            "  Cache-Control: public, max-age=604800, stale-while-revalidate=2592000, stale-if-error=86400",
            "",
            "/assets/data/*",
            "  ! Cache-Control",
            "  Cache-Control: public, max-age=3600, stale-while-revalidate=86400, stale-if-error=86400",
            "",
        ]
    )

    md_lines = [
        f"# {eff_title} — Service Status Matrix",
        "",
        f"- **Target SLA:** `{eff_sla:.2f}%` | **Latency Budget:** `{eff_latency_ms} ms`",
        f"- **Canadian Focus:** `{', '.join(eff_provinces)}`",
        "",
        "| Service | Tier | Probe Type | Status Badge |",
        "| --- | --- | --- | --- |",
    ]
    html_rows = []
    csv_lines = [
        ",".join(_csv_cell(h) for h in ("slug", "display_name", "category", "tier", "adapter", "probe_type", "probe_endpoint", "official_status_url", "shard"))
    ]
    prom_lines = [
        "# HELP eyeeh_edition_sla_target_pct Configured SLA target percentage for this EyeEh edition.",
        "# TYPE eyeeh_edition_sla_target_pct gauge",
        f'eyeeh_edition_sla_target_pct{{edition="{edition_slug}"}} {eff_sla:.2f}',
        "# HELP eyeeh_edition_latency_budget_ms Configured latency budget in milliseconds.",
        "# TYPE eyeeh_edition_latency_budget_ms gauge",
        f'eyeeh_edition_latency_budget_ms{{edition="{edition_slug}"}} {eff_latency_ms}',
    ]

    for svc in combined_services:
        slug = svc["slug"]
        name = svc["display_name"]
        tier = svc.get("tier", "supporting")
        badge_url = f"{eff_data_origin}/badges/{slug}.svg"
        safe_name_md = name.replace("|", "\\|")
        md_lines.append(
            f"| {safe_name_md} | {tier} | `{svc.get('probe_type') or 'link_only'}` | [![{safe_name_md} status]({badge_url})]({eff_site_origin}/#service={slug}) |"
        )
        esc_name = (
            name.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace('"', "&quot;")
        )
        html_rows.append(
            f'    <tr><td>{esc_name}</td><td>{tier}</td><td><a href="{eff_site_origin}/#service={slug}"><img src="{badge_url}" alt="{esc_name} status"></a></td></tr>'
        )
        csv_lines.append(
            ",".join(
                _csv_cell(v)
                for v in (
                    slug,
                    name,
                    svc["category"],
                    tier,
                    svc["adapter"],
                    svc.get("probe_type") or "link_only",
                    svc.get("probe_endpoint") or "",
                    svc["official_status_url"],
                    svc["shard"],
                )
            )
        )

    embed_html = (
        "<table>\n"
        "  <thead><tr><th>Service</th><th>Tier</th><th>Status</th></tr></thead>\n"
        "  <tbody>\n"
        + "\n".join(html_rows)
        + "\n  </tbody>\n</table>\n"
    )

    readme_deploy = "\n".join(
        [
            f"# {eff_title} — BYOS Cloudflare Free-Tier Deployment Guide",
            "",
            "This bundle was generated by EyeEh (`scripts/generate_edition.py`) to run at \\$0/month on Cloudflare Free tier with a \\$1 billing alert backstop (E1-E12).",
            "",
            f"- **Services:** {len(combined_services)} (balanced across {DEFAULT_SHARD_COUNT} cron shards)",
            f"- **Site Origin:** `{eff_site_origin}`",
            f"- **Data Plane Origin:** `{eff_data_origin}`",
            f"- **Target SLA / Latency:** `{eff_sla:.2f}%` / `{eff_latency_ms} ms`",
            "",
            "## Quick Deploy Steps",
            "",
            "1. Copy `config/services.json`, `config/canadian-networks.json`, `wrangler.jsonc`, `cloudflare.config.ts`, `site/_headers`, and `site/assets/data/catalog-fallback.json` into your EyeEh fork.",
            "2. Create D1 database and R2 bucket (keep `<D1_DATABASE_ID>` out of Git per E11; use a gitignored `wrangler.deploy.jsonc` or `D1_DATABASE_ID` env var):",
            "   ```bash",
            f"   npx wrangler d1 create eyeeh-db-{edition_slug[:24]}",
            f"   npx wrangler r2 bucket create eyeeh-snapshots-{edition_slug[:24]}",
            "   ```",
            "3. Apply `migrations/d1/*.sql`, attach your R2 Custom Domain with Cache Rule (`Ignore Query String`, `Respect Origin`), and apply `deploy/waf-allowlist.txt` in Cloudflare WAF Phase 1.",
            "4. Deploy the route-less poller (`npm run build:dry-run` -> `cf deploy`) and publish `site/` to Cloudflare Pages.",
            "",
        ]
    )

    return {
        "edition_profile": edition_profile,
        "services_json": services_json,
        "fallback_json": fallback_json,
        "networks_json": networks_json,
        "wrangler_jsonc": wrangler_jsonc,
        "cloudflare_config_ts": cf_config_ts,
        "headers_txt": headers_txt,
        "waf_expr": waf_expr,
        "status_md": "\n".join(md_lines) + "\n",
        "status_html": embed_html,
        "services_csv": "\n".join(csv_lines) + "\n",
        "metrics_prom": "\n".join(prom_lines) + "\n",
        "readme_deploy": readme_deploy,
    }


def write_edition_bundle(out_dir: Path, bundle: dict[str, Any]) -> list[Path]:
    files: dict[str, str] = {
        "config/services.json": json.dumps(bundle["services_json"], indent=2) + "\n",
        "services.custom.json": json.dumps(bundle["services_json"], indent=2) + "\n",
        "config/canadian-networks.json": json.dumps(bundle["networks_json"], indent=2) + "\n",
        "eyeeh-profile.json": json.dumps(bundle["edition_profile"], indent=2) + "\n",
        "wrangler.jsonc": json.dumps(bundle["wrangler_jsonc"], indent=2) + "\n",
        "cloudflare.config.ts": bundle["cloudflare_config_ts"],
        "site/_headers": bundle["headers_txt"],
        "site/assets/data/catalog-fallback.json": json.dumps(bundle["fallback_json"], indent=2) + "\n",
        "deploy/waf-allowlist.txt": bundle["waf_expr"] + "\n",
        "exports/status-report.md": bundle["status_md"],
        "exports/status-embed.html": bundle["status_html"],
        "exports/services.csv": bundle["services_csv"],
        "exports/eyeeh-metrics.prom": bundle["metrics_prom"],
        "README-DEPLOY.md": bundle["readme_deploy"],
    }
    written: list[Path] = []
    for rel, content in files.items():
        _check_hygiene(content, rel)
        dest = out_dir / rel
        _write_lf(dest, content)
        written.append(dest)
    return written


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    repo_root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Validate and scaffold a custom EyeEh BYOS edition."
    )
    parser.add_argument("--sector", default=None, help="Canonical sector slug from config/sectors.json")
    parser.add_argument("--profile", type=Path, default=None, help="Path to eyeeh-profile.json")
    parser.add_argument("--custom-endpoints", type=Path, default=None, help="Path to custom endpoints JSON")
    parser.add_argument("--sectors-config", type=Path, default=repo_root / "config" / "sectors.json")
    parser.add_argument("--services-config", type=Path, default=repo_root / "config" / "services.json")
    parser.add_argument("--networks-config", type=Path, default=repo_root / "config" / "canadian-networks.json")
    parser.add_argument("--title", default=None, help="Custom edition display title (<= 48 chars)")
    parser.add_argument("--provinces", default=None, help="Comma-separated CA province/territory codes")
    parser.add_argument("--asns", default=None, help="Comma-separated Canadian ASN integers")
    parser.add_argument("--sla", type=float, default=None, help="Target SLA percentage (90.0..99.99)")
    parser.add_argument("--latency-ms", type=int, default=None, help="Degraded latency budget in ms")
    parser.add_argument("--site-origin", default=None, help="Custom Pages site HTTPS origin")
    parser.add_argument("--data-origin", default=None, help="Custom R2 data plane HTTPS origin")
    parser.add_argument("--include-sector-byos-presets", action="store_true")
    parser.add_argument("--out-dir", type=Path, default=None, help="Output directory to scaffold")
    parser.add_argument("--validate-only", action="store_true", help="Validate without writing files")
    parser.add_argument("--emit-waf", action="store_true", help="Print generated WAF allowlist expression")
    args = parser.parse_args(argv)

    try:
        services_cfg = _load_json(args.services_config)
        networks_cfg = _load_json(args.networks_config) if args.networks_config.is_file() else None
        sectors_cfg = _load_json(args.sectors_config) if args.sectors_config.is_file() else None
        profile = _load_json(args.profile) if args.profile else None

        custom_eps: list[dict[str, Any]] | None = None
        if args.custom_endpoints:
            raw_ep = _load_json(args.custom_endpoints)
            if isinstance(raw_ep, list):
                custom_eps = raw_ep
            elif isinstance(raw_ep, dict) and isinstance(raw_ep.get("endpoints"), list):
                custom_eps = raw_ep["endpoints"]
            elif isinstance(raw_ep, dict) and isinstance(raw_ep.get("services"), list):
                custom_eps = raw_ep["services"]
            else:
                raise EditionValidationError(
                    "custom-endpoints JSON must be a list or object with 'endpoints'/'services'"
                )

        provs = (
            [p.strip() for p in args.provinces.split(",") if p.strip()]
            if args.provinces
            else None
        )
        asns_list: list[int] | None = None
        if args.asns:
            asns_list = []
            for tok in args.asns.split(","):
                t = tok.strip()
                if not t:
                    continue
                if not re.fullmatch(r"\d+", t):
                    raise EditionValidationError(f"Invalid ASN token: {t!r}")
                asns_list.append(int(t))

        bundle = generate_edition_bundle(
            base_services_cfg=services_cfg,
            base_networks_cfg=networks_cfg,
            sectors_cfg=sectors_cfg,
            sector_slug=args.sector,
            profile=profile,
            custom_endpoints=custom_eps,
            title=args.title,
            provinces=provs,
            asns=asns_list,
            sla_target_pct=args.sla,
            latency_budget_ms=args.latency_ms,
            site_origin=args.site_origin,
            data_origin=args.data_origin,
            include_sector_byos_presets=args.include_sector_byos_presets,
        )

        if args.emit_waf:
            print(bundle["waf_expr"])

        if not args.validate_only:
            if args.out_dir is None:
                raise EditionValidationError("--out-dir is required unless --validate-only is passed")
            written = write_edition_bundle(args.out_dir, bundle)
            print(
                f"generate_edition OK: {len(bundle['services_json']['services'])} services, "
                f"waf={len(bundle['waf_expr'])} chars, wrote {len(written)} files to {args.out_dir}"
            )
        elif not args.emit_waf:
            print(
                f"generate_edition validate OK: {len(bundle['services_json']['services'])} services, "
                f"waf={len(bundle['waf_expr'])} chars"
            )
        return 0
    except (EditionValidationError, OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"generate_edition error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
