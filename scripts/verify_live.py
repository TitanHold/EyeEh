#!/usr/bin/env python3
"""Wave 4 live verification probe matrix for EyeEh (zero-dependency Python 3.10+)."""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

DEFAULT_SITE_ORIGIN = "https://eyeeh.ca"
DEFAULT_DATA_ORIGIN = "https://data.eyeeh.ca"
DEFAULT_PAGES_ORIGIN = "https://eyeeh.pages.dev"
DEFAULT_INTAKE_ORIGIN = "https://intake.eyeeh.ca"
DEFAULT_UA = "EyeEh-VerifyLive/1.0 (+https://eyeeh.ca)"


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        return None


@dataclass(frozen=True)
class ProbeSpec:
    name: str
    method: str
    url: str
    user_agent: str
    expected: str


def build_probe_matrix(
    site_origin: str = DEFAULT_SITE_ORIGIN,
    data_origin: str = DEFAULT_DATA_ORIGIN,
    pages_origin: str = DEFAULT_PAGES_ORIGIN,
    intake_origin: str = DEFAULT_INTAKE_ORIGIN,
) -> list[ProbeSpec]:
    site = site_origin.rstrip("/")
    data = data_origin.rstrip("/")
    pages = pages_origin.rstrip("/")
    intake = intake_origin.rstrip("/")
    return [
        ProbeSpec(
            name="site_home",
            method="GET",
            url=f"{site}/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML with nosniff, frame-ancestors 'none', X-Frame-Options: DENY, Referrer-Policy: no-referrer",
        ),
        ProbeSpec(
            name="breaches_page",
            method="GET",
            url=f"{site}/breaches/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML dedicated breaches page with security headers and breaches.js",
        ),
        ProbeSpec(
            name="network_page",
            method="GET",
            url=f"{site}/network/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML dedicated Canadian network health page with security headers and network.js",
        ),
        ProbeSpec(
            name="sectors_hub_page",
            method="GET",
            url=f"{site}/sectors/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Canadian Sector Editions hub with security headers and sector.js",
        ),
        ProbeSpec(
            name="sector_financial_page",
            method="GET",
            url=f"{site}/sectors/financial-services/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Financial Services Sector Edition with security headers and sector.js",
        ),
        ProbeSpec(
            name="builder_page",
            method="GET",
            url=f"{site}/builder/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Custom Monitoring Edition Builder with security headers and builder.js",
        ),
        ProbeSpec(
            name="knowledge_hub_page",
            method="GET",
            url=f"{site}/knowledge/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Knowledgebase hub with security headers and knowledge.js",
        ),
        ProbeSpec(
            name="knowledge_registries_page",
            method="GET",
            url=f"{site}/knowledge/registries/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Canadian Business Registries directory with knowledge.js",
        ),
        ProbeSpec(
            name="knowledge_funding_page",
            method="GET",
            url=f"{site}/knowledge/funding/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Federal & Provincial Public Funding explorer with knowledge.js",
        ),
        ProbeSpec(
            name="knowledge_medical_it_page",
            method="GET",
            url=f"{site}/knowledge/medical-it/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Medical IT & PHIPA knowledgebase with knowledge.js",
        ),
        ProbeSpec(
            name="breaches_report_page",
            method="GET",
            url=f"{site}/breaches/report/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Public Breach Tip Intake form with breach-report.js",
        ),
        ProbeSpec(
            name="intelligence_page",
            method="GET",
            url=f"{site}/intelligence/",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 HTML Entity Impact & Legal Litigation Intelligence hub with intelligence.js",
        ),
        ProbeSpec(
            name="entities_index_json",
            method="GET",
            url=f"{site}/assets/data/entities-index.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON centralized Canadian entity impact index",
        ),
        ProbeSpec(
            name="litigation_feed_json",
            method="GET",
            url=f"{site}/assets/data/litigation-feed.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON Canadian cyber/privacy legal litigation metadata feed",
        ),
        ProbeSpec(
            name="intake_health",
            method="GET",
            url=f"{intake}/health",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON ok=true with CORP: cross-origin",
        ),
        ProbeSpec(
            name="intake_schema",
            method="GET",
            url=f"{intake}/v1/schema",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON schema descriptor",
        ),
        ProbeSpec(
            name="intake_cors_preflight",
            method="OPTIONS",
            url=f"{intake}/v1/tips",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 204 CORS preflight ACAO={site} CORP=cross-origin",
        ),
        ProbeSpec(
            name="intake_mcp_init",
            method="POST",
            url=f"{intake}/mcp",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 stateless JSON-RPC MCP initialize",
        ),
        ProbeSpec(
            name="intake_unknown_path_shield",
            method="GET",
            url=f"{intake}/random-nonexistent-path",
            user_agent=DEFAULT_UA,
            expected="HTTP 403 blocked by ceh_waf_5 allowlist",
        ),
        ProbeSpec(
            name="pages_dev_redirect",
            method="GET",
            url=f"{pages}/",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 301 Location starting with {site}/",
        ),
        ProbeSpec(
            name="status_json_get_1",
            method="GET",
            url=f"{data}/v1/status.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON (schema_version=4, 33 services, network.asns present, 33/33 platform_probe), RFC 9111 Cache-Control (max-age=60, stale-while-revalidate=300, stale-if-error=86400, no s-maxage), CORS/CORP/CSP/nosniff/Referrer-Policy",
        ),
        ProbeSpec(
            name="status_json_get_2_hit",
            method="GET",
            url=f"{data}/v1/status.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 Cf-Cache-Status: HIT",
        ),
        ProbeSpec(
            name="status_json_bust_collapse",
            method="GET",
            url=f"{data}/v1/status.json?bust=999",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 Cf-Cache-Status: HIT (query string stripped / collapsed)",
        ),
        ProbeSpec(
            name="unknown_path_shield",
            method="GET",
            url=f"{data}/random-nonexistent-path",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 403 (WAF inline allowlist) OR HTTP 302 Location: {site}/404 (Single Redirect fallback)",
        ),
        ProbeSpec(
            name="method_lock_post",
            method="POST",
            url=f"{data}/v1/status.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 403 (GET/HEAD method lock)",
        ),
        ProbeSpec(
            name="badge_security_and_camo_ua",
            method="GET",
            url=f"{data}/badges/microsoft-365.svg",
            user_agent="github-camo (eyeeh-verify)",
            expected="HTTP 200 image/svg+xml, max-age=300, stale-while-revalidate=900, no s-maxage, CSP default-src 'none'; sandbox, CORP: cross-origin, ACAO: *, no <script>",
        ),
        ProbeSpec(
            name="feed_xml_python_requests_ua",
            method="GET",
            url=f"{data}/feed.xml",
            user_agent="python-requests/2.32.0",
            expected="HTTP 200 Atom XML (skip_hosts bypassed ceh_waf_4), max-age=60, stale-while-revalidate=300, no s-maxage",
        ),
        ProbeSpec(
            name="feed_xml_rss_reader_ua",
            method="GET",
            url=f"{data}/feed.xml",
            user_agent="FreshRSS/1.24.0",
            expected="HTTP 200 Atom XML",
        ),
        ProbeSpec(
            name="rss_xml_status",
            method="GET",
            url=f"{data}/rss.xml",
            user_agent="FreshRSS/1.24.0",
            expected="HTTP 200 RSS 2.0 XML, max-age=60, stale-while-revalidate=300, no s-maxage",
        ),
        ProbeSpec(
            name="breaches_xml_rss",
            method="GET",
            url=f"{data}/breaches.xml",
            user_agent="FreshRSS/1.24.0",
            expected="HTTP 200 RSS 2.0 XML, max-age=300, stale-while-revalidate=900, no s-maxage",
        ),
        ProbeSpec(
            name="network_ca_json",
            method="GET",
            url=f"{data}/v1/network-ca.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON (schema_version=1, 40 CA ASNs, DNS resolvers, IODA attribution), max-age=300, CORS/CORP/CSP/nosniff",
        ),
        ProbeSpec(
            name="network_xml_rss",
            method="GET",
            url=f"{data}/network.xml",
            user_agent="FreshRSS/1.24.0",
            expected="HTTP 200 RSS 2.0 XML, max-age=300, stale-while-revalidate=900, no s-maxage",
        ),
        ProbeSpec(
            name="breaches_json",
            method="GET",
            url=f"{data}/v1/breaches.json",
            user_agent=DEFAULT_UA,
            expected="HTTP 200 JSON (schema_version=4, non-empty breaches, HIBP CC BY 4.0 attribution), max-age=300, CORS/CORP/CSP/nosniff",
        ),
        ProbeSpec(
            name="www_redirect",
            method="GET",
            url="https://www.eyeeh.ca/",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 301 Location starting with {site}/",
        ),
        ProbeSpec(
            name="discovery_robots_txt",
            method="GET",
            url=f"{site}/robots.txt",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 200 containing Sitemap: {site}/sitemap.xml",
        ),
        ProbeSpec(
            name="discovery_sitemap_xml",
            method="GET",
            url=f"{site}/sitemap.xml",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 200 containing {site}/",
        ),
        ProbeSpec(
            name="discovery_llms_txt",
            method="GET",
            url=f"{site}/llms.txt",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 200 containing {data}/v1/status.json",
        ),
        ProbeSpec(
            name="discovery_security_txt",
            method="GET",
            url=f"{site}/.well-known/security.txt",
            user_agent=DEFAULT_UA,
            expected=f"HTTP 200 containing Canonical: {site}/.well-known/security.txt",
        ),
    ]


def _perform_request(
    method: str,
    url: str,
    user_agent: str,
    timeout: int,
) -> tuple[int, dict[str, str], bytes]:
    opener = urllib.request.build_opener(_NoRedirectHandler())
    if method == "POST" and url.rstrip("/").endswith("/mcp"):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}).encode("utf-8")
    elif method == "POST":
        body = b"{}"
    else:
        body = None
    headers = {"User-Agent": user_agent, "Accept": "*/*"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read(1_048_576)
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), hdrs, raw
    except urllib.error.HTTPError as exc:
        raw = exc.read(65_536) if exc.fp is not None else b""
        hdrs = {k.lower(): v for k, v in (exc.headers.items() if exc.headers else [])}
        return int(exc.code), hdrs, raw


def _check_cross_origin_headers(hdrs: dict[str, str]) -> list[str]:
    errs: list[str] = []
    if hdrs.get("access-control-allow-origin", "") != "*":
        errs.append(f"ACAO={hdrs.get('access-control-allow-origin')!r} != '*'")
    if hdrs.get("cross-origin-resource-policy", "").lower() != "cross-origin":
        errs.append(
            f"CORP={hdrs.get('cross-origin-resource-policy')!r} != 'cross-origin'"
        )
    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
        errs.append(f"nosniff missing: {hdrs.get('x-content-type-options')!r}")
    csp = hdrs.get("content-security-policy", "").lower()
    if "default-src 'none'" not in csp or "sandbox" not in csp:
        errs.append(f"CSP missing default-src 'none' / sandbox: {csp!r}")
    if hdrs.get("referrer-policy", "").lower() != "no-referrer":
        errs.append(f"Referrer-Policy={hdrs.get('referrer-policy')!r} != 'no-referrer'")
    return errs


def _check_cache_control(hdrs: dict[str, str], max_age: int, swr: int) -> list[str]:
    errs: list[str] = []
    cc = hdrs.get("cache-control", "").lower()
    if "s-maxage" in cc:
        errs.append(f"Forbidden s-maxage directive present in Cache-Control: {cc!r}")
    for token in (
        f"max-age={max_age}",
        f"stale-while-revalidate={swr}",
        "stale-if-error=86400",
    ):
        if token not in cc:
            errs.append(f"Cache-Control missing {token!r}: {cc!r}")
    return errs


def _detect_geo_from_trace(site_origin: str, timeout: int) -> str:
    trace_url = f"{site_origin.rstrip('/')}/cdn-cgi/trace"
    try:
        status, _hdrs, raw = _perform_request(
            "GET",
            trace_url,
            "EyeEh-VerifyLive/1.0 (+https://eyeeh.ca)",
            timeout,
        )
        if status == 200:
            for line in raw.decode("utf-8", errors="replace").splitlines():
                if line.startswith("loc="):
                    loc = line.split("=", 1)[1].strip().upper()
                    return "ca" if loc == "CA" else "non-ca"
    except Exception:
        pass
    return "non-ca"


def _check_html_security_headers(hdrs: dict[str, str]) -> list[str]:
    errs: list[str] = []
    if hdrs.get("x-content-type-options", "").lower() != "nosniff":
        errs.append("missing X-Content-Type-Options: nosniff")
    if hdrs.get("x-frame-options", "").upper() != "DENY":
        errs.append(
            f"expected X-Frame-Options: DENY, got {hdrs.get('x-frame-options')!r}"
        )
    if hdrs.get("referrer-policy", "").lower() != "no-referrer":
        errs.append(
            f"expected Referrer-Policy: no-referrer, got {hdrs.get('referrer-policy')!r}"
        )
    if "frame-ancestors 'none'" not in hdrs.get("content-security-policy", "").lower():
        errs.append("CSP missing frame-ancestors 'none'")
    return errs


def _check_region_notice_response(
    status: int, hdrs: dict[str, str], raw: bytes
) -> list[str]:
    errs: list[str] = []
    if status != 200:
        errs.append(f"expected HTTP 200 regional notice, got {status}")
    errs.extend(_check_html_security_headers(hdrs))
    cc = hdrs.get("cache-control", "").lower()
    if "no-store" not in cc:
        errs.append(f"expected Cache-Control containing no-store, got {cc!r}")
    if b"data-eyeeh-region-unavailable" not in raw or b"isn't meant for your region" not in raw:
        errs.append("missing EyeEh regional notice markers in response body")
    for blocked_script in (
        b"eyeeh.js",
        b"breaches.js",
        b"network.js",
        b"sector.js",
        b"builder.js",
    ):
        if blocked_script in raw:
            errs.append(f"unexpected dashboard script reference {blocked_script!r} in regional notice")
    return errs


def _evaluate_probe(
    spec: ProbeSpec,
    status: int,
    hdrs: dict[str, str],
    raw: bytes,
    site_origin: str,
    effective_geo: str = "ca",
) -> list[str]:
    errs: list[str] = []
    site = site_origin.rstrip("/")
    is_non_ca = effective_geo == "non-ca"

    if (
        spec.name
        in (
            "site_home",
            "breaches_page",
            "network_page",
            "sectors_hub_page",
            "sector_financial_page",
            "builder_page",
            "knowledge_hub_page",
            "knowledge_registries_page",
            "knowledge_funding_page",
            "knowledge_medical_it_page",
            "breaches_report_page",
            "intelligence_page",
        )
        and is_non_ca
    ):
        return _check_region_notice_response(status, hdrs, raw)
    if spec.name == "region_notice_page":
        return _check_region_notice_response(status, hdrs, raw)
    if spec.name == "region_notice_css":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        if "text/css" not in hdrs.get("content-type", "").lower():
            errs.append(f"expected text/css Content-Type, got {hdrs.get('content-type')!r}")
        return errs
    if spec.name == "region_notice_favicon":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        if "svg" not in hdrs.get("content-type", "").lower():
            errs.append(f"expected SVG Content-Type, got {hdrs.get('content-type')!r}")
        return errs
    if spec.name == "exploit_env_blocked":
        if status != 403:
            errs.append(f"expected HTTP 403 for /.env exploit probe, got {status}")
        return errs
    if spec.name == "non_ca_js_blocked":
        expected_code = 403 if is_non_ca else 200
        if status != expected_code:
            errs.append(f"expected HTTP {expected_code} for /assets/js/eyeeh.js, got {status}")
        return errs

    non_ca_data_blocked_probes = {
        "status_json_get_1",
        "status_json_get_2_hit",
        "status_json_bust_collapse",
        "unknown_path_shield",
        "method_lock_post",
        "badge_security_and_camo_ua",
        "feed_xml_python_requests_ua",
        "feed_xml_rss_reader_ua",
        "rss_xml_status",
        "breaches_xml_rss",
        "network_ca_json",
        "network_xml_rss",
        "breaches_json",
        "intake_health",
        "intake_schema",
        "intake_cors_preflight",
        "intake_mcp_init",
        "intake_unknown_path_shield",
        "entities_index_json",
        "litigation_feed_json",
    }
    if is_non_ca and spec.name in non_ca_data_blocked_probes:
        if status != 403:
            errs.append(f"expected HTTP 403 for non-CA data.eyeeh.ca request, got {status}")
        return errs

    if spec.name == "site_home":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
    elif spec.name == "breaches_page":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"breaches.js" not in raw:
            errs.append("missing breaches.js script reference")
    elif spec.name == "network_page":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"network.js" not in raw:
            errs.append("missing network.js script reference")
    elif spec.name in ("sectors_hub_page", "sector_financial_page"):
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"sector.js" not in raw:
            errs.append("missing sector.js script reference")
    elif spec.name == "builder_page":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"builder.js" not in raw:
            errs.append("missing builder.js script reference")
    elif spec.name in (
        "knowledge_hub_page",
        "knowledge_registries_page",
        "knowledge_funding_page",
        "knowledge_medical_it_page",
    ):
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"knowledge.js" not in raw:
            errs.append("missing knowledge.js script reference")
    elif spec.name == "breaches_report_page":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"breach-report.js" not in raw:
            errs.append("missing breach-report.js script reference")
    elif spec.name == "intelligence_page":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_html_security_headers(hdrs))
        if b"intelligence.js" not in raw:
            errs.append("missing intelligence.js script reference")
    elif spec.name == "entities_index_json":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if doc.get("schema_version") != 1 or not isinstance(doc.get("entities"), list):
                errs.append("unexpected entities-index.json schema")
    elif spec.name == "litigation_feed_json":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if doc.get("schema_version") != 1 or not isinstance(doc.get("cases"), list):
                errs.append("unexpected litigation-feed.json schema")
    elif spec.name == "intake_health":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        if hdrs.get("cross-origin-resource-policy", "").lower() != "cross-origin":
            errs.append(f"expected CORP=cross-origin, got {hdrs.get('cross-origin-resource-policy')!r}")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if doc.get("ok") is not True:
                errs.append(f"expected ok=true, got {doc!r}")
    elif spec.name == "intake_schema":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if "properties" not in doc:
                errs.append("schema JSON missing properties")
    elif spec.name == "intake_cors_preflight":
        if status != 204:
            errs.append(f"expected HTTP 204, got {status}")
        if hdrs.get("access-control-allow-origin", "") != site:
            errs.append(f"expected ACAO={site}, got {hdrs.get('access-control-allow-origin')!r}")
        if hdrs.get("cross-origin-resource-policy", "").lower() != "cross-origin":
            errs.append(f"expected CORP=cross-origin, got {hdrs.get('cross-origin-resource-policy')!r}")
    elif spec.name == "intake_mcp_init":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            server_name = ((doc.get("result") or {}).get("serverInfo") or {}).get("name")
            if server_name != "eyeeh-breach-intake":
                errs.append(f"unexpected MCP serverInfo.name={server_name!r}")
    elif spec.name == "intake_unknown_path_shield":
        if status != 403:
            errs.append(f"expected HTTP 403 for unknown intake path, got {status}")
    elif spec.name == "pages_dev_redirect":
        loc = hdrs.get("location", "")
        if status != 301:
            errs.append(f"expected HTTP 301, got {status}")
        if not loc.startswith(f"{site}/"):
            errs.append(f"expected Location starting with {site}/, got {loc!r}")
    elif spec.name == "status_json_get_1":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_cache_control(hdrs, 60, 300))
        errs.extend(_check_cross_origin_headers(hdrs))
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if doc.get("schema_version") != 4:
                errs.append(f"schema_version={doc.get('schema_version')!r} != 4")
            svcs = doc.get("services") or []
            if len(svcs) != 33:
                errs.append(f"services count={len(svcs)} != 33")
            probed = sum(
                1
                for s in svcs
                if s.get("adapter") == "platform_probe" and s.get("probe_endpoint")
            )
            if probed < 33:
                errs.append(f"platform_probe count={probed} < 33")
            link_only = sum(1 for s in svcs if s.get("status") == "link_only")
            if link_only != 0:
                errs.append(f"link_only count={link_only} != 0")
            missing_asn = [
                s.get("slug")
                for s in svcs
                if not ((s.get("network") or {}).get("asns"))
            ]
            if missing_asn:
                errs.append(f"services missing network.asns: {missing_asn}")
    elif spec.name in ("status_json_get_2_hit", "status_json_bust_collapse"):
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        cf_cache = hdrs.get("cf-cache-status", "").upper()
        if cf_cache != "HIT":
            errs.append(f"expected Cf-Cache-Status: HIT, got {cf_cache!r}")
    elif spec.name == "unknown_path_shield":
        if status == 403:
            pass
        elif status == 302:
            loc = hdrs.get("location", "")
            if loc != f"{site}/404":
                errs.append(f"302 Location={loc!r} != {site}/404")
        else:
            errs.append(f"expected HTTP 403 or 302, got {status}")
    elif spec.name == "method_lock_post":
        if status != 403:
            errs.append(f"expected HTTP 403 for POST, got {status}")
    elif spec.name == "badge_security_and_camo_ua":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        if "svg" not in hdrs.get("content-type", "").lower():
            errs.append(f"expected SVG Content-Type, got {hdrs.get('content-type')!r}")
        errs.extend(_check_cache_control(hdrs, 300, 900))
        errs.extend(_check_cross_origin_headers(hdrs))
        body_text = raw.decode("utf-8", errors="replace").lower()
        if "<svg" not in body_text or "<script" in body_text:
            errs.append("invalid or unsafe SVG body")
    elif spec.name == "feed_xml_python_requests_ua":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_cache_control(hdrs, 60, 300))
        if "<feed" not in raw.decode("utf-8", errors="replace").lower():
            errs.append("missing Atom <feed> element")
    elif spec.name == "feed_xml_rss_reader_ua":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
    elif spec.name == "rss_xml_status":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_cache_control(hdrs, 60, 300))
        if b"<rss" not in raw.lower():
            errs.append("missing RSS <rss> element")
    elif spec.name in ("breaches_xml_rss", "network_xml_rss"):
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_cache_control(hdrs, 300, 900))
        if b"<rss" not in raw.lower():
            errs.append("missing RSS <rss> element")
    elif spec.name == "network_ca_json":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_cache_control(hdrs, 300, 900))
        errs.extend(_check_cross_origin_headers(hdrs))
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if doc.get("schema_version") != 1:
                errs.append(f"schema_version={doc.get('schema_version')!r} != 1")
            if len(doc.get("networks") or []) < 20:
                errs.append("expected >= 20 Canadian ASNs in /v1/network-ca.json")
            if "Georgia Tech" not in str(doc.get("attribution_notice", "")):
                errs.append("missing IODA attribution notice")
    elif spec.name == "breaches_json":
        if status != 200:
            errs.append(f"expected HTTP 200, got {status}")
        errs.extend(_check_cache_control(hdrs, 300, 900))
        errs.extend(_check_cross_origin_headers(hdrs))
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errs.append(f"invalid JSON: {exc}")
        else:
            if doc.get("schema_version") != 4:
                errs.append(f"schema_version={doc.get('schema_version')!r} != 4")
            if "haveibeenpwned.com" not in str(doc.get("attribution_notice", "")):
                errs.append("missing HIBP CC BY 4.0 attribution_notice")
            if not (doc.get("breaches") or []):
                errs.append("breaches list is empty")
            src_set = {item.get("source") for item in (doc.get("breaches") or [])}
            if len(src_set) < 4:
                errs.append(
                    f"expected >= 4 distinct breach sources, got {sorted(str(x) for x in src_set)}"
                )
    elif spec.name == "www_redirect":
        loc = hdrs.get("location", "")
        if status != 301:
            errs.append(f"expected HTTP 301, got {status}")
        if not loc.startswith(f"{site}/"):
            errs.append(f"expected Location starting with {site}/, got {loc!r}")
    elif spec.name == "discovery_robots_txt":
        if status != 200 or f"Sitemap: {site}/sitemap.xml".encode("utf-8") not in raw:
            errs.append(
                f"expected HTTP 200 with Sitemap: {site}/sitemap.xml, got {status}"
            )
    elif spec.name == "discovery_sitemap_xml":
        if status != 200 or f"{site}/".encode("utf-8") not in raw:
            errs.append(f"expected HTTP 200 with {site}/, got {status}")
    elif spec.name == "discovery_llms_txt":
        if (
            status != 200
            or f"https://data.eyeeh.ca/v1/status.json".encode("utf-8") not in raw
        ):
            errs.append(
                f"expected HTTP 200 with data.eyeeh.ca/v1/status.json, got {status}"
            )
    elif spec.name == "discovery_security_txt":
        if (
            status != 200
            or f"Canonical: {site}/.well-known/security.txt".encode("utf-8") not in raw
        ):
            errs.append(
                f"expected HTTP 200 with Canonical security.txt URL, got {status}"
            )
    return errs


def run_probes(
    site_origin: str,
    data_origin: str,
    pages_origin: str,
    timeout: int,
    dry_run: bool,
    geo: str = "auto",
    intake_origin: str = DEFAULT_INTAKE_ORIGIN,
) -> tuple[bool, list[dict[str, Any]]]:
    site = site_origin.rstrip("/")
    ua = "EyeEh-VerifyLive/1.0 (+https://eyeeh.ca)"
    specs = list(build_probe_matrix(site_origin, data_origin, pages_origin, intake_origin))
    specs.extend(
        [
            ProbeSpec(
                "region_notice_page",
                "GET",
                f"{site}/region-unavailable/",
                ua,
                "HTTP 200 regional notice HTML with private, no-store and security headers",
            ),
            ProbeSpec(
                "region_notice_css",
                "GET",
                f"{site}/assets/css/eyeeh.css?v=14",
                ua,
                "HTTP 200 text/css stylesheet for dashboard and regional notice",
            ),
            ProbeSpec(
                "region_notice_favicon",
                "GET",
                f"{site}/favicon.svg",
                ua,
                "HTTP 200 image/svg+xml favicon for dashboard and regional notice",
            ),
            ProbeSpec(
                "exploit_env_blocked",
                "GET",
                f"{site}/.env",
                ua,
                "HTTP 403 blocked by ceh_waf_1 even from non-CA regions",
            ),
            ProbeSpec(
                "non_ca_js_blocked",
                "GET",
                f"{site}/assets/js/eyeeh.js",
                ua,
                "HTTP 403 outside Canada (ceh_waf_5) / HTTP 200 inside Canada",
            ),
        ]
    )

    if geo == "auto":
        effective_geo = "ca" if dry_run else _detect_geo_from_trace(site_origin, timeout)
    else:
        effective_geo = geo

    results: list[dict[str, Any]] = []
    all_ok = True

    for spec in specs:
        if dry_run:
            results.append(
                {
                    "name": spec.name,
                    "method": spec.method,
                    "url": spec.url,
                    "user_agent": spec.user_agent,
                    "expected": spec.expected,
                    "geo": effective_geo,
                    "status": "dry-run",
                    "ok": True,
                    "errors": [],
                }
            )
            continue

        if spec.name == "status_json_get_2_hit" and effective_geo == "ca":
            time.sleep(0.5)
        try:
            status, hdrs, raw = _perform_request(
                spec.method, spec.url, spec.user_agent, timeout
            )
            errs = _evaluate_probe(
                spec, status, hdrs, raw, site_origin, effective_geo=effective_geo
            )
            ok = len(errs) == 0
            results.append(
                {
                    "name": spec.name,
                    "method": spec.method,
                    "url": spec.url,
                    "geo": effective_geo,
                    "http_status": status,
                    "cf_cache_status": hdrs.get("cf-cache-status"),
                    "ok": ok,
                    "errors": errs,
                }
            )
        except Exception as exc:
            ok = False
            results.append(
                {
                    "name": spec.name,
                    "method": spec.method,
                    "url": spec.url,
                    "geo": effective_geo,
                    "http_status": None,
                    "ok": False,
                    "errors": [str(exc)],
                }
            )
        if not ok:
            all_ok = False

    return all_ok, results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify live EyeEh Wave 4 deployment.")
    parser.add_argument("--site-origin", default=DEFAULT_SITE_ORIGIN)
    parser.add_argument("--data-origin", default=DEFAULT_DATA_ORIGIN)
    parser.add_argument("--pages-origin", default=DEFAULT_PAGES_ORIGIN)
    parser.add_argument("--intake-origin", default=DEFAULT_INTAKE_ORIGIN)
    parser.add_argument("--timeout", type=int, default=10)
    parser.add_argument(
        "--geo",
        choices=("auto", "ca", "non-ca"),
        default="auto",
        help="Expected caller region (auto checks /cdn-cgi/trace loc=CA).",
    )
    parser.add_argument(
        "--dry-run", action="store_true", help="Print probe matrix without network I/O."
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args(argv)

    ok, results = run_probes(
        site_origin=args.site_origin,
        data_origin=args.data_origin,
        pages_origin=args.pages_origin,
        timeout=args.timeout,
        dry_run=args.dry_run,
        geo=args.geo,
        intake_origin=args.intake_origin,
    )

    if args.json:
        print(
            json.dumps(
                {"ok": ok, "dry_run": args.dry_run, "geo": args.geo, "probes": results},
                indent=2,
            )
        )
    else:
        mode = "DRY-RUN" if args.dry_run else "LIVE"
        print(f"EyeEh verify_live ({mode}, geo={args.geo}): {len(results)} probe(s)")
        for item in results:
            if args.dry_run:
                print(
                    f"  [PLAN] {item['name']}: {item['method']} {item['url']} (UA: {item['user_agent']})"
                )
                print(f"         expect: {item['expected']}")
            else:
                tag = "PASS" if item["ok"] else "FAIL"
                code = item.get("http_status")
                cache = item.get("cf_cache_status")
                suffix = f" cf-cache={cache}" if cache else ""
                print(f"  [{tag}] {item['name']}: HTTP {code}{suffix}")
                for err in item["errors"]:
                    print(f"         - {err}")

    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
