#!/usr/bin/env python3
"""Zero-dependency deterministic static generator for EyeEh Regulated-Industry Knowledgebase.

Reads config/knowledgebase.json and per-industry JSON bundles under config/knowledgebase/
to mirror public JSON data into site/assets/data/ and generate pure-static HTML pages under
site/knowledge/:
  - site/knowledge/index.html (Regulated-Industry Knowledgebase Hub)
  - site/knowledge/<slug>/index.html (for every industry with status == "active")

Supports --check mode (exits non-zero if any generated HTML or static data mirror drifts).
"""

from __future__ import annotations

import argparse
import html
import ipaddress
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parent.parent

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
CODE_RE = re.compile(r"^[A-Z]{2}$")
FORBIDDEN_TITLE_RE = re.compile(
    r"\b(?:" + "eng" + r"ineer\w*|ing[e\u00e9]nieur\w*|ing[e\u00e9]nierie\w*)",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)

EYEEH_CSS_HREF = "/assets/css/eyeeh.css?v=13"
EDITIONS_CSS_HREF = "/assets/css/editions.css?v=2"
KNOWLEDGE_CSS_HREF = "/assets/css/knowledge.css?v=2"
KNOWLEDGE_JS_SRC = "/assets/js/knowledge.js?v=4"

BRAND_SVG = """          <svg class="brand-mark" width="44" height="28" viewBox="0 0 44 28" aria-hidden="true" focusable="false">
            <path class="brand-eye-sclera" d="M2 14C8.2 2.6 35.8 2.6 42 14C35.8 25.4 8.2 25.4 2 14Z"/>
            <circle class="brand-eye-iris" cx="22" cy="14" r="6.9"/>
            <g transform="translate(22 13.9) scale(0.96)">
              <path class="brand-eye-leaf" d="M0-5.1L1.1-3.1L2.3-3.6L1.8-1.1L3.4-2.1L3.7-1.1L5.3-0.8L4.7 0.3L5.2 0.9L2.6 2.1L2.9 2.9L0.4 2.5L0.5 5.1H-0.5L-0.4 2.5L-2.9 2.9L-2.6 2.1L-5.2 0.9L-4.7 0.3L-5.3-0.8L-3.7-1.1L-3.4-2.1L-1.8-1.1L-2.3-3.6L-1.1-3.1Z"/>
            </g>
            <circle class="brand-eye-glint" cx="25.8" cy="10.2" r="1.05"/>
          </svg>"""


def esc(text: str) -> str:
    return html.escape(str(text), quote=True)


def _check_https_url(url: str, ctx: str) -> None:
    parsed = urlparse(url)
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.port not in (None, 443)
    ):
        raise ValueError(f"Unsafe URL in {ctx}: {url!r}")
    host = (parsed.hostname or "").lower()
    if not host or host == "localhost" or host.endswith(".local"):
        raise ValueError(f"Blocked host in {ctx}: {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"IP literal not allowed in {ctx}: {url!r}")


def _walk_urls(obj: object, ctx: str) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("url", "author_url", "verification_url") and v is not None:
                if not isinstance(v, str):
                    raise ValueError(f"Non-string URL at {ctx}.{k}")
                _check_https_url(v, f"{ctx}.{k}")
            else:
                _walk_urls(v, f"{ctx}.{k}")
    elif isinstance(obj, list):
        for i, item in enumerate(obj):
            _walk_urls(item, f"{ctx}[{i}]")


CANONICAL_SECTOR_SLUGS = (
    "financial-services",
    "healthcare",
    "retail-hospitality",
    "public-sector",
    "logistics-supply-chain",
    "professional-services",
    "telecom-msp",
    "education-research",
    "energy-utilities",
    "saas-digital-commerce",
)

CANONICAL_PT_CODES = frozenset(
    {"BC", "AB", "SK", "MB", "ON", "QC", "NB", "NS", "PE", "NL", "YT", "NT", "NU"}
)


def _validate_registries_bundle(bundle: dict) -> None:
    corp = bundle.get("corporate_registries")
    if not isinstance(corp, list) or len(corp) < 14:
        raise ValueError("registries.json must define federal + 13 PT corporate_registries")
    corp_codes = {c.get("jurisdiction_code") for c in corp if isinstance(c, dict)}
    missing_corp = (CANONICAL_PT_CODES | {"CA"}) - corp_codes
    if missing_corp:
        raise ValueError(f"registries.json corporate_registries missing jurisdictions: {sorted(missing_corp)}")
    sregs = bundle.get("sector_registers")
    if not isinstance(sregs, list) or len(sregs) < 10:
        raise ValueError("registries.json must define sector_registers across all 10 sectors")
    covered_sectors = {r.get("sector_slug") for r in sregs if isinstance(r, dict)}
    missing_sectors = set(CANONICAL_SECTOR_SLUGS) - covered_sectors
    if missing_sectors:
        raise ValueError(f"registries.json sector_registers missing sectors: {sorted(missing_sectors)}")
    if not isinstance(bundle.get("approved_operators"), list) or not bundle["approved_operators"]:
        raise ValueError("registries.json must define non-empty approved_operators")
    if not isinstance(bundle.get("due_diligence_checklist", {}).get("steps"), list) or len(bundle["due_diligence_checklist"]["steps"]) < 6:
        raise ValueError("registries.json must define due_diligence_checklist.steps")


def _validate_funding_bundle(bundle: dict) -> None:
    progs = bundle.get("programs")
    if not isinstance(progs, list) or len(progs) < 20:
        raise ValueError("funding.json must define comprehensive federal & provincial programs")
    fed = [p for p in progs if isinstance(p, dict) and p.get("level") == "federal"]
    prov = [p for p in progs if isinstance(p, dict) and p.get("level") == "provincial"]
    if not fed or not prov:
        raise ValueError("funding.json must contain both federal and provincial programs")
    prov_pts = {j for p in prov for j in (p.get("jurisdictions") or []) if isinstance(j, str)}
    missing_pts = CANONICAL_PT_CODES - prov_pts
    if missing_pts:
        raise ValueError(f"funding.json provincial programs missing jurisdictions: {sorted(missing_pts)}")
    tax = bundle.get("tax_credits_comparison")
    if not isinstance(tax, list) or len(tax) != 14:
        raise ValueError("funding.json tax_credits_comparison must contain 14 rows (CA + 13 PTs)")
    tax_codes = {t.get("code") for t in tax if isinstance(t, dict)}
    if tax_codes != (CANONICAL_PT_CODES | {"CA"}):
        raise ValueError(f"funding.json tax_credits_comparison codes mismatch: {sorted(tax_codes)}")
    if not isinstance(bundle.get("readiness_checklist", {}).get("items"), list) or len(bundle["readiness_checklist"]["items"]) < 6:
        raise ValueError("funding.json must define readiness_checklist.items")


def validate_configs(kb_cfg: dict, repo_root: Path) -> dict[str, dict]:
    if kb_cfg.get("schema_version") != 1:
        raise ValueError("config/knowledgebase.json must have schema_version == 1")
    blueprint = kb_cfg.get("module_blueprint")
    if not isinstance(blueprint, list) or len(blueprint) < 6:
        raise ValueError("config/knowledgebase.json must define module_blueprint")
    industries = kb_cfg.get("industries")
    if not isinstance(industries, list) or not industries:
        raise ValueError("config/knowledgebase.json must define non-empty industries list")

    seen: set[str] = set()
    active_bundles: dict[str, dict] = {}
    for entry in industries:
        slug = entry.get("slug", "")
        code = entry.get("code", "")
        status = entry.get("status", "")
        if not SLUG_RE.match(slug) or slug in seen:
            raise ValueError(f"Invalid or duplicate industry slug: {slug!r}")
        if not CODE_RE.match(code):
            raise ValueError(f"Invalid industry code for {slug}: {code!r}")
        if status not in ("active", "planned"):
            raise ValueError(f"Invalid status for {slug}: {status!r}")
        seen.add(slug)
        if status == "active":
            data_file = entry.get("data_file")
            if not isinstance(data_file, str) or "/" in data_file or "\\" in data_file:
                raise ValueError(f"Invalid data_file for active industry {slug}: {data_file!r}")
            bundle_path = repo_root / "config" / "knowledgebase" / f"{slug}.json"
            if not bundle_path.is_file():
                raise ValueError(f"Missing bundle {bundle_path}")
            raw_bytes = bundle_path.read_bytes()
            if raw_bytes.startswith(b"\xef\xbb\xbf"):
                raise ValueError(f"UTF-8 BOM in {bundle_path}")
            raw_text = raw_bytes.decode("utf-8")
            if FORBIDDEN_TITLE_RE.search(raw_text):
                raise ValueError(f"Forbidden title match in {bundle_path}")
            if UUID_RE.search(raw_text) or HEX32_RE.search(raw_text):
                raise ValueError(f"Unexpected UUID/32-hex ID in {bundle_path}")
            bundle = json.loads(raw_text)
            if bundle.get("schema_version") != 1 or bundle.get("slug") != slug:
                raise ValueError(f"Bundle schema/slug mismatch in {bundle_path}")
            _walk_urls(bundle, f"knowledgebase/{slug}.json")
            if slug == "registries":
                _validate_registries_bundle(bundle)
            elif slug == "funding":
                _validate_funding_bundle(bundle)
            active_bundles[slug] = bundle

    cfg_text = json.dumps(kb_cfg, ensure_ascii=False)
    if FORBIDDEN_TITLE_RE.search(cfg_text):
        raise ValueError("Forbidden title match in config/knowledgebase.json")
    if UUID_RE.search(cfg_text) or HEX32_RE.search(cfg_text):
        raise ValueError("Unexpected UUID/32-hex ID in config/knowledgebase.json")
    return active_bundles


def render_head(title: str, description: str, canonical_url: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="canonical" href="{esc(canonical_url)}">
  <meta property="og:site_name" content="EyeEh">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="{esc(canonical_url)}">
  <meta property="og:locale" content="en_CA">
  <meta property="og:locale:alternate" content="fr_CA">
  <meta name="twitter:card" content="summary">
  <meta name="twitter:title" content="{esc(title)}">
  <meta name="twitter:description" content="{esc(description)}">
  <link rel="alternate" type="application/atom+xml" title="EyeEh Incident Atom Feed" href="https://data.eyeeh.ca/feed.xml">
  <link rel="alternate" type="application/rss+xml" title="EyeEh Service Status RSS 2.0" href="https://data.eyeeh.ca/rss.xml">
  <link rel="alternate" type="application/rss+xml" title="EyeEh Canadian Network &amp; BGP Health RSS 2.0" href="https://data.eyeeh.ca/network.xml">
  <link rel="alternate" type="application/rss+xml" title="EyeEh Canadian Breaches &amp; Advisories RSS 2.0" href="https://data.eyeeh.ca/breaches.xml">
  <link rel="stylesheet" href="{EYEEH_CSS_HREF}">
  <link rel="stylesheet" href="{EDITIONS_CSS_HREF}">
  <link rel="stylesheet" href="{KNOWLEDGE_CSS_HREF}">
  <script src="{KNOWLEDGE_JS_SRC}" defer></script>
</head>"""


def render_header() -> str:
    return f"""  <header class="site-header">
    <div class="container header-inner">
      <div class="brand">
        <a class="brand-link" href="/">
{BRAND_SVG}
          <span class="brand-wordmark">Eye<span class="brand-wordmark-eh">Eh</span></span>
        </a>
        <p id="site-tagline" class="tagline" data-i18n="tagline">Regulated-Industry Knowledgebase</p>
      </div>

      <nav id="primary-nav" class="site-nav" aria-label="Primary" data-i18n-aria="nav_primary">
        <button type="button" id="nav-menu-btn" class="nav-menu-btn" popovertarget="nav-menu" aria-controls="nav-menu">
          <span id="nav-menu-label" data-i18n="nav_menu">Menu</span>
        </button>
        <ul id="nav-menu" class="nav-list" popover="auto">
          <li><a id="nav-status" href="/" class="nav-link" data-i18n="nav_status">Status</a></li>
          <li><a id="nav-sectors" href="/sectors/" class="nav-link" data-i18n="nav_sectors">Sectors</a></li>
          <li><a id="nav-network" href="/network/" class="nav-link" data-i18n="nav_network">Network (CA)</a></li>
          <li><a id="nav-breaches" href="/breaches/" class="nav-link" data-i18n="nav_breaches">Breaches</a></li>
          <li><a id="nav-knowledge" href="/knowledge/" class="nav-link" data-i18n="nav_knowledge" aria-current="page">Knowledge</a></li>
          <li><a id="nav-intelligence" href="/intelligence/" class="nav-link" data-i18n="nav_intelligence">Intelligence</a></li>
          <li><a id="nav-builder" href="/builder/" class="nav-link" data-i18n="nav_builder">Custom Builder</a></li>
        </ul>
      </nav>

      <div class="header-actions">
        <div id="lang-switch" class="segmented lang-switch" role="group" aria-label="Language" data-i18n-aria="lang_group">
          <button type="button" class="lang-btn" data-lang-choice="en" aria-pressed="true">EN</button>
          <button type="button" class="lang-btn" data-lang-choice="fr" aria-pressed="false">FR</button>
        </div>
        <div id="theme-switch" class="theme-switch segmented" role="group" aria-label="Color theme" data-i18n-aria="theme_group">
          <button type="button" class="theme-btn" data-theme-choice="system" aria-pressed="true" data-i18n="theme_system">System</button>
          <button type="button" class="theme-btn" data-theme-choice="light" aria-pressed="false" data-i18n="theme_light">Light</button>
          <button type="button" class="theme-btn" data-theme-choice="dark" aria-pressed="false" data-i18n="theme_dark">Dark</button>
        </div>
      </div>
    </div>
  </header>"""


MEDICAL_DEFAULT_LABELS: dict[str, str] = {
    "breadcrumb": "Medical IT & PHIPA",
    "tab_overview": "Overview & 8 Modules",
    "tab_assessment": "5-Min Self-Assessment",
    "tab_vendor": "IT Sign-Off & Vendors",
    "tab_breach": "Breach Playbook & Templates",
    "tab_funding": "AI Funding Tracker",
    "tab_legal": "Legal & Sources",
    "modules_heading": "8 Core Clinic IT Modules",
    "funding_heading": "Canadian AI Healthcare Funding Snapshot",
    "live_sector_en": "Live Healthcare Status →",
    "live_sector_fr": "État santé en direct →",
}

SECTOR_LIVE_LABELS: dict[str, tuple[str, str]] = {
    "healthcare": ("Live Healthcare Status →", "État santé en direct →"),
    "financial-services": ("Live Financial Services Status →", "État services financiers en direct →"),
    "public-sector": ("Live Public Sector Status →", "État secteur public en direct →"),
    "professional-services": ("Live Professional Services Status →", "État services professionnels en direct →"),
    "energy-utilities": ("Live Energy & Utilities Status →", "État énergie en direct →"),
    "telecom-msp": ("Live Telecom & MSP Status →", "État télécoms/MSP en direct →"),
    "education-research": ("Live Education & Research Status →", "État éducation en direct →"),
}

GENERIC_DEFAULT_LABELS: dict[str, str] = {
    "tab_overview": "Overview & 8 Modules",
    "tab_assessment": "5-Min Self-Assessment",
    "tab_vendor": "Vendor Audit & Contracts",
    "tab_breach": "Breach Playbook & Templates",
    "tab_funding": "Funding & Policy",
    "tab_legal": "Legal & Sources",
    "modules_heading": "8 Core Operational IT Modules",
    "funding_heading": "Canadian Funding & Policy Programs",
}


def resolve_guide_labels(entry: dict, bundle: dict) -> dict[str, str]:
    slug = entry["slug"]
    raw_labels = bundle.get("labels") if isinstance(bundle.get("labels"), dict) else {}
    base = MEDICAL_DEFAULT_LABELS if slug == "medical-it" else GENERIC_DEFAULT_LABELS
    out: dict[str, str] = {}
    for key in (
        "breadcrumb",
        "tab_overview",
        "tab_assessment",
        "tab_vendor",
        "tab_breach",
        "tab_funding",
        "tab_legal",
        "modules_heading",
        "funding_heading",
        "live_sector_en",
        "live_sector_fr",
    ):
        val = raw_labels.get(key)
        if isinstance(val, str) and val.strip():
            out[key] = val.strip()
        elif key in base:
            out[key] = base[key]
    if "breadcrumb" not in out:
        out["breadcrumb"] = entry["title_en"]
    if "live_sector_en" not in out or "live_sector_fr" not in out:
        sec_en, sec_fr = SECTOR_LIVE_LABELS.get(
            entry["sector_slug"],
            (f"Live {entry['sector_slug'].replace('-', ' ').title()} Status →", "État sectoriel en direct →"),
        )
        out.setdefault("live_sector_en", sec_en)
        out.setdefault("live_sector_fr", sec_fr)
    return out


def render_footer(updated_at: str = "2026-12-22") -> str:
    return f"""  <footer class="site-footer">
    <div class="container footer-inner">
      <div class="footer-meta">
        <p><strong data-i18n="footer_updated">Knowledgebase snapshot:</strong> <time id="kb-updated">{esc(updated_at)}</time></p>
        <p class="footer-note" data-i18n="footer_local_only">Interactive checklists stay strictly inside your browser — zero server uploads or cookies.</p>
      </div>
      <div class="footer-disclosures">
        <p id="footer-non-affiliation">
          <strong>Non-affiliation:</strong> EyeEh is an independent status aggregator and reference hub operated by TitanHold and is not affiliated with, endorsed by, or sponsored by any monitored vendor, regulator, college, or funding agency.
        </p>
        <p id="footer-disclaimer" data-i18n="kb_disclaimer">
          Informational context only &mdash; not legal, medical, financial, or regulatory advice. Verify statutes, proclamations, policies, and program deadlines at official primary sources.
        </p>
        <p id="footer-privacy">
          <strong>Privacy:</strong> This site uses cookieless Cloudflare Web Analytics. No tracking cookies or personal data are collected.
        </p>
        <p class="footer-links">
          <a href="/" data-i18n="nav_status">Status</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/sectors/" data-i18n="nav_sectors">Sectors</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/network/" data-i18n="nav_network">Network (CA)</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/breaches/" data-i18n="nav_breaches">Breaches</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/knowledge/" data-i18n="nav_knowledge">Knowledge</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/builder/" data-i18n="nav_builder">Custom Builder</a>
          <span aria-hidden="true">&middot;</span>
          <a href="mailto:security@titanhold.ca">security@titanhold.ca</a>
          <span aria-hidden="true">&middot;</span>
          <span>+1 (437) 332-1211 (<a href="https://t.me/TitanHoldCA" rel="noopener noreferrer">Telegram TitanHoldCA</a> / Signal)</span>
          <span aria-hidden="true">&middot;</span>
          <a href="https://github.com/TitanHold/EyeEh" rel="noopener noreferrer">GitHub Repository</a>
          <span aria-hidden="true">&middot;</span>
          <a href="https://github.com/TitanHold/EyeEh/blob/main/SECURITY.md" rel="noopener noreferrer">Security Policy</a>
          <span aria-hidden="true">&middot;</span>
          <span>Apache-2.0 License &copy; 2026 Andrew Paolucci</span>
        </p>
      </div>
    </div>
  </footer>"""


def render_kb_bar(industries: list[dict], current_slug: str | None) -> str:
    chips = [
        '          <li><a class="edition-chip" href="/knowledge/"'
        + (' aria-current="page"' if current_slug is None else "")
        + ' data-i18n="kb_all_industries">All Industries</a></li>'
    ]
    for ind in industries:
        slug = ind["slug"]
        code = ind["code"]
        title_en = ind["title_en"]
        if ind["status"] == "active":
            cur = ' aria-current="page"' if slug == current_slug else ""
            chips.append(
                f'          <li><a class="edition-chip" href="/knowledge/{esc(slug)}/"{cur}>'
                f'<span class="edition-chip-code" aria-hidden="true">{esc(code)}</span>'
                f'<span class="edition-chip-name">{esc(title_en)}</span>'
                f'<span class="kb-chip-status kb-chip-status--active">Live</span></a></li>'
            )
        else:
            chips.append(
                f'          <li><a class="edition-chip kb-chip--planned" href="/knowledge/#planned-{esc(slug)}">'
                f'<span class="edition-chip-code" aria-hidden="true">{esc(code)}</span>'
                f'<span class="edition-chip-name">{esc(title_en)}</span>'
                f'<span class="kb-chip-status kb-chip-status--planned">Planned</span></a></li>'
            )
    return (
        '  <nav id="kb-bar" class="edition-bar" aria-label="Regulated-industry knowledgebases">\n'
        '    <div class="container edition-bar-inner">\n'
        '      <ul class="edition-bar-list" role="list">\n'
        + "\n".join(chips)
        + "\n      </ul>\n    </div>\n  </nav>"
    )


def render_hub_page(kb_cfg: dict) -> str:
    industries = kb_cfg["industries"]
    head = render_head(
        title="EyeEh — Regulated-Industry IT Knowledgebase",
        description=(
            "Modular Canadian regulated-industry IT playbooks starting with Medical IT & Ontario PHIPA, "
            "with planned editions for financial services, public sector, legal/accounting, energy, telecom, and education."
        ),
        canonical_url="https://eyeeh.ca/knowledge/",
    )
    header = render_header()
    kb_bar = render_kb_bar(industries, None)
    footer = render_footer(str(kb_cfg.get("updated_at", "2026-12-22")))

    noscript_items = []
    for ind in industries:
        if ind["status"] == "active":
            noscript_items.append(
                f'          <li><strong>Active:</strong> <a href="/knowledge/{esc(ind["slug"])}/">{esc(ind["title_en"])}</a> &mdash; {esc(ind["tagline_en"])}</li>'
            )
        else:
            noscript_items.append(
                f'          <li><strong>Planned:</strong> {esc(ind["title_en"])} &mdash; {esc(ind["jurisdiction_en"])}</li>'
            )

    return f"""{head}
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

{header}

{kb_bar}

  <main id="main-content" class="container main-content" tabindex="-1" data-kb-mode="hub">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/" data-i18n="bc_home">EyeEh</a></li>
        <li><a href="/knowledge/" aria-current="page" data-i18n="bc_knowledge">Knowledgebase</a></li>
      </ol>
    </nav>

    <section class="kb-hero" aria-labelledby="page-title">
      <h1 id="page-title" class="page-heading" data-i18n="hub_title">Regulated-Industry IT Knowledgebase</h1>
      <p class="sector-tagline" data-i18n="hub_tagline">Practical, plain-English IT accountability playbooks, interactive self-assessments, vendor contract checklists, breach response sheets, and Canadian policy/funding trackers built on one reusable framework.</p>
      <p class="kb-disclaimer-banner" data-i18n="kb_disclaimer">{esc(kb_cfg["disclaimer_en"])}</p>
    </section>

    <section id="kb-filter-bar" class="kb-filter-bar" aria-label="Filter industry knowledgebases">
      <div class="segmented" role="group" aria-label="Status filter">
        <button type="button" class="view-btn kb-status-btn" data-kb-filter="all" aria-pressed="true" data-i18n="filter_all">All</button>
        <button type="button" class="view-btn kb-status-btn" data-kb-filter="active" aria-pressed="false" data-i18n="filter_active">Published</button>
        <button type="button" class="view-btn kb-status-btn" data-kb-filter="planned" aria-pressed="false" data-i18n="filter_planned">Planned</button>
      </div>
      <div class="kb-search-wrap">
        <label for="kb-hub-search" class="visually-hidden" data-i18n="search_label">Search industries or frameworks</label>
        <input id="kb-hub-search" type="search" placeholder="Search industry or framework (PHIPA, OSFI, Law 25...)" autocomplete="off">
      </div>
    </section>

    <section id="kb-industries-section" aria-labelledby="kb-industries-heading">
      <h2 id="kb-industries-heading" data-i18n="hub_industries_heading">Industry Playbooks &amp; Roadmap</h2>
      <div id="kb-industries-grid" class="kb-grid"></div>
    </section>

    <section id="kb-blueprint-section" class="kb-blueprint-section" aria-labelledby="kb-blueprint-heading">
      <h2 id="kb-blueprint-heading" data-i18n="hub_blueprint_heading">Reusable 10-Module Regulated-Industry Blueprint</h2>
      <p class="section-note" data-i18n="hub_blueprint_note">Every regulated-industry playbook added to EyeEh follows the same pure-static, zero-XSS, JSON-driven schema so future verticals launch without changing Worker or R2 infrastructure.</p>
      <div id="kb-blueprint-grid" class="kb-blueprint-grid"></div>
    </section>

    <noscript>
      <div class="card noscript-card">
        <h2>Regulated-Industry Knowledgebase / <span lang="fr">Base de connaissances sectorielle</span></h2>
        <ul>
{chr(10).join(noscript_items)}
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

{footer}
</body>
</html>
"""


def render_guide_page(kb_cfg: dict, entry: dict, bundle: dict) -> str:
    industries = kb_cfg["industries"]
    slug = entry["slug"]
    code = entry["code"]
    sector_url = entry.get("sector_url") or f"/sectors/{entry['sector_slug']}/"
    data_file = entry["data_file"]
    labels = resolve_guide_labels(entry, bundle)
    bc_label = labels["breadcrumb"]
    title_en = bundle.get("title_en") or entry["title_en"]
    subtitle_en = bundle.get("subtitle_en") or entry["tagline_en"]
    page_title = f"EyeEh — {title_en}"
    description = subtitle_en if slug != "medical-it" else (
        "Ontario clinic IT & PHIPA (O. Reg. 329/04) playbook: 8 plain-English modules, "
        "5-minute self-assessment, IT provider sign-off sheet, first-hour breach playbook, "
        "governance templates, legal footnotes, and Canadian AI healthcare funding tracker."
    )
    funding = bundle.get("funding", {})
    fsum = funding.get("summary", {})
    as_of = str(funding.get("as_of", bundle.get("updated_at", "")))
    is_programs_mode = (
        funding.get("mode") == "programs"
        or not isinstance(funding.get("awards"), list)
        or len(funding.get("awards", [])) == 0
    )

    head = render_head(
        title=page_title,
        description=description,
        canonical_url=f"https://eyeeh.ca/knowledge/{slug}/",
    )
    header = render_header()
    kb_bar = render_kb_bar(industries, slug)
    footer = render_footer(str(bundle.get("updated_at", kb_cfg.get("updated_at", "2026-12-22"))))

    noscript_modules = "\n".join(
        f'          <li><strong>{esc(m["number"])}. {esc(m["title"])}</strong> ({esc(m["authority"])}): {esc(m["summary"])}</li>'
        for m in bundle["core_modules"]
    )
    noscript_sources = "\n".join(
        f'          <li><a href="{esc(s["url"])}" rel="noopener noreferrer">{esc(s["title"])}</a> &mdash; {esc(s["authority"])}</li>'
        for s in bundle["sources"]
    )
    if is_programs_mode:
        prog_count = fsum.get("programs_total", len(funding.get("programs", [])))
        pol_count = fsum.get("policies_count", len(funding.get("policies", [])))
        opp_count = fsum.get("opportunities_count", len(funding.get("opportunities", [])))
        noscript_funding_html = (
            f'        <h3>{esc(labels["funding_heading"])} (as of {esc(as_of)})</h3>\n'
            f'        <p>{esc(prog_count)} support program(s), {esc(pol_count)} policy commitment(s), and '
            f'{esc(opp_count)} monitored pathway(s). Verify eligibility and deadlines directly at official agency portals.</p>'
        )
    else:
        noscript_funding_html = (
            f'        <h3>{esc(labels["funding_heading"])} (as of {esc(as_of)})</h3>\n'
            f'        <p>{esc(fsum["verified_awards"])} verified awards totaling ${fsum["verified_cad_total"]:,} CAD '
            f'across {esc(fsum["unique_verified_recipients"])} unique recipients '
            f'({esc(fsum["unresolved_records"])} unresolved, {esc(fsum["excluded_records"])} excluded).</p>'
        )

    noscript_heading = (
        "Medical IT, PHIPA &amp; Clinical AI Summary"
        if slug == "medical-it"
        else f"{esc(title_en)} Summary"
    )
    tablist_aria = f"{title_en} sections"
    live_btn_attrs = (
        f'class="btn btn-small btn-secondary" href="{esc(sector_url)}" '
        f'data-label-en="{esc(labels["live_sector_en"])}" '
        f'data-label-fr="{esc(labels["live_sector_fr"])}"'
    )
    if slug == "medical-it":
        live_btn_attrs = f'class="btn btn-small btn-secondary" href="{esc(sector_url)}" data-i18n="btn_live_sector"'

    return f"""{head}
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

{header}

{kb_bar}

  <main id="main-content" class="container main-content" tabindex="-1" data-kb-mode="guide" data-kb-slug="{esc(slug)}" data-kb-title="{esc(bc_label)}" data-kb-data="/assets/data/{esc(data_file)}">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/" data-i18n="bc_home">EyeEh</a></li>
        <li><a href="/knowledge/" data-i18n="bc_knowledge">Knowledgebase</a></li>
        <li><a id="bc-kb-current" href="/knowledge/{esc(slug)}/" aria-current="page">{esc(bc_label)}</a></li>
      </ol>
    </nav>

    <section class="kb-hero" aria-labelledby="page-title">
      <div class="kb-hero-top">
        <div class="sector-hero-title-row">
          <span class="sector-code" aria-hidden="true">{esc(code)}</span>
          <h1 id="page-title" class="page-heading">{esc(title_en)}</h1>
        </div>
        <div class="kb-hero-actions">
          <a id="kb-live-sector-btn" {live_btn_attrs}>{esc(labels["live_sector_en"])}</a>
          <button type="button" id="kb-print-btn" class="btn btn-small btn-primary" data-i18n="btn_print">Print / Save PDF</button>
        </div>
      </div>
      <p class="sector-tagline">{esc(subtitle_en)}</p>
      <p class="kb-edition-meta">{esc(bundle["edition_label"])} &middot; <span data-i18n="kb_meta_local">Browser-local interactive tools (zero uploads)</span></p>
      <p class="kb-disclaimer-banner" data-i18n="kb_disclaimer">{esc(kb_cfg["disclaimer_en"])}</p>
    </section>

    <div class="kb-tabs-wrap">
      <div id="kb-tablist" class="kb-tablist" role="tablist" aria-label="{esc(tablist_aria)}">
        <button type="button" role="tab" id="tab-overview" class="kb-tab" aria-selected="true" aria-controls="panel-overview" data-tab="overview">{esc(labels["tab_overview"])}</button>
        <button type="button" role="tab" id="tab-assessment" class="kb-tab" aria-selected="false" aria-controls="panel-assessment" data-tab="assessment" tabindex="-1">{esc(labels["tab_assessment"])}</button>
        <button type="button" role="tab" id="tab-vendor" class="kb-tab" aria-selected="false" aria-controls="panel-vendor" data-tab="vendor" tabindex="-1">{esc(labels["tab_vendor"])}</button>
        <button type="button" role="tab" id="tab-breach" class="kb-tab" aria-selected="false" aria-controls="panel-breach" data-tab="breach" tabindex="-1">{esc(labels["tab_breach"])}</button>
        <button type="button" role="tab" id="tab-funding" class="kb-tab" aria-selected="false" aria-controls="panel-funding" data-tab="funding" tabindex="-1">{esc(labels["tab_funding"])}</button>
        <button type="button" role="tab" id="tab-legal" class="kb-tab" aria-selected="false" aria-controls="panel-legal" data-tab="legal" tabindex="-1">{esc(labels["tab_legal"])}</button>
      </div>
    </div>

    <div id="kb-error" class="banner banner-stale" role="alert" hidden>
      <p class="banner-title">Unable to load knowledgebase dataset. Refresh the page or read the static summary below.</p>
    </div>

    <section id="panel-overview" class="kb-panel" role="tabpanel" aria-labelledby="tab-overview" data-panel="overview"></section>
    <section id="panel-assessment" class="kb-panel" role="tabpanel" aria-labelledby="tab-assessment" data-panel="assessment" hidden></section>
    <section id="panel-vendor" class="kb-panel" role="tabpanel" aria-labelledby="tab-vendor" data-panel="vendor" hidden></section>
    <section id="panel-breach" class="kb-panel" role="tabpanel" aria-labelledby="tab-breach" data-panel="breach" hidden></section>
    <section id="panel-funding" class="kb-panel" role="tabpanel" aria-labelledby="tab-funding" data-panel="funding" hidden></section>
    <section id="panel-legal" class="kb-panel" role="tabpanel" aria-labelledby="tab-legal" data-panel="legal" hidden></section>

    <section id="kb-attribution" class="kb-attribution" aria-labelledby="kb-attribution-heading">
      <h2 id="kb-attribution-heading">Sources &amp; Attribution</h2>
      <ul id="kb-attribution-list">
        {"".join(f"<li>{esc(n)}</li>" for n in bundle["attribution_notes"])}
      </ul>
    </section>

    <noscript>
      <div class="card noscript-card">
        <h2>{noscript_heading}</h2>
        <p>{esc(bundle["executive_brief"]["lead"])}</p>
        <h3>{esc(labels["modules_heading"])}</h3>
        <ul>
{noscript_modules}
        </ul>
{noscript_funding_html}
        <h3>Authoritative Sources</h3>
        <ul>
{noscript_sources}
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

{footer}
</body>
</html>
"""


def render_registries_page(kb_cfg: dict, bundle: dict) -> str:
    industries = kb_cfg["industries"]
    head = render_head(
        title="EyeEh — Canadian Business Registries & Approved Operators Directory",
        description=(
            "Official federal and 13 provincial/territorial corporate registries, 32 sector licensing registers "
            "across all 10 EyeEh sectors, curated approved-operator snapshots, and vendor due-diligence checklist."
        ),
        canonical_url="https://eyeeh.ca/knowledge/registries/",
    )
    header = render_header()
    kb_bar = render_kb_bar(industries, "registries")
    footer = render_footer(str(bundle.get("updated_at", kb_cfg.get("updated_at", "2026-12-23"))))

    noscript_corp = "\n".join(
        f'          <li><a href="{esc(r["url"])}" rel="noopener noreferrer">{esc(r["registry_name"])}</a> ({esc(r["jurisdiction_name"])}) &mdash; {esc(r["authority"])}</li>'
        for r in bundle["corporate_registries"]
    )
    noscript_sectors = "\n".join(
        f'          <li><a href="{esc(r["url"])}" rel="noopener noreferrer">{esc(r["register_name"])}</a> ({esc(r["sector_slug"])}, {esc(r["jurisdiction"])}) &mdash; {esc(r["regulator"])}</li>'
        for r in bundle["sector_registers"]
    )

    return f"""{head}
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

{header}

{kb_bar}

  <main id="main-content" class="container main-content" tabindex="-1" data-kb-mode="registries" data-kb-slug="registries" data-kb-title="Business Registries" data-kb-data="/assets/data/kb-registries.json">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/" data-i18n="bc_home">EyeEh</a></li>
        <li><a href="/knowledge/" data-i18n="bc_knowledge">Knowledgebase</a></li>
        <li><a id="bc-kb-current" href="/knowledge/registries/" aria-current="page">Registries &amp; Approved Operators</a></li>
      </ol>
    </nav>

    <section class="kb-hero" aria-labelledby="page-title">
      <div class="kb-hero-top">
        <div class="sector-hero-title-row">
          <span class="sector-code" aria-hidden="true">RG</span>
          <h1 id="page-title" class="page-heading">{esc(bundle["title_en"])}</h1>
        </div>
        <div class="kb-hero-actions">
          <a class="btn btn-small btn-secondary" href="/knowledge/funding/">Public Funding Explorer &rarr;</a>
          <a class="btn btn-small btn-secondary" href="/breaches/report/">Report a Breach</a>
          <button type="button" id="kb-print-btn" class="btn btn-small btn-primary" data-i18n="btn_print">Print / Save PDF</button>
        </div>
      </div>
      <p class="sector-tagline">{esc(bundle["subtitle_en"])}</p>
      <p class="kb-edition-meta">{esc(bundle["edition_label"])} &middot; <span data-i18n="kb_meta_local">Browser-local interactive tools (zero uploads)</span></p>
      <p class="kb-disclaimer-banner" data-i18n="kb_disclaimer">{esc(kb_cfg["disclaimer_en"])}</p>
    </section>

    <div class="kb-tabs-wrap">
      <div id="kb-tablist" class="kb-tablist" role="tablist" aria-label="Canadian registries directory sections">
        <button type="button" role="tab" id="tab-overview" class="kb-tab" aria-selected="true" aria-controls="panel-overview" data-tab="overview">Corporate Registries (CA + 13)</button>
        <button type="button" role="tab" id="tab-sectors" class="kb-tab" aria-selected="false" aria-controls="panel-sectors" data-tab="sectors" tabindex="-1">Sector Licensing Registers</button>
        <button type="button" role="tab" id="tab-operators" class="kb-tab" aria-selected="false" aria-controls="panel-operators" data-tab="operators" tabindex="-1">Approved Operators Snapshot</button>
        <button type="button" role="tab" id="tab-checklist" class="kb-tab" aria-selected="false" aria-controls="panel-checklist" data-tab="checklist" tabindex="-1">Verification Checklist</button>
      </div>
    </div>

    <div id="kb-error" class="banner banner-stale" role="alert" hidden>
      <p class="banner-title">Unable to load registries dataset. Refresh the page or read the static summary below.</p>
    </div>

    <section id="panel-overview" class="kb-panel" role="tabpanel" aria-labelledby="tab-overview" data-panel="overview"></section>
    <section id="panel-sectors" class="kb-panel" role="tabpanel" aria-labelledby="tab-sectors" data-panel="sectors" hidden></section>
    <section id="panel-operators" class="kb-panel" role="tabpanel" aria-labelledby="tab-operators" data-panel="operators" hidden></section>
    <section id="panel-checklist" class="kb-panel" role="tabpanel" aria-labelledby="tab-checklist" data-panel="checklist" hidden></section>

    <section id="kb-attribution" class="kb-attribution" aria-labelledby="kb-attribution-heading">
      <h2 id="kb-attribution-heading">Sources &amp; Attribution</h2>
      <ul id="kb-attribution-list">
        {"".join(f"<li>{esc(n)}</li>" for n in bundle["attribution_notes"])}
      </ul>
    </section>

    <noscript>
      <div class="card noscript-card">
        <h2>Canadian Business Registries &amp; Approved Operators</h2>
        <p>{esc(bundle["executive_brief"]["lead"])}</p>
        <h3>Federal &amp; Provincial/Territorial Corporate Registries</h3>
        <ul>
{noscript_corp}
        </ul>
        <h3>Sector Licensing Registers (10 Sectors)</h3>
        <ul>
{noscript_sectors}
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

{footer}
</body>
</html>
"""


def render_funding_page(kb_cfg: dict, bundle: dict) -> str:
    industries = kb_cfg["industries"]
    head = render_head(
        title="EyeEh — Federal & Provincial Public Funding Explorer (Canada)",
        description=(
            "Searchable directory of Canadian federal funding programs, 7 regional development agencies, "
            "global innovation clusters, 30 provincial/territorial programs across all 13 jurisdictions, "
            "and a 14-row R&D tax-credit comparison matrix."
        ),
        canonical_url="https://eyeeh.ca/knowledge/funding/",
    )
    header = render_header()
    kb_bar = render_kb_bar(industries, "funding")
    footer = render_footer(str(bundle.get("updated_at", kb_cfg.get("updated_at", "2026-12-23"))))

    noscript_progs = "\n".join(
        f'          <li><strong>[{esc(p["level"].upper())}]</strong> <a href="{esc(p["url"])}" rel="noopener noreferrer">{esc(p["name"])}</a> ({esc(p["agency"])}) &mdash; {esc(p["funding_range"])}</li>'
        for p in bundle["programs"]
    )
    noscript_tax = "\n".join(
        f'          <li><strong>{esc(t["jurisdiction"])}:</strong> <a href="{esc(t["url"])}" rel="noopener noreferrer">{esc(t["program"])}</a> &mdash; {esc(t["rate"])} ({esc(t["refundable"])})</li>'
        for t in bundle["tax_credits_comparison"]
    )

    return f"""{head}
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

{header}

{kb_bar}

  <main id="main-content" class="container main-content" tabindex="-1" data-kb-mode="funding" data-kb-slug="funding" data-kb-title="Public Funding Explorer" data-kb-data="/assets/data/kb-funding.json">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/" data-i18n="bc_home">EyeEh</a></li>
        <li><a href="/knowledge/" data-i18n="bc_knowledge">Knowledgebase</a></li>
        <li><a id="bc-kb-current" href="/knowledge/funding/" aria-current="page">Public Funding Explorer</a></li>
      </ol>
    </nav>

    <section class="kb-hero" aria-labelledby="page-title">
      <div class="kb-hero-top">
        <div class="sector-hero-title-row">
          <span class="sector-code" aria-hidden="true">FN</span>
          <h1 id="page-title" class="page-heading">{esc(bundle["title_en"])}</h1>
        </div>
        <div class="kb-hero-actions">
          <a class="btn btn-small btn-secondary" href="/knowledge/registries/">Registries Directory &rarr;</a>
          <a class="btn btn-small btn-secondary" href="/knowledge/medical-it/#tab=funding">AI Health Awards ($307.9M)</a>
          <button type="button" id="kb-print-btn" class="btn btn-small btn-primary" data-i18n="btn_print">Print / Save PDF</button>
        </div>
      </div>
      <p class="sector-tagline">{esc(bundle["subtitle_en"])}</p>
      <p class="kb-edition-meta">{esc(bundle["edition_label"])} &middot; <span data-i18n="kb_meta_local">Browser-local interactive tools (zero uploads)</span></p>
      <p class="kb-disclaimer-banner" data-i18n="kb_disclaimer">{esc(kb_cfg["disclaimer_en"])}</p>
    </section>

    <div class="kb-tabs-wrap">
      <div id="kb-tablist" class="kb-tablist" role="tablist" aria-label="Canadian public funding explorer sections">
        <button type="button" role="tab" id="tab-programs" class="kb-tab" aria-selected="true" aria-controls="panel-programs" data-tab="programs">Programs Explorer (CA + 13)</button>
        <button type="button" role="tab" id="tab-tax" class="kb-tab" aria-selected="false" aria-controls="panel-tax" data-tab="tax" tabindex="-1">R&amp;D Tax Credits Matrix</button>
        <button type="button" role="tab" id="tab-readiness" class="kb-tab" aria-selected="false" aria-controls="panel-readiness" data-tab="readiness" tabindex="-1">Stacking &amp; Readiness</button>
      </div>
    </div>

    <div id="kb-error" class="banner banner-stale" role="alert" hidden>
      <p class="banner-title">Unable to load public funding dataset. Refresh the page or read the static summary below.</p>
    </div>

    <section id="panel-programs" class="kb-panel" role="tabpanel" aria-labelledby="tab-programs" data-panel="programs"></section>
    <section id="panel-tax" class="kb-panel" role="tabpanel" aria-labelledby="tab-tax" data-panel="tax" hidden></section>
    <section id="panel-readiness" class="kb-panel" role="tabpanel" aria-labelledby="tab-readiness" data-panel="readiness" hidden></section>

    <section id="kb-attribution" class="kb-attribution" aria-labelledby="kb-attribution-heading">
      <h2 id="kb-attribution-heading">Sources &amp; Attribution</h2>
      <ul id="kb-attribution-list">
        {"".join(f"<li>{esc(n)}</li>" for n in bundle["attribution_notes"])}
      </ul>
    </section>

    <noscript>
      <div class="card noscript-card">
        <h2>Federal &amp; Provincial Public Funding Explorer</h2>
        <p>{esc(bundle["executive_brief"]["lead"])}</p>
        <h3>Programs (Federal + 13 Provinces &amp; Territories)</h3>
        <ul>
{noscript_progs}
        </ul>
        <h3>R&amp;D Tax Credits Comparison (14 Jurisdictions)</h3>
        <ul>
{noscript_tax}
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

{footer}
</body>
</html>
"""


def build_outputs(repo_root: Path) -> dict[Path, bytes]:
    cfg_path = repo_root / "config" / "knowledgebase.json"
    kb_cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    bundles = validate_configs(kb_cfg, repo_root)
    entries_by_slug = {e["slug"]: e for e in kb_cfg["industries"]}

    outputs: dict[Path, bytes] = {}
    outputs[repo_root / "site" / "assets" / "data" / "knowledgebase.json"] = cfg_path.read_bytes().replace(b"\r\n", b"\n")
    outputs[repo_root / "site" / "knowledge" / "index.html"] = render_hub_page(kb_cfg).encode("utf-8")

    for slug, bundle in bundles.items():
        entry = entries_by_slug[slug]
        src_bundle = repo_root / "config" / "knowledgebase" / f"{slug}.json"
        outputs[repo_root / "site" / "assets" / "data" / entry["data_file"]] = src_bundle.read_bytes().replace(b"\r\n", b"\n")
        if slug == "registries":
            page_html = render_registries_page(kb_cfg, bundle)
        elif slug == "funding":
            page_html = render_funding_page(kb_cfg, bundle)
        else:
            page_html = render_guide_page(kb_cfg, entry, bundle)
        outputs[repo_root / "site" / "knowledge" / slug / "index.html"] = page_html.encode("utf-8")

    return outputs


def main() -> int:
    parser = argparse.ArgumentParser(description="Build or check EyeEh regulated-industry knowledgebase pages.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if generated files or mirrors drift.")
    parser.add_argument("--repo-root", type=Path, default=REPO_ROOT, help="Repository root path.")
    args = parser.parse_args()

    repo_root = args.repo_root.resolve()
    outputs = build_outputs(repo_root)

    if args.check:
        drifted = []
        for path, content in sorted(outputs.items()):
            if not path.is_file() or path.read_bytes() != content:
                drifted.append(path.relative_to(repo_root).as_posix())
        if drifted:
            print("DRIFT detected in knowledgebase outputs:", ", ".join(drifted), file=sys.stderr)
            return 1
        print(f"OK: {len(outputs)} knowledgebase file(s) in sync.")
        return 0

    for path, content in sorted(outputs.items()):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    print(f"Generated {len(outputs)} knowledgebase file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
