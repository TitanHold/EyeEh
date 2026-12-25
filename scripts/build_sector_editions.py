#!/usr/bin/env python3
"""Zero-dependency deterministic static generator for EyeEh Sector Editions.

Reads config/sectors.json, config/regions-ca.json, and config/services.json
to generate pure-static HTML pages under site/sectors/:
  - site/sectors/index.html (Sector Hub)
  - site/sectors/custom/index.html (Custom Edition shell, robots noindex)
  - site/sectors/<slug>/index.html (all 10 canonical Canadian sectors)

Supports --check mode (exits non-zero if any generated HTML or the
site/assets/data/sectors.json & regions-ca.json mirrors drift from config/).
"""

from __future__ import annotations

import argparse
import html
import json
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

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

CANONICAL_REGION_CODES = (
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

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,47}$")
CODE_RE = re.compile(r"^[A-Z]{2}$")
FORBIDDEN_TITLE_RE = re.compile(
    r"\b" + "eng" + r"ineer\w*|ing[e\u00e9]nieur|ing[e\u00e9]nierie",
    re.IGNORECASE,
)
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)

EYEEH_CSS_HREF = "/assets/css/eyeeh.css?v=14"
EDITIONS_CSS_HREF = "/assets/css/editions.css?v=3"
SECTOR_JS_SRC = "/assets/js/sector.js?v=2"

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


def validate_configs(
    sectors_cfg: dict,
    regions_cfg: dict,
    services_cfg: dict,
) -> list[dict]:
    if sectors_cfg.get("schema_version") != 1:
        raise ValueError("config/sectors.json must have schema_version == 1")
    if regions_cfg.get("schema_version") != 1:
        raise ValueError("config/regions-ca.json must have schema_version == 1")

    service_slugs = {
        svc["slug"]
        for svc in services_cfg.get("services", [])
        if isinstance(svc, dict) and isinstance(svc.get("slug"), str)
    }

    regions = regions_cfg.get("regions")
    if not isinstance(regions, list) or len(regions) != 13:
        raise ValueError("config/regions-ca.json must define all 13 provinces and territories")
    region_codes = {r.get("code") for r in regions if isinstance(r, dict)}
    if region_codes != set(CANONICAL_REGION_CODES):
        raise ValueError(f"config/regions-ca.json codes mismatch: {sorted(region_codes)}")

    sectors = sectors_cfg.get("sectors")
    if not isinstance(sectors, list) or len(sectors) != len(CANONICAL_SECTOR_SLUGS):
        raise ValueError(
            f"config/sectors.json must define {len(CANONICAL_SECTOR_SLUGS)} canonical sectors"
        )

    seen_slugs: set[str] = set()
    seen_codes: set[str] = set()
    for sec in sectors:
        slug = sec.get("slug", "")
        code = sec.get("code", "")
        if not SLUG_RE.match(slug) or slug in seen_slugs:
            raise ValueError(f"Invalid or duplicate sector slug: {slug!r}")
        if not CODE_RE.match(code) or code in seen_codes:
            raise ValueError(f"Invalid or duplicate sector monogram code: {code!r}")
        seen_slugs.add(slug)
        seen_codes.add(code)

        for req_field in (
            "name_en",
            "name_fr",
            "tagline_en",
            "tagline_fr",
            "description_en",
            "description_fr",
        ):
            val = sec.get(req_field)
            if not isinstance(val, str) or not val.strip():
                raise ValueError(f"Missing bilingual field {req_field!r} on sector {slug!r}")

        tiers = sec.get("service_tiers", {})
        for tier_name in ("critical", "high", "supporting"):
            t_list = tiers.get(tier_name)
            if not isinstance(t_list, list):
                raise ValueError(f"Sector {slug!r} missing tier list {tier_name!r}")
            for svc_slug in t_list:
                if svc_slug not in service_slugs:
                    raise ValueError(
                        f"Sector {slug!r} tier {tier_name!r} references unknown service {svc_slug!r}"
                    )

    if seen_slugs != set(CANONICAL_SECTOR_SLUGS):
        raise ValueError(
            f"config/sectors.json slugs must match canonical set: {sorted(CANONICAL_SECTOR_SLUGS)}"
        )

    return sorted(sectors, key=lambda s: (int(s.get("order", 99)), str(s["slug"])))


def render_primary_nav(active_mode: str) -> str:
    """Render exact 5-item native popover nav matching site/index.html."""
    sectors_attr = ""
    builder_attr = ""
    if active_mode == "hub":
        sectors_attr = ' aria-current="page"'
    elif active_mode == "edition":
        sectors_attr = ' aria-current="true"'
    elif active_mode == "custom":
        builder_attr = ' aria-current="true"'

    return f"""      <nav id="primary-nav" class="site-nav" aria-label="Primary" data-i18n-aria="nav_primary">
        <button type="button" id="nav-menu-btn" class="nav-menu-btn" popovertarget="nav-menu" aria-controls="nav-menu">
          <span id="nav-menu-label" data-i18n="nav_menu">Menu</span>
        </button>
        <ul id="nav-menu" class="nav-list" popover="auto">
          <li><a id="nav-status" href="/" class="nav-link" data-i18n="nav_status">Status</a></li>
          <li><a id="nav-sectors" href="/sectors/" class="nav-link" data-i18n="nav_sectors"{sectors_attr}>Sectors</a></li>
          <li><a id="nav-network" href="/network/" class="nav-link" data-i18n="nav_network">Network (CA)</a></li>
          <li><a id="nav-breaches" href="/breaches/" class="nav-link" data-i18n="nav_breaches">Breaches</a></li>
          <li><a id="nav-knowledge" href="/knowledge/" class="nav-link" data-i18n="nav_knowledge">Knowledge</a></li>
          <li><a id="nav-intelligence" href="/intelligence/" class="nav-link" data-i18n="nav_intelligence">Intelligence</a></li>
          <li><a id="nav-builder" href="/builder/" class="nav-link" data-i18n="nav_builder"{builder_attr}>Custom Builder</a></li>
        </ul>
      </nav>"""


def render_header(active_mode: str) -> str:
    nav_html = render_primary_nav(active_mode)
    return f"""  <header class="site-header">
    <div class="container header-inner">
      <div class="brand">
        <a class="brand-link" href="/">
{BRAND_SVG}
          <span class="brand-wordmark">Eye<span class="brand-wordmark-eh">Eh</span></span>
        </a>
        <p id="site-tagline" class="tagline" data-i18n="tagline">Canadian Sector Editions</p>
      </div>

{nav_html}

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


def render_edition_bar(sectors: list[dict], active_slug: str | None) -> str:
    items = [
        '          <li><a class="edition-chip" href="/" data-i18n="edition_all_canada">All Canada</a></li>'
    ]
    for sec in sectors:
        slug = sec["slug"]
        code = esc(sec["code"])
        name = esc(sec["name_en"])
        curr = ' aria-current="page"' if slug == active_slug else ""
        items.append(
            f'          <li><a class="edition-chip" href="/sectors/{slug}/" data-sector="{slug}"{curr}>'
            f'<span class="edition-chip-code" aria-hidden="true">{code}</span>'
            f'<span class="edition-chip-name">{name}</span>'
            f'<span class="edition-chip-state" data-band="unknown"><span aria-hidden="true">?</span>'
            f'<span class="visually-hidden">: status pending</span></span></a></li>'
        )
    if active_slug == "custom":
        items.append(
            '          <li><a class="edition-chip" href="/sectors/custom/" aria-current="page" data-i18n="bc_custom">Custom Edition</a></li>'
        )
    items.append(
        '          <li><a class="edition-chip edition-chip--custom" href="/builder/" data-i18n="edition_custom_cta">+ Custom</a></li>'
    )
    items_joined = "\n".join(items)
    return f"""  <nav id="edition-bar" class="edition-bar" aria-label="Sector editions" data-i18n-aria="edition_bar_label">
    <div class="container edition-bar-inner">
      <ul class="edition-bar-list" role="list">
{items_joined}
      </ul>
    </div>
  </nav>"""


def render_head(
    *,
    title: str,
    description: str,
    canonical_url: str | None,
    noindex: bool = False,
) -> str:
    robots_line = '  <meta name="robots" content="noindex">\n' if noindex else ""
    canonical_line = f'  <link rel="canonical" href="{esc(canonical_url)}">\n' if canonical_url else ""
    og_url_line = f'  <meta property="og:url" content="{esc(canonical_url)}">\n' if canonical_url else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
{robots_line}  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
{canonical_line}  <meta property="og:site_name" content="EyeEh">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  <meta property="og:type" content="website">
{og_url_line}  <meta property="og:locale" content="en_CA">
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
  <script src="{SECTOR_JS_SRC}" defer></script>
</head>"""


def render_footer() -> str:
    return """  <footer class="site-footer">
    <div class="container footer-inner">
      <div class="footer-meta">
        <p><strong data-i18n="footer_last_update">Last updated:</strong> <time id="last-updated">&mdash;</time></p>
        <div class="footer-poll-row">
          <p id="poll-status" class="footer-note" data-i18n="footer_poll_active">Auto-refresh every 2m (pauses when tab is hidden).</p>
          <button type="button" id="pause-poll-btn" class="btn btn-small btn-secondary" aria-pressed="false" data-i18n="btn_pause_poll">Pause auto-refresh</button>
        </div>
      </div>
      <div class="footer-disclosures">
        <p id="footer-non-affiliation">
          <strong>Non-affiliation:</strong> EyeEh is an independent status aggregator operated by TitanHold and is not affiliated with, endorsed by, or sponsored by any monitored vendor or regulator. Trademarks belong to their respective owners.
        </p>
        <p id="footer-sector-note" data-i18n="callout_disclaimer">
          Informational context only &mdash; not legal advice. EyeEh does not assess your organization's compliance and is not affiliated with any monitored vendor or regulator.
        </p>
        <p id="footer-privacy">
          <strong>Privacy:</strong> This dashboard uses cookieless Cloudflare Web Analytics. No tracking cookies or personal data are collected.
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


def render_noscript_data_links() -> str:
    return """            <li><a href="https://data.eyeeh.ca/v1/status.json">Status JSON (/v1/status.json)</a></li>
            <li><a href="https://data.eyeeh.ca/v1/incidents.json">Incidents JSON (/v1/incidents.json)</a></li>
            <li><a href="https://data.eyeeh.ca/v1/network-ca.json">Canadian Network &amp; BGP Health JSON (/v1/network-ca.json)</a></li>
            <li><a href="https://data.eyeeh.ca/v1/breaches.json">Canadian Breaches JSON (/v1/breaches.json)</a></li>
            <li><a href="https://data.eyeeh.ca/rss.xml">Service Status RSS 2.0 (/rss.xml)</a></li>
            <li><a href="https://data.eyeeh.ca/feed.xml">Atom Feed (/feed.xml)</a></li>
            <li><a href="https://data.eyeeh.ca/network.xml">Network Health RSS 2.0 (/network.xml)</a></li>
            <li><a href="https://data.eyeeh.ca/breaches.xml">Breaches RSS 2.0 (/breaches.xml)</a></li>"""


def render_hub_page(sectors: list[dict]) -> str:
    head = render_head(
        title="EyeEh — Canadian Industry Sector Editions",
        description="Live Canadian service status projections across 10 economic sectors with weighted readiness scores, 13-region provincial telemetry, and regulatory context.",
        canonical_url="https://eyeeh.ca/sectors/",
        noindex=False,
    )
    header = render_header("hub")
    edition_bar = render_edition_bar(sectors, None)
    footer = render_footer()

    noscript_sector_links = "\n".join(
        f'            <li><a href="/sectors/{sec["slug"]}/">{esc(sec["name_en"])} / <span lang="fr">{esc(sec["name_fr"])}</span></a></li>'
        for sec in sectors
    )

    return f"""{head}
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

{header}

{edition_bar}

  <main id="main-content" class="container main-content" tabindex="-1" data-sector-hub="true">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/" data-i18n="bc_home">EyeEh</a></li>
        <li><a href="/sectors/" aria-current="page" data-i18n="bc_sectors">Sectors</a></li>
      </ol>
    </nav>

    <section class="hub-hero" aria-labelledby="page-title">
      <h1 id="page-title" class="page-heading" data-i18n="hub_heading">Canadian Industry Sector Editions</h1>
      <p class="hub-intro" data-i18n="hub_intro">Live service-health projections tailored to 10 Canadian economic sectors with weighted readiness scores, provincial &amp; territorial telemetry across all 13 jurisdictions, and Canadian regulatory context.</p>
    </section>

    <div id="stale-banner" class="banner banner-stale" role="status" hidden>
      <p id="stale-banner-text" class="banner-title" data-i18n="stale_banner">Live status snapshot is unavailable or older than 15 minutes. Verify directly with official vendor status portals.</p>
    </div>

    <section class="sector-hub-controls" aria-label="Filter sector editions">
      <div class="field">
        <label for="hub-province-filter" data-i18n="hub_filter_province">Province / Territory</label>
        <select id="hub-province-filter">
          <option value="all">All Canada (10 provinces + 3 territories)</option>
        </select>
      </div>

      <div class="field">
        <label for="hub-regime-filter" data-i18n="hub_filter_regime">Regulatory Framework</label>
        <select id="hub-regime-filter">
          <option value="all">All frameworks</option>
        </select>
      </div>

      <div class="field field-segmented">
        <span id="hub-scope-label" class="field-label" data-i18n="hub_filter_scope">Edition state</span>
        <div class="segmented" role="group" aria-labelledby="hub-scope-label">
          <button type="button" class="view-btn" data-hub-impact="all" aria-pressed="true" data-i18n="hub_scope_all">All 10 sectors</button>
          <button type="button" class="view-btn" data-hub-impact="impacted" aria-pressed="false" data-i18n="hub_scope_impacted">Impacted now</button>
        </div>
      </div>

      <div class="sector-hub-meta">
        <p id="hub-results-count" class="results-count" aria-live="polite">Loading Canadian sector editions&hellip;</p>
      </div>
    </section>

    <section aria-labelledby="page-title">
      <div id="sector-hub-grid" class="sector-grid"></div>
      <noscript>
        <div class="card noscript-card">
          <h2>JavaScript Disabled / <span lang="fr">JavaScript désactivé</span></h2>
          <p>Browse all 10 Canadian sector editions or read the live JSON and RSS/Atom feeds directly from <code>data.eyeeh.ca</code>.</p>
          <p lang="fr">Consultez les 10 éditions sectorielles canadiennes ou lisez directement les flux JSON et RSS/Atom depuis <code>data.eyeeh.ca</code>.</p>
          <ul>
{noscript_sector_links}
          </ul>
          <ul>
{render_noscript_data_links()}
          </ul>
        </div>
      </noscript>
    </section>

    <section id="hub-saved-section" class="builder-section-card" aria-labelledby="hub-saved-heading" hidden>
      <h2 id="hub-saved-heading" data-i18n="hub_saved_heading">Your Saved Local Editions</h2>
      <ul id="hub-saved-list" class="saved-editions-list" role="list"></ul>
    </section>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

{footer}
</body>
</html>
"""


def render_kb_cta(sector: dict | None) -> str:
    if not sector:
        return ""
    slug = esc(sector["slug"])
    kb = sector.get("knowledgebase")
    if isinstance(kb, dict) and isinstance(kb.get("url"), str) and kb["url"].startswith("/knowledge/"):
        title_en = esc(kb.get("title_en", "Industry Knowledgebase"))
        summary_en = esc(kb.get("summary_en", ""))
        cta_en = esc(kb.get("cta_en", "Open Playbook →"))
        primary_btn = f'          <a class="btn btn-small btn-primary" href="{esc(kb["url"])}">{cta_en}</a>\n'
    else:
        title_en = esc(f"{sector['name_en']} — Registries & Public Funding")
        summary_en = esc(
            "Verify registered Canadian operators and explore federal/provincial funding programs mapped to this sector."
        )
        primary_btn = ""
    return (
        '\n      <section class="sector-kb-cta" aria-labelledby="sector-kb-cta-heading">\n'
        '        <div class="sector-kb-cta-copy">\n'
        f'          <h2 id="sector-kb-cta-heading">{title_en}</h2>\n'
        f'          <p>{summary_en}</p>\n'
        '        </div>\n'
        '        <div class="kb-cta-row">\n'
        f"{primary_btn}"
        f'          <a class="btn btn-small btn-secondary" href="/knowledge/registries/#sector={slug}">Approved &amp; Registered Operators</a>\n'
        f'          <a class="btn btn-small btn-secondary" href="/knowledge/funding/#sector={slug}">Federal &amp; Provincial Funding</a>\n'
        '        </div>\n'
        '      </section>'
    )


def render_edition_page(
    sectors: list[dict],
    sector: dict | None,
    services_by_slug: dict[str, dict],
) -> str:
    is_custom = sector is None
    slug = "custom" if is_custom else sector["slug"]
    code = "CU" if is_custom else sector["code"]
    name_en = "Custom Canadian Edition" if is_custom else sector["name_en"]
    name_fr = "Édition canadienne personnalisée" if is_custom else sector["name_fr"]
    tagline_en = (
        "Custom Canadian service health view rendered locally from your share link or saved edition."
        if is_custom
        else sector["tagline_en"]
    )
    tagline_fr = (
        "Vue personnalisée de santé des services canadiens générée localement à partir de votre lien ou édition enregistrée."
        if is_custom
        else sector["tagline_fr"]
    )

    page_title = (
        "EyeEh — Custom Monitoring Edition"
        if is_custom
        else f"EyeEh — {name_en} Sector Edition"
    )
    meta_desc = (
        "Stateless custom Canadian service monitoring edition powered by EyeEh public status telemetry."
        if is_custom
        else f"{name_en}: {tagline_en} Weighted readiness score, 13-region Canadian telemetry, and regulatory context."
    )

    head = render_head(
        title=page_title,
        description=meta_desc,
        canonical_url=None if is_custom else f"https://eyeeh.ca/sectors/{slug}/",
        noindex=is_custom,
    )
    header = render_header("custom" if is_custom else "edition")
    edition_bar = render_edition_bar(sectors, slug)
    footer = render_footer()

    bc_href = "/sectors/custom/" if is_custom else f"/sectors/{slug}/"
    builder_href = "/builder/" if is_custom else f"/builder/?sector={slug}"

    noscript_services_html = ""
    if not is_custom:
        tier_items: list[str] = []
        for tier_key, tier_label in (
            ("critical", "Critical / Critique"),
            ("high", "High / Élevé"),
            ("supporting", "Supporting / Soutien"),
        ):
            for svc_slug in sector["service_tiers"].get(tier_key, []):
                svc = services_by_slug.get(svc_slug, {})
                disp = esc(svc.get("display_name", svc_slug))
                url = svc.get("official_status_url", "")
                if isinstance(url, str) and url.startswith("https://"):
                    tier_items.append(
                        f'            <li><strong>{esc(tier_label)}:</strong> <a href="{esc(url)}" rel="noopener noreferrer">{disp}</a></li>'
                    )
                else:
                    tier_items.append(
                        f"            <li><strong>{esc(tier_label)}:</strong> {disp}</li>"
                    )
        noscript_services_html = "\n          <ul>\n" + "\n".join(tier_items) + "\n          </ul>"

    return f"""{head}
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

{header}

{edition_bar}

  <main id="main-content" class="container main-content" tabindex="-1" data-sector-slug="{esc(slug)}">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/" data-i18n="bc_home">EyeEh</a></li>
        <li><a href="/sectors/" data-i18n="bc_sectors">Sectors</a></li>
        <li><a id="bc-sector" href="{esc(bc_href)}" aria-current="page">{esc(name_en)}</a></li>
      </ol>
    </nav>

    <section id="custom-empty-state" class="card ed-empty-state" hidden></section>

    <div id="edition-content">
      <section class="sector-hero" aria-labelledby="page-title">
        <div class="sector-hero-copy">
          <div class="sector-hero-title-row">
            <span id="sector-code" class="sector-code" aria-hidden="true">{esc(code)}</span>
            <h1 id="page-title" class="page-heading">{esc(name_en)}</h1>
          </div>
          <p id="sector-tagline" class="sector-tagline">{esc(tagline_en)}</p>
          <ul id="sector-regimes" class="regime-chips" role="list" aria-label="Regulatory context" data-i18n-aria="callout_regimes_heading"></ul>
        </div>

        <section id="readiness-card" class="readiness-card" aria-labelledby="readiness-heading" data-band="unknown">
          <div class="readiness-head">
            <h2 id="readiness-heading" class="readiness-title" data-i18n="readiness_heading">Sector Readiness</h2>
            <button id="readiness-why-btn" type="button" class="btn-link" popovertarget="readiness-why" data-i18n="readiness_why_btn">How is this calculated?</button>
          </div>
          <div id="readiness-why" class="ed-popover" popover="auto"></div>
          <p class="readiness-score">
            <span id="readiness-value" class="readiness-value">&mdash;</span>
            <span class="readiness-unit">/100</span>
            <span id="readiness-band" class="readiness-band" data-band="unknown"></span>
          </p>
          <meter id="readiness-meter" class="readiness-meter" min="0" max="100" low="70" high="90" optimum="100" value="0" aria-labelledby="readiness-heading"></meter>
          <p id="readiness-meta" class="readiness-meta"></p>
          <div class="readiness-actions">
            <a id="sector-wallboard-link" class="btn btn-small btn-secondary" href="/#wb" data-i18n="btn_wallboard">Wallboard</a>
            <a id="sector-kiosk-link" class="btn btn-small btn-secondary" href="/#wb" data-i18n="btn_kiosk">Kiosk</a>
            <button id="sector-embed-btn" type="button" class="btn btn-small btn-primary" data-i18n="btn_embed">Embed &amp; Export</button>
            <a id="sector-builder-link" class="btn btn-small btn-secondary" href="{esc(builder_href)}" data-i18n="btn_customize">Customize in Builder</a>
          </div>
        </section>
      </section>

      <div id="sector-banners">
        <div id="stale-banner" class="banner banner-stale" role="status" hidden>
          <p id="stale-banner-text" class="banner-title" data-i18n="stale_banner">Live status snapshot is unavailable or older than 15 minutes. Verify directly with official vendor status portals.</p>
        </div>
        <div id="coverage-banner" class="banner banner-advisory" role="status" hidden>
          <p id="coverage-banner-text" class="banner-title"></p>
        </div>
        <div id="critical-banner" class="banner banner-global" data-tone="major_outage" role="status" hidden>
          <p id="critical-banner-text" class="banner-title"></p>
        </div>
        <div id="custom-ignored-banner" class="banner banner-advisory" role="status" hidden>
          <p id="custom-ignored-banner-text" class="banner-title"></p>
        </div>
      </div>

      <aside id="sector-callout" class="ed-callout" aria-labelledby="callout-heading"></aside>
{render_kb_cta(sector)}

      <section class="kpi-section" aria-labelledby="sector-kpi-heading">
        <h2 id="sector-kpi-heading" class="visually-hidden" data-i18n="kpi_heading">Sector Status Summary</h2>
        <div id="sector-kpis" class="kpi-strip" role="group" aria-label="Sector Status Summary" data-i18n-aria="kpi_heading"></div>
      </section>

      <section id="tier-section" class="tier-section" aria-labelledby="tier-heading">
        <h2 id="tier-heading" data-i18n="tier_heading">Services by Criticality Tier</h2>
        <div id="tier-groups"></div>
      </section>

      <section id="region-section" class="region-section" aria-labelledby="region-heading">
        <div class="section-heading-row">
          <h2 id="region-heading" data-i18n="region_heading">Canadian Provinces &amp; Territories (10 + 3)</h2>
          <div class="region-controls">
            <div class="segmented" role="group" aria-label="Regional scope">
              <button type="button" class="view-btn" data-region-scope="sector" aria-pressed="true" data-i18n="region_scope_sector">Sector view</button>
              <button type="button" class="view-btn" data-region-scope="all" aria-pressed="false" data-i18n="region_scope_all">All monitored</button>
            </div>
            <div class="segmented" role="group" aria-label="Regional view">
              <button type="button" class="view-btn" data-region-view="matrix" aria-pressed="true" data-i18n="region_view_matrix">Matrix</button>
              <button type="button" class="view-btn" data-region-view="table" aria-pressed="false" data-i18n="region_view_table">Table</button>
            </div>
            <button type="button" id="region-sort-btn" class="btn btn-small btn-secondary" aria-pressed="false" data-i18n="region_sort_worst">Worst first</button>
          </div>
        </div>
        <p id="region-note" class="section-note" data-i18n="region_note">Health is derived only from monitored Canadian networks, exchanges, and cloud regions mapped to each province or territory. "No data" means not measured &mdash; never a green light.</p>
        <div id="region-matrix-wrap" class="region-matrix-wrap">
          <ul id="region-matrix" class="region-matrix" role="list"></ul>
        </div>
        <div id="region-table-wrap" class="region-table-wrap" tabindex="0" role="region" aria-labelledby="region-heading" hidden></div>
        <section id="region-detail" class="region-detail" aria-labelledby="region-detail-title" aria-live="polite" tabindex="-1" hidden></section>
      </section>

      <div class="two-col">
        <section id="sector-incidents-section" class="ed-feed-panel" aria-labelledby="sector-incidents-heading">
          <h2 id="sector-incidents-heading" data-i18n="incidents_heading">Sector-Filtered Incidents &amp; Advisories</h2>
          <div id="sector-incidents-list"></div>
        </section>

        <section id="sector-breaches-section" class="ed-feed-panel" aria-labelledby="sector-breaches-heading">
          <h2 id="sector-breaches-heading" data-i18n="breaches_heading">Sector-Relevant Canadian Breaches &amp; Alerts</h2>
          <div id="sector-breaches-list"></div>
        </section>
      </div>

      <section id="private-endpoints-section" class="private-endpoints-section" aria-labelledby="private-endpoints-heading" hidden>
        <h2 id="private-endpoints-heading" data-i18n="private_heading">Your Private Endpoints (Local Only)</h2>
        <p class="section-note" data-i18n="private_note">Stored only in this browser. EyeEh never probes custom endpoints and never includes them in shareable URLs (E6/E10).</p>
        <ul id="private-endpoints-list" class="private-endpoints-list" role="list"></ul>
      </section>
    </div>

    <noscript>
      <div class="card noscript-card">
        <h2>{esc(name_en)} / <span lang="fr">{esc(name_fr)}</span></h2>
        <p>{esc(tagline_en)} Read live public telemetry directly from <code>data.eyeeh.ca</code>:</p>
        <p lang="fr">{esc(tagline_fr)} Consultez la télémétrie publique en direct depuis <code>data.eyeeh.ca</code> :</p>{noscript_services_html}
        <ul>
{render_noscript_data_links()}
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>

    <dialog id="sector-embed-dialog" closedby="any" aria-labelledby="sector-embed-title">
      <div class="dialog-header">
        <h2 id="sector-embed-title" class="dialog-title" data-i18n="embed_dialog_title">Embed &amp; Export Sector Edition</h2>
        <form method="dialog">
          <button type="submit" value="close" class="btn btn-secondary" autofocus data-i18n="btn_close">Close</button>
        </form>
      </div>
      <div id="sector-embed-body" class="dialog-body"></div>
    </dialog>
  </main>

{footer}
</body>
</html>
"""


def build_expected_outputs(repo_root: Path) -> dict[Path, str]:
    sectors_cfg = json.loads((repo_root / "config" / "sectors.json").read_text(encoding="utf-8"))
    regions_cfg = json.loads((repo_root / "config" / "regions-ca.json").read_text(encoding="utf-8"))
    services_cfg = json.loads((repo_root / "config" / "services.json").read_text(encoding="utf-8"))

    sectors = validate_configs(sectors_cfg, regions_cfg, services_cfg)
    services_by_slug = {
        svc["slug"]: svc
        for svc in services_cfg.get("services", [])
        if isinstance(svc, dict) and isinstance(svc.get("slug"), str)
    }

    outputs: dict[Path, str] = {}
    outputs[repo_root / "site" / "sectors" / "index.html"] = render_hub_page(sectors)
    outputs[repo_root / "site" / "sectors" / "custom" / "index.html"] = render_edition_page(
        sectors, None, services_by_slug
    )
    for sec in sectors:
        outputs[repo_root / "site" / "sectors" / sec["slug"] / "index.html"] = render_edition_page(
            sectors, sec, services_by_slug
        )

    for path, content in outputs.items():
        if "\r" in content:
            raise ValueError(f"Generated CR in {path}")
        if FORBIDDEN_TITLE_RE.search(content):
            raise ValueError(f"Protected title detected in generated {path}")
        if UUID_RE.search(content) or HEX32_RE.search(content):
            raise ValueError(f"Raw UUID/32-hex detected in generated {path}")

    return outputs


def check_mirrors_and_sitemap(repo_root: Path, sectors: list[dict]) -> list[str]:
    drifts: list[str] = []
    for name in ("sectors.json", "regions-ca.json"):
        src = repo_root / "config" / name
        dst = repo_root / "site" / "assets" / "data" / name
        if not dst.is_file():
            drifts.append(f"Missing mirror: {dst.relative_to(repo_root)}")
        elif src.read_bytes() != dst.read_bytes():
            drifts.append(
                f"Mirror drift: {dst.relative_to(repo_root)} differs from {src.relative_to(repo_root)}"
            )

    sitemap_path = repo_root / "site" / "sitemap.xml"
    if sitemap_path.is_file():
        sitemap = sitemap_path.read_text(encoding="utf-8")
        locs = set(re.findall(r"<loc>([^<]+)</loc>", sitemap))
        if "https://eyeeh.ca/sectors/" not in locs:
            drifts.append("site/sitemap.xml missing https://eyeeh.ca/sectors/")
        if "https://eyeeh.ca/sectors/custom/" in locs:
            drifts.append("site/sitemap.xml must exclude https://eyeeh.ca/sectors/custom/")
        for sec in sectors:
            url = f"https://eyeeh.ca/sectors/{sec['slug']}/"
            if url not in locs:
                drifts.append(f"site/sitemap.xml missing {url}")

    return drifts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or check EyeEh Sector Edition HTML pages.")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify generated sector pages and config->site/assets/data mirrors without writing.",
    )
    parser.add_argument(
        "--write-mirrors",
        action="store_true",
        help="Also sync config/sectors.json and config/regions-ca.json to site/assets/data/.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT,
        help="Repository root directory.",
    )
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()

    outputs = build_expected_outputs(repo_root)
    sectors_cfg = json.loads((repo_root / "config" / "sectors.json").read_text(encoding="utf-8"))
    sectors = sorted(sectors_cfg["sectors"], key=lambda s: (int(s.get("order", 99)), str(s["slug"])))

    if args.check:
        drifts = check_mirrors_and_sitemap(repo_root, sectors)
        for path, expected in sorted(outputs.items()):
            rel = path.relative_to(repo_root)
            if not path.is_file():
                drifts.append(f"Missing generated file: {rel}")
                continue
            actual = path.read_bytes()
            expected_bytes = expected.encode("utf-8")
            if actual != expected_bytes:
                drifts.append(f"Drifted generated file: {rel}")
        if drifts:
            for msg in drifts:
                print(f"ERROR: {msg}", file=sys.stderr)
            return 1
        print(f"OK: {len(outputs)} sector HTML pages and 2 data mirrors are up to date.")
        return 0

    for path, content in sorted(outputs.items()):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8"))

    if args.write_mirrors:
        for name in ("sectors.json", "regions-ca.json"):
            src = repo_root / "config" / name
            dst = repo_root / "site" / "assets" / "data" / name
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(src.read_bytes())

    print(f"Generated {len(outputs)} sector edition HTML pages.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
