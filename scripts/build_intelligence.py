#!/usr/bin/env python3
"""Zero-dependency static generator for EyeEh /intelligence/ unified tabbed hub.

Generates site/intelligence/index.html (pure-static, zero inline scripts/styles,
WCAG 2.2 AA, noscript fallback). Supports --check mode.
"""

from __future__ import annotations

import argparse
import html
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ENTITIES_PATH = REPO_ROOT / "site" / "assets" / "data" / "entities-index.json"
LITIGATION_PATH = REPO_ROOT / "site" / "assets" / "data" / "litigation-feed.json"
OUT_HTML = REPO_ROOT / "site" / "intelligence" / "index.html"

EYEEH_CSS_HREF = "/assets/css/eyeeh.css?v=14"
EDITIONS_CSS_HREF = "/assets/css/editions.css?v=3"
KNOWLEDGE_CSS_HREF = "/assets/css/knowledge.css?v=3"
INTELLIGENCE_JS_SRC = "/assets/js/intelligence.js?v=2"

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


def render_page() -> str:
    ent_summary = {"total_entities": 0, "impacted_entities": 0, "total_impacts": 0}
    lit_summary = {"total_cases": 0, "sources_active": 0, "sources_total": 0}
    snap_date = "2026-12-23"
    if ENTITIES_PATH.is_file():
        doc = json.loads(ENTITIES_PATH.read_text(encoding="utf-8"))
        ent_summary = doc.get("summary", ent_summary)
        snap_date = str(doc.get("snapshot_date") or snap_date)
    if LITIGATION_PATH.is_file():
        doc = json.loads(LITIGATION_PATH.read_text(encoding="utf-8"))
        lit_summary = doc.get("summary", lit_summary)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="color-scheme" content="light dark">
  <title>EyeEh — Canadian Entity Impact &amp; Legal Litigation Intelligence</title>
  <meta name="description" content="Centralized Canadian entity impact database (OSFI, Bank of Canada RPAA, ISPs, monitored services, breach-impacted entities) and CanLII/court/privacy tribunal litigation monitor.">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="canonical" href="https://eyeeh.ca/intelligence/">
  <meta property="og:site_name" content="EyeEh">
  <meta property="og:title" content="EyeEh — Canadian Entity Impact &amp; Legal Litigation Intelligence">
  <meta property="og:description" content="Centralized Canadian corporations/entities impacted by breaches or advisories alongside CanLII, court, and privacy tribunal litigation tracking.">
  <meta property="og:type" content="website">
  <meta property="og:url" content="https://eyeeh.ca/intelligence/">
  <meta property="og:locale" content="en_CA">
  <meta property="og:locale:alternate" content="fr_CA">
  <meta name="twitter:card" content="summary">
  <meta name="twitter:title" content="EyeEh — Canadian Entity Impact &amp; Legal Litigation Intelligence">
  <meta name="twitter:description" content="Centralized Canadian entity impact database and cyber/privacy legal litigation monitor.">
  <link rel="stylesheet" href="{EYEEH_CSS_HREF}">
  <link rel="stylesheet" href="{EDITIONS_CSS_HREF}">
  <link rel="stylesheet" href="{KNOWLEDGE_CSS_HREF}">
  <script src="{INTELLIGENCE_JS_SRC}" defer></script>
</head>
<body>
  <a id="skip-link" href="#main-content" class="skip-link visually-hidden" data-i18n="skip_to_main">Skip to main content</a>

  <header class="site-header">
    <div class="container header-inner">
      <div class="brand">
        <a class="brand-link" href="/">
{BRAND_SVG}
          <span class="brand-wordmark">Eye<span class="brand-wordmark-eh">Eh</span></span>
        </a>
        <p class="tagline" data-i18n="tagline">Entity Impact &amp; Legal Intelligence</p>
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
          <li><a id="nav-knowledge" href="/knowledge/" class="nav-link" data-i18n="nav_knowledge">Knowledge</a></li>
          <li><a id="nav-intelligence" href="/intelligence/" class="nav-link" data-i18n="nav_intelligence" aria-current="page">Intelligence</a></li>
          <li><a id="nav-builder" href="/builder/" class="nav-link" data-i18n="nav_builder">Custom Builder</a></li>
        </ul>
      </nav>

      <div class="header-actions">
        <div class="segmented lang-switch" role="group" aria-label="Language" data-i18n-aria="lang_group">
          <button type="button" class="lang-btn" data-lang-choice="en" aria-pressed="true">EN</button>
          <button type="button" class="lang-btn" data-lang-choice="fr" aria-pressed="false">FR</button>
        </div>
        <div class="theme-switch segmented" role="group" aria-label="Color theme" data-i18n-aria="theme_group">
          <button type="button" class="theme-btn" data-theme-choice="system" aria-pressed="true" data-i18n="theme_system">System</button>
          <button type="button" class="theme-btn" data-theme-choice="light" aria-pressed="false" data-i18n="theme_light">Light</button>
          <button type="button" class="theme-btn" data-theme-choice="dark" aria-pressed="false" data-i18n="theme_dark">Dark</button>
        </div>
      </div>
    </div>
  </header>

  <main id="main-content" class="container main-content" tabindex="-1">
    <nav class="breadcrumb" aria-label="Breadcrumb">
      <ol>
        <li><a href="/">EyeEh</a></li>
        <li><a href="/intelligence/" aria-current="page" data-i18n="nav_intelligence">Intelligence</a></li>
      </ol>
    </nav>

    <section class="kb-hero" aria-labelledby="page-title">
      <div class="kb-hero-top">
        <h1 id="page-title" class="page-heading" data-i18n="page_heading">Canadian Entity Impact &amp; Legal Litigation Intelligence</h1>
        <div class="kb-hero-actions">
          <a class="btn btn-small btn-secondary" href="/knowledge/registries/" data-i18n="btn_registries">Corporate Registries</a>
          <a class="btn btn-small btn-secondary" href="/breaches/report/" data-i18n="btn_report_tip">Report a Breach</a>
        </div>
      </div>
      <p class="sector-tagline" data-i18n="page_tagline">Centralized directory of Canadian regulated entities, telecom ASNs, monitored vendors, and breach-impacted organizations paired with metadata-only monitoring of CanLII, Canadian courts, and privacy tribunals.</p>
      <p class="kb-disclaimer-banner" data-i18n="kb_disclaimer">Informational context only — not legal advice. Legal entries link to official court, privacy tribunal, and CanLII metadata only; EyeEh never mirrors full-text judgments. Verify entity standing and litigation status at official primary sources.</p>
    </section>

    <div class="kb-kpi-grid" aria-label="Intelligence summary">
      <article class="kb-stat-card">
        <p id="intel-kpi-entities" class="kb-stat-value">{int(ent_summary.get("total_entities", 0)):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_entities">Tracked Entities</p>
        <p class="kb-stat-detail" data-i18n="kpi_entities_note">OSFI FRFIs, BoC RPAA, SEC EDGAR CA, CRA charities, Québec RENA, ISPs &amp; impacted entities</p>
      </article>
      <article class="kb-stat-card kb-stat-card--alert">
        <p id="intel-kpi-impacted" class="kb-stat-value">{int(ent_summary.get("impacted_entities", 0)):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_impacted">Impacted Entities</p>
        <p class="kb-stat-detail" data-i18n="kpi_impacted_note">Linked to breaches, advisories, regulator notices, or litigation</p>
      </article>
      <article class="kb-stat-card">
        <p id="intel-kpi-cases" class="kb-stat-value">{int(lit_summary.get("total_cases", 0)):,}</p>
        <p class="kb-stat-label" data-i18n="kpi_cases">Legal Decisions &amp; Notices</p>
        <p class="kb-stat-detail" data-i18n="kpi_cases_note">Filtered cyber, privacy, breach, class action, telecom &amp; AI matters</p>
      </article>
      <article class="kb-stat-card">
        <p id="intel-kpi-sources" class="kb-stat-value">{int(lit_summary.get("sources_active", 0))} / {int(lit_summary.get("sources_total", 0))}</p>
        <p class="kb-stat-label" data-i18n="kpi_sources">Active Sources</p>
        <p class="kb-stat-detail" data-i18n="kpi_sources_note">Zero-key APIs (GLEIF, OrgBook, RENA, CRA, EDGAR, LEGISinfo, RDAP, EPSS) + RSS</p>
      </article>
    </div>

    <div id="intel-tablist" class="kb-tabs" role="tablist" aria-label="Intelligence sections">
      <button type="button" id="tab-entities" class="kb-tab" role="tab" aria-selected="true" aria-controls="panel-entities" data-tab="entities" data-i18n="tab_entities">Entity Impact Directory</button>
      <button type="button" id="tab-litigation" class="kb-tab" role="tab" aria-selected="false" aria-controls="panel-litigation" data-tab="litigation" tabindex="-1" data-i18n="tab_litigation">Legal &amp; Litigation Monitor</button>
      <button type="button" id="tab-sources" class="kb-tab" role="tab" aria-selected="false" aria-controls="panel-sources" data-tab="sources" tabindex="-1" data-i18n="tab_sources">Sources &amp; Attribution</button>
    </div>

    <div id="intel-error" class="banner banner-stale" role="alert" hidden>
      <p class="banner-title" data-i18n="err_load">Unable to load static intelligence snapshots right now. Try refreshing or inspect the direct JSON files linked below.</p>
    </div>

    <section id="panel-entities" class="kb-tabpanel" role="tabpanel" aria-labelledby="tab-entities"></section>
    <section id="panel-litigation" class="kb-tabpanel" role="tabpanel" aria-labelledby="tab-litigation" hidden></section>
    <section id="panel-sources" class="kb-tabpanel" role="tabpanel" aria-labelledby="tab-sources" hidden></section>

    <noscript>
      <div class="card noscript-card">
        <h2>JavaScript Disabled / <span lang="fr">JavaScript d&eacute;sactiv&eacute;</span></h2>
        <p>Download the machine-readable JSON snapshots directly:</p>
        <ul>
          <li><a href="/assets/data/entities-index.json">Canadian Entity Impact Index JSON</a></li>
          <li><a href="/assets/data/litigation-feed.json">Canadian Cyber &amp; Privacy Litigation Feed JSON</a></li>
        </ul>
      </div>
    </noscript>

    <div id="announcer" class="visually-hidden" aria-live="polite" aria-atomic="true"></div>
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <div class="footer-meta">
        <p><strong data-i18n="footer_updated">Intelligence snapshot:</strong> <time id="intel-updated">{esc(snap_date)}</time></p>
        <p class="footer-note">
          <a href="/assets/data/entities-index.json">entities-index.json</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/assets/data/litigation-feed.json">litigation-feed.json</a>
        </p>
      </div>
      <div class="footer-disclosures">
        <p id="footer-privacy" data-i18n="footer_privacy"><strong>Privacy:</strong> This dashboard uses cookieless Cloudflare Web Analytics. Zero full-text court judgments are mirrored; all legal links direct to official sources or CanLII.</p>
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
          <a href="/intelligence/" data-i18n="nav_intelligence">Intelligence</a>
          <span aria-hidden="true">&middot;</span>
          <a href="/builder/" data-i18n="nav_builder">Custom Builder</a>
          <span aria-hidden="true">&middot;</span>
          <a href="mailto:security@titanhold.ca">security@titanhold.ca</a>
          <span aria-hidden="true">&middot;</span>
          <span>+1 (437) 332-1211 (<a href="https://t.me/TitanHoldCA" rel="noopener noreferrer">Telegram TitanHoldCA</a> / Signal)</span>
          <span aria-hidden="true">&middot;</span>
          <a href="https://github.com/TitanHold/EyeEh" rel="noopener noreferrer">GitHub Repository</a>
          <span aria-hidden="true">&middot;</span>
          <span>Apache-2.0 License &copy; 2026 Andrew Paolucci</span>
        </p>
      </div>
    </div>
  </footer>
</body>
</html>
"""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build site/intelligence/index.html.")
    parser.add_argument("--check", action="store_true", help="Exit non-zero if generated HTML drifts.")
    args = parser.parse_args(argv)

    rendered = render_page()
    if args.check:
        if not OUT_HTML.is_file():
            print(f"MISSING: {OUT_HTML}", file=sys.stderr)
            return 1
        existing = OUT_HTML.read_text(encoding="utf-8")
        if existing != rendered:
            print(f"DRIFT: {OUT_HTML} is out of date. Run python3 scripts/build_intelligence.py", file=sys.stderr)
            return 1
        print("OK: site/intelligence/index.html is up to date.")
        return 0

    OUT_HTML.parent.mkdir(parents=True, exist_ok=True)
    OUT_HTML.write_text(rendered, encoding="utf-8", newline="\n")
    print(f"Generated {OUT_HTML.relative_to(REPO_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
