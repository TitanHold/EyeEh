# EyeEh

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `EyeEh` is in an early Alpha stage and under active development; APIs, interfaces, and formats may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

**EyeEh** (`https://eyeeh.ca`) is a zero-cost (`\$0/month` on Cloudflare Free tier) public status platform monitoring **33 essential web services**, **10 Canadian industry sector editions**, **all 13 Canadian provinces and territories**, and **40 Canadian ISP & infrastructure ASNs** — directly probing publicly documented platform/API/OIDC/gateway endpoints (never externally hosted status pages or marketing homepages), retaining official vendor status links for visitors, and publishing ASN, BGP prefix, IP-range feed, authoritative DNS, and TLS target metadata.

> [!NOTE]
> **Schema v4 Accuracy Engine, 10 Canadian Sector Editions, Knowledgebase & Breach Intake:** Service catalog (`schema_version: 4`), private D1 schema (`eyeeh-db` migrations `0001`–`0010` with Tier B D1 write compaction, ISP dirty-guard & AI quota guard), private R2 bucket (`eyeeh-snapshots`, `44` allowlisted paths), sharded `eyeeh-poller` Worker (`src/`) with multi-signal confidence scoring, EWMA latency baseline & Vantage Hold (`src/accuracy/*`), Workers AI (`@cf/ibm-granite/granite-4.0-h-micro`, `<= 25 calls/day`), pure-static Zero-XSS dashboard + 10 Canadian sector editions + Regulated-Industry Knowledgebase (`/knowledge/`, 7 playbooks + `/knowledge/registries/` + `/knowledge/funding/`) + Custom BYOS Studio (`site/`), Canadian breaches tracker (`/v1/breaches.json`), and isolated Public Breach Tip Intake (`workers/breach-intake/`, `intake.eyeeh.ca` + `/breaches/report/`).

## Screenshots

![EyeEh Service Status Dashboard](docs/screenshots/eyeeh-status-dashboard.png)

| Direct Service Probe Monitors — Cards (`/`) | Direct Service Probe Monitors — Table (`/`) |
| :---: | :---: |
| ![Service Probe Monitor Cards](docs/screenshots/eyeeh-probe-cards.png) | ![Service Probe Monitor Table](docs/screenshots/eyeeh-probe-table.png) |

| Canadian Sector Editions (`/sectors/`) | Canadian Network & BGP Health (`/network/`) |
| :---: | :---: |
| ![Canadian Sector Editions](docs/screenshots/eyeeh-sector-editions.png) | ![Canadian Network & BGP Health](docs/screenshots/eyeeh-network-health.png) |

| Canadian ISP & Backbone BGP Probes (`/network/`) | Canadian Breaches & Advisories (`/breaches/`) |
| :---: | :---: |
| ![Canadian ISP & Backbone BGP Probes](docs/screenshots/eyeeh-network-probes.png) | ![Canadian Breaches & Advisories](docs/screenshots/eyeeh-breaches-advisories.png) |

See [`docs/screenshots.md`](docs/screenshots.md) for the full 10-view visual gallery, including Sector Edition detail (`/sectors/financial-services/`), Custom Edition Builder (`/builder/`), and the Regulated-Industry IT Knowledgebase (`/knowledge/`).

## Zero-Worker Hot Read Architecture

- **Frontend (`eyeeh.ca`):** Pure-static Cloudflare Pages (`site/`), zero `_worker.js` or `functions/`, `0` Worker invocations on public traffic:
  - **Service Status (`/`):** Live 33-service grid/table, 24h/90d sparklines, active incidents/advisories, and shareable NOC Wallboard/Kiosk mode (`/#wb=...`).
  - **Canadian Sector Editions (`/sectors/`, `/sectors/<slug>/`, `/sectors/custom/`):** Pre-generated static editions (`scripts/build_sector_editions.py`, `npm run build:sectors`) for 10 Canadian sectors (`financial-services`, `healthcare`, `retail-hospitality`, `public-sector`, `logistics-supply-chain`, `professional-services`, `telecom-msp`, `education-research`, `energy-utilities`, `saas-digital-commerce`) with weighted readiness `<meter>` scoring, 4-signal confidence popovers, Canadian regulatory context, and a 13-jurisdiction Province & Territory Tile Cartogram (`BC`–`NU`).
  - **Regulated-Industry Knowledgebase (`/knowledge/`):** Hub + 7 published sector playbooks (`medical-it`, `financial-services`, `public-sector`, `legal-accounting`, `energy-utilities`, `telecom-msp`, `education-research`), plus the Canadian Business Registries & Approved Operators directory (`/knowledge/registries/`) and Federal & Provincial Public Funding explorer (`/knowledge/funding/`), generated deterministically by `scripts/build_knowledgebase.py`.
  - **Public Breach Tip Intake (`/breaches/report/` & `intake.eyeeh.ca`):** Pure-static submission UI backed by the isolated `eyeeh-breach-intake` Worker (`workers/breach-intake/`, 0 crons, separate D1 with HMAC-SHA256 Hashcash PoW, PII/secret hard-blocking, daily write quota cap, private triage quarantine only, stateless `POST /mcp`, and `scripts/triage_breach_tips.py`).
  - **Entity Impact & Legal Litigation Intelligence (`/intelligence/`):** Unified pure-static tabbed hub (`scripts/build_intelligence.py`) combining the centralized Canadian entity impact database (`eyeeh-entities` D1 + scheduled `.github/workflows/intelligence-sync.yml` running `scripts/sync_intelligence.py`) with metadata-only monitoring of 16 zero-key court, privacy tribunal, and CanLII RSS feeds plus an optional CanLII REST API v1 adapter (`CANLII_API_KEY`).
  - **Custom Monitoring Edition Studio (`/builder/`) & BYOS CLI (`scripts/generate_edition.py`):** Browser studio + zero-dependency CLI (`npm run generate:edition`) featuring 37 vetted Canadian sector BYOS presets (`config/sectors.json`), strict E6/E10/E11/E12 validation, stateless `#custom=` launch links, and downloadable self-hosted Cloudflare Free-tier BYOS bundles (`.zip` / `services.custom.json` / `eyeeh-profile.json` / `wrangler.jsonc` / `cloudflare.config.ts`).
- **Data Plane (`data.eyeeh.ca`):** R2 Custom Domain (`eyeeh-snapshots`) protected by `ceh_waf_1` 44-path allowlist (`1073` chars: 11 static artifacts incl. `/rss.xml`, `/v1/breaches.json`, `/breaches.xml`, `/v1/network-ca.json`, `/network.xml` + 33 SVG badges), query-string stripping, and RFC 9111 `Cache-Control` (`stale-while-revalidate` without `s-maxage`).
- **Poller & Accuracy Engine (`eyeeh-poller`):** Route-less single-cron (`*/2 * * * *`) Worker combining **33/33 actively monitored services** (`32` direct `platform_probe` API/OIDC/gateway endpoints + `1` RIPE NCC RIPEstat BGP route-announcement probe for Rogers `AS812`; `AS6327`/`AS3602` in network metadata), multi-signal corroboration (`probe`, `advisory`, `dns`, `network`), shadow-mode log-space EWMA latency anomaly detection, Vantage Hold false-positive suppression, dual-signal official vendor status-page advisories (`23` feeds, strictly isolated from probe status), event-driven Workers AI outage analysis, a dedicated `/network/` tracker aggregating **40 Canadian ISP & infrastructure ASNs** across all 13 provinces/territories, **4** `.ca` DoH DNS/DNSSEC probes (Cloudflare `1.1.1.1`, Google `8.8.8.8`, CIRA Canadian Shield, Quad9), up to **30** PeeringDB Canadian IXPs, RIPE Atlas probes, IODA outage telemetry, and optional Cloudflare Radar reports (CC BY-NC 4.0), and a dedicated `/breaches/` tracker pulling 10 structured leak, ransomware, breach & advisory feeds (`cyber.gc.ca`, `oipc.ab.ca`, HIBP CC BY 4.0, XposedOrNot, Ransomfeed Canada, `ransomware.live`, CIRCL RansomLook, `databreaches.net`, `therecord.media`, CISA KEV) with cross-source deduplication (`corroborated_by`).

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) | `E1`–`E12` operating invariants, quota budgets, and security contracts |
| [`config/services.json`](config/services.json) | All 33 monitored services (`schema_version: 4`), `sector_tags`, `ca_cloud_regions`, direct probe endpoints, ASNs/prefixes/NS, and 3-shard schedule |
| [`config/sectors.json`](config/sectors.json) | 10 canonical Canadian sector editions, regulatory frameworks, service criticality tiers, breach profiles, and 37 vetted BYOS presets |
| [`config/regions-ca.json`](config/regions-ca.json) | All 13 Canadian provinces & territories (`BC`–`NU`) with primary/REN ASNs, IXPs, Cloud CA regions, Cloudflare PoPs, and privacy/resilience statutes |
| [`config/canadian-networks.json`](config/canadian-networks.json) | 40 Canadian ISP & infrastructure ASNs (`provinces[]` mapped) and 4 `.ca` DoH resolvers (incl. Quad9) |
| [`config/knowledgebase/`](config/knowledgebase/) | 7 regulated-industry playbooks plus `registries.json` and `funding.json` source bundles |
| [`workers/breach-intake/`](workers/breach-intake/) | Isolated Public Breach Tip Intake Worker (`eyeeh-breach-intake`, `intake.eyeeh.ca`, D1 migrations `0001`–`0002`, stateless MCP) |
| [`src/`](src/) | Route-less Cloudflare Worker poller, `src/accuracy/*` & `src/geo-ca.ts` accuracy/geo engine, quarantined fetch/XML parser, D1 ledger, and JSON/Atom/RSS/SVG publishers |
| [`site/`](site/) | Pure-static WCAG 2.2 AA Zero-XSS dashboard (`/`), `/sectors/*`, `/knowledge/*`, `/builder/`, `/network/`, `/breaches/`, `/breaches/report/`, `/region-unavailable/`, and `404.html` |
| [`migrations/d1/`](migrations/d1/) | D1 SQLite schema migrations for `eyeeh-db` (`0001`–`0010`) |
| [`migrations/entities/`](migrations/entities/) | D1 SQLite schema migrations for `eyeeh-entities` (`0001_init.sql`) |
| [`config/intelligence-sources.json`](config/intelligence-sources.json) | Entity registry discovery endpoints, 16 legal RSS feeds, and optional CanLII API v1 metadata config |
| [`scripts/`](scripts/) | Sector & knowledgebase generators (`build_sector_editions.py`, `build_knowledgebase.py`), BYOS CLI (`generate_edition.py`), triage CLI (`triage_breach_tips.py`), offline verifier (`verify_repo.py`), and geo-aware live smoke checker (`verify_live.py`) |
| [`docs/`](docs/screenshots.md) | Platform screenshots gallery ([`docs/screenshots.md`](docs/screenshots.md) and [`docs/screenshots/`](docs/screenshots/)) |
| [`SECURITY.md`](SECURITY.md) | Coordinated vulnerability disclosure policy |

## Git Format & Offline Verification

This repository uses **64-character SHA-256 Git object format** (`Git 2.41+`).

```bash
python3 scripts/build_sector_editions.py --check
python3 scripts/build_knowledgebase.py --check
python3 scripts/build_intelligence.py --check
python3 scripts/verify_repo.py
npm run typecheck
node --test tests/ts/*.test.ts
python3 -m unittest discover -s tests -v
python3 scripts/verify_live.py --dry-run
```

To generate a self-hosted BYOS bundle from a Canadian sector preset or custom endpoints:

```bash
npm run generate:edition -- --sector financial-services --include-sector-byos-presets --out-dir ./my-eyeeh
```

## Contact & Security

- **Security Advisories:** [GitHub Private Vulnerability Reporting](https://github.com/TitanHold/EyeEh/security/advisories/new) or `security@titanhold.ca` (see [SECURITY.md](SECURITY.md))
- **Direct Messaging:** `+1 (437) 332-1211` via Telegram ([`TitanHoldCA`](https://t.me/TitanHoldCA)) or Signal
