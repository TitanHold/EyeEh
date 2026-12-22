# EyeEh

> [!WARNING]
> **Schema v4 Dual-Signal Advisories, Workers AI & Breaches Tracker:** Service catalog (`schema_version: 4`), private D1 schema (`eyeeh-db` migrations `0001`–`0007`), private R2 bucket (`eyeeh-snapshots`, `44` allowlisted paths), sharded `eyeeh-poller` Worker (`src/`) with Workers AI (`@cf/ibm-granite/granite-4.0-h-micro`, `<= 25 calls/day`), pure-static Zero-XSS dashboard (`site/`), and Canadian entity breaches feed (`/v1/breaches.json`).

**EyeEh** (`https://eyeeh.ca`) is a zero-cost (`\$0/month` on Cloudflare Free tier) public status page monitoring **33 essential web services** for Canadian business operations — directly probing publicly documented platform/API/OIDC/gateway endpoints (never externally hosted status pages or marketing homepages), retaining official vendor status links for visitors, and publishing ASN, BGP prefix, IP-range feed, authoritative DNS, and TLS target metadata.

## Zero-Worker Hot Read Architecture

- **Frontend (`eyeeh.ca`):** Pure-static Cloudflare Pages (`site/`), zero `_worker.js` or `functions/`, `0` Worker invocations on public traffic.
- **Data Plane (`data.eyeeh.ca`):** R2 Custom Domain (`eyeeh-snapshots`) protected by `ceh_waf_1` 44-path allowlist (11 static artifacts incl. `/rss.xml`, `/v1/breaches.json`, `/breaches.xml`, `/v1/network-ca.json`, `/network.xml` + 33 SVG badges), query-string stripping, and RFC 9111 `Cache-Control` (`stale-while-revalidate` without `s-maxage`).
- **Poller (`eyeeh-poller`):** Route-less single-cron (`*/2 * * * *`) Worker combining **33/33 actively monitored services** (`32` direct `platform_probe` API/OIDC/gateway endpoints + `1` RIPE NCC RIPEstat BGP route-announcement probe for Rogers `AS812`; `AS6327`/`AS3602` in network metadata), dual-signal official vendor status-page advisories (`23` feeds, strictly isolated from probe status), event-driven Workers AI outage analysis (`@cf/ibm-granite/granite-4.0-h-micro`, `<= 25/day`), a dedicated `/network/` tracker aggregating **26 Canadian ISP & infrastructure ASNs**, `.ca` DoH DNS/DNSSEC probes, PeeringDB Canadian IXPs, RIPE Atlas probes, IODA outage telemetry, and optional Cloudflare Radar reports (CC BY-NC 4.0), and a dedicated `/breaches/` tracker pulling 10 structured leak, ransomware, breach & advisory feeds (`cyber.gc.ca`, `oipc.ab.ca`, HIBP CC BY 4.0, XposedOrNot, Ransomfeed Canada, `ransomware.live`, CIRCL RansomLook, `databreaches.net`, `therecord.media`, CISA KEV) with cross-source deduplication (`corroborated_by`).

## Documentation (Wiki)

| Wiki Page | Description |
| :--- | :--- |
| [Home](https://github.com/TitanHold/EyeEh/wiki/Home) | Project vision, architecture diagram, and `E1`–`E12` invariants |
| [Architecture & Quota Design](https://github.com/TitanHold/EyeEh/wiki/Architecture-and-Quota-Design) | CQRS topology, D1/R2 schemas, RFC 9111 caching, Free-tier budget matrix |
| [UI & Data Contracts](https://github.com/TitanHold/EyeEh/wiki/UI-and-Data-Contracts) | Canonical status enum, JSON/Atom/SVG schemas, WCAG 2.2 AA Zero-XSS dashboard spec |
| [Security & Edge Hardening](https://github.com/TitanHold/EyeEh/wiki/Security-and-Edge-Hardening) | `eyeeh.ca` `ceh_*` hardening, 44-path WAF shield, Zero-XSS pipeline |
| [Canadian Service Catalog](https://github.com/TitanHold/EyeEh/wiki/Canadian-Service-Catalog) | All 33 services (`schema_version: 4`), direct probe endpoints, ASNs/prefixes/NS, 3-shard schedule |
| [Implementation Roadmap & Runbook](https://github.com/TitanHold/EyeEh/wiki/Implementation-Roadmap-and-Runbook) | Wave 1–4 execution runbook, rollback procedure, and live verification |
| [ADRs & Audits](https://github.com/TitanHold/EyeEh/wiki/Architecture-Decision-Records-and-Audits) | `ADR-001`–`ADR-010`, Multi-Gemini consensus, Wave 1 audit, `Gemini Neon (High)` Round-1 audit, and pending Opus slot |

## Git Format & Offline Verification

This repository uses **64-character SHA-256 Git object format** (`Git 2.41+`).

```powershell
python3 scripts/verify_repo.py
python3 scripts/verify_repo.py --check-wiki .wiki-work
python3 -m unittest discover -s tests -v
node --test tests/ts/*.test.ts
python3 scripts/verify_live.py --dry-run
```

## Contact & Security

- **Security Advisories:** [GitHub Private Vulnerability Reporting](https://github.com/TitanHold/EyeEh/security/advisories/new) or `security@titanhold.ca` (see [SECURITY.md](SECURITY.md))
- **Direct Messaging:** `+1 (437) 332-1211` via Telegram ([`TitanHoldCA`](https://t.me/TitanHoldCA)) or Signal
