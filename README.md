# EyeEh

> [!WARNING]
> **Schema v3 Direct Platform Probes & Network Metadata:** Service catalog (`schema_version: 3`), private D1 schema (`eyeeh-db` + `0002_probe_metrics.sql`), private R2 bucket (`eyeeh-snapshots`), sharded `eyeeh-poller` Worker (`src/`), pure-static Zero-XSS dashboard (`site/`), edge rule renderer (`scripts/render_edge_rules.py`), cutover script (`scripts/wave4_cutover.sh`), and live probe verifier (`scripts/verify_live.py`) are live on `titanhold.ca`.

**EyeEh** (`https://eyeeh.titanhold.ca`) is a zero-cost (`\$0/month` on Cloudflare Free tier) public status page monitoring **33 essential web services** for Canadian business operations — directly probing publicly documented platform/API/OIDC/gateway endpoints (never externally hosted status pages or marketing homepages), retaining official vendor status links for visitors, and publishing ASN, BGP prefix, IP-range feed, authoritative DNS, and TLS target metadata.

## Zero-Worker Hot Read Architecture

- **Frontend (`eyeeh.titanhold.ca`):** Pure-static Cloudflare Pages (`site/`), zero `_worker.js` or `functions/`, `0` Worker invocations on public traffic.
- **Data Plane (`eyeeh-data.titanhold.ca`):** R2 Custom Domain (`eyeeh-snapshots`) protected by `ceh_waf_1` 39-path allowlist, query-string stripping, and RFC 9111 `Cache-Control` (`stale-while-revalidate` without `s-maxage`).
- **Poller (`eyeeh-poller`):** Route-less single-cron (`*/2 * * * *`) Worker polling 3 deterministic shards of 11 services each (6-minute full cycle) across 32 direct `platform_probe` endpoints + 1 honest BGP-ready `official_link_only` entry (`rogers`, `AS812`), using structured content-type/body assertions (rejecting generic CDN WAF HTML `403`s), coalesced D1 state (`last_latency_ms`, `last_http_status`), and SHA-256 delta-gated R2 artifacts.

## Documentation (Wiki)

| Wiki Page | Description |
| :--- | :--- |
| [Home](https://github.com/TitanHold/EyeEh/wiki/Home) | Project vision, architecture diagram, and `E1`–`E12` invariants |
| [Architecture & Quota Design](https://github.com/TitanHold/EyeEh/wiki/Architecture-and-Quota-Design) | CQRS topology, D1/R2 schemas, RFC 9111 caching, Free-tier budget matrix |
| [UI & Data Contracts](https://github.com/TitanHold/EyeEh/wiki/UI-and-Data-Contracts) | Canonical status enum, JSON/Atom/SVG schemas, WCAG 2.2 AA Zero-XSS dashboard spec |
| [Security & Edge Hardening](https://github.com/TitanHold/EyeEh/wiki/Security-and-Edge-Hardening) | `titanhold.ca` `ceh_*` coexistence, 39-path WAF shield, Zero-XSS pipeline |
| [Canadian Service Catalog](https://github.com/TitanHold/EyeEh/wiki/Canadian-Service-Catalog) | All 33 services (`schema_version: 3`), direct probe endpoints, ASNs/prefixes/NS, 3-shard schedule |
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
