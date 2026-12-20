# EyeEh

> [!WARNING]
> **Wave 1 Complete / Pre-Cutover Alpha:** Service catalog (`schema_version: 2`), private D1 schema (`eyeeh-db`), and private R2 bucket (`eyeeh-snapshots`) are provisioned. Live sharded polling, dashboard rendering, and `titanhold.ca` edge cutover activate in Waves 2–4.

**EyeEh** (`https://eyeeh.titanhold.ca`) is a zero-cost (`$0/month` on Cloudflare Free tier) public status page monitoring **33 essential web services** for Canadian business operations — including Microsoft 365, Microsoft Azure, Google Workspace, Google Cloud, Ubiquiti, Synology, Ring, Clover POS, and 25 additional cloud, identity, payment, accounting, telecom, and logistics providers.

## Zero-Worker Hot Read Architecture

- **Frontend (`eyeeh.titanhold.ca`):** Pure-static Cloudflare Pages (`site/`), zero `_worker.js` or `functions/`, `0` Worker invocations on public traffic.
- **Data Plane (`eyeeh-data.titanhold.ca`):** R2 Custom Domain (`eyeeh-snapshots`) protected by `ceh_waf_1` 39-path allowlist, query-string stripping, and RFC 9111 `Cache-Control` (`stale-while-revalidate` without `s-maxage`).
- **Poller (`eyeeh-poller`):** Route-less single-cron (`*/2 * * * *`) Worker polling 3 deterministic shards of 11 services each (6-minute full cycle), using smallest-endpoint official feeds (or honest `official_link_only` entries), coalesced D1 state, and SHA-256 delta-gated R2 artifacts.

## Documentation (Wiki)

| Wiki Page | Description |
| :--- | :--- |
| [Home](https://github.com/TitanHold/EyeEh/wiki/Home) | Project vision, architecture diagram, and `E1`–`E12` invariants |
| [Architecture & Quota Design](https://github.com/TitanHold/EyeEh/wiki/Architecture-and-Quota-Design) | CQRS topology, D1/R2 schemas, RFC 9111 caching, Free-tier budget matrix |
| [UI & Data Contracts](https://github.com/TitanHold/EyeEh/wiki/UI-and-Data-Contracts) | Canonical status enum, JSON/Atom/SVG schemas, WCAG 2.2 AA Zero-XSS dashboard spec |
| [Security & Edge Hardening](https://github.com/TitanHold/EyeEh/wiki/Security-and-Edge-Hardening) | `titanhold.ca` `ceh_*` coexistence, 39-path WAF shield, Zero-XSS pipeline |
| [Canadian Service Catalog](https://github.com/TitanHold/EyeEh/wiki/Canadian-Service-Catalog) | All 33 services (`schema_version: 2`), 3-shard schedule, Canadian region filters, Wave 1 probes |
| [Implementation Roadmap & Runbook](https://github.com/TitanHold/EyeEh/wiki/Implementation-Roadmap-and-Runbook) | Wave 1–4 execution runbook, rollback procedure, and live verification |
| [ADRs & Audits](https://github.com/TitanHold/EyeEh/wiki/Architecture-Decision-Records-and-Audits) | `ADR-001`–`ADR-010`, Multi-Gemini consensus, Wave 1 audit, `Gemini Neon (High)` Round-1 audit, and pending Opus slot |

## Git Format & Offline Verification

This repository uses **64-character SHA-256 Git object format** (`Git 2.41+`).

```powershell
python3 scripts/verify_repo.py
python3 scripts/verify_repo.py --check-wiki .wiki-work
python3 -m unittest discover -s tests -v
```

## Contact & Security

- **Security Advisories:** [GitHub Private Vulnerability Reporting](https://github.com/TitanHold/EyeEh/security/advisories/new) or `security@titanhold.ca` (see [SECURITY.md](SECURITY.md))
- **Direct Messaging:** `+1 (437) 332-1211` via Telegram ([`TitanHoldCA`](https://t.me/TitanHoldCA)) or Signal
