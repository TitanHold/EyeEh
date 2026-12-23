# EyeEh

> [!WARNING]
> **Schema v4 Dual-Signal Advisories, Workers AI & Breaches Tracker:** Service catalog (`schema_version: 4`), private D1 schema (`eyeeh-db` migrations `0001`–`0008`), private R2 bucket (`eyeeh-snapshots`, `44` allowlisted paths), sharded `eyeeh-poller` Worker (`src/`) with Workers AI (`@cf/ibm-granite/granite-4.0-h-micro`, `<= 25 calls/day`), pure-static Zero-XSS dashboard (`site/`), and Canadian entity breaches feed (`/v1/breaches.json`).

**EyeEh** (`https://eyeeh.ca`) is a zero-cost (`\$0/month` on Cloudflare Free tier) public status page monitoring **33 essential web services** for Canadian business operations — directly probing publicly documented platform/API/OIDC/gateway endpoints (never externally hosted status pages or marketing homepages), retaining official vendor status links for visitors, and publishing ASN, BGP prefix, IP-range feed, authoritative DNS, and TLS target metadata.

## Zero-Worker Hot Read Architecture

- **Frontend (`eyeeh.ca`):** Pure-static Cloudflare Pages (`site/`), zero `_worker.js` or `functions/`, `0` Worker invocations on public traffic.
- **Data Plane (`data.eyeeh.ca`):** R2 Custom Domain (`eyeeh-snapshots`) protected by `ceh_waf_1` 44-path allowlist (11 static artifacts incl. `/rss.xml`, `/v1/breaches.json`, `/breaches.xml`, `/v1/network-ca.json`, `/network.xml` + 33 SVG badges), query-string stripping, and RFC 9111 `Cache-Control` (`stale-while-revalidate` without `s-maxage`).
- **Poller (`eyeeh-poller`):** Route-less single-cron (`*/2 * * * *`) Worker combining **33/33 actively monitored services** (`32` direct `platform_probe` API/OIDC/gateway endpoints + `1` RIPE NCC RIPEstat BGP route-announcement probe for Rogers `AS812`; `AS6327`/`AS3602` in network metadata), dual-signal official vendor status-page advisories (`23` feeds, strictly isolated from probe status), event-driven Workers AI outage analysis (`@cf/ibm-granite/granite-4.0-h-micro`, `<= 25/day`), a dedicated `/network/` tracker aggregating **26 Canadian ISP & infrastructure ASNs**, `.ca` DoH DNS/DNSSEC probes, PeeringDB Canadian IXPs, RIPE Atlas probes, IODA outage telemetry, and optional Cloudflare Radar reports (CC BY-NC 4.0), and a dedicated `/breaches/` tracker pulling 10 structured leak, ransomware, breach & advisory feeds (`cyber.gc.ca`, `oipc.ab.ca`, HIBP CC BY 4.0, XposedOrNot, Ransomfeed Canada, `ransomware.live`, CIRCL RansomLook, `databreaches.net`, `therecord.media`, CISA KEV) with cross-source deduplication (`corroborated_by`).

## Repository Layout

| Path | Description |
| :--- | :--- |
| [`AGENTS.md`](AGENTS.md) | `E1`–`E12` operating invariants, quota budgets, and security contracts |
| [`config/services.json`](config/services.json) | All 33 monitored services (`schema_version: 4`), direct probe endpoints, ASNs/prefixes/NS, and 3-shard schedule |
| [`config/canadian-networks.json`](config/canadian-networks.json) | 26 Canadian ISP & infrastructure ASNs and `.ca` DoH resolvers |
| [`src/`](src/) | Route-less Cloudflare Worker poller, quarantined fetch/XML parser, D1 ledger, and JSON/Atom/RSS/SVG artifact publishers |
| [`site/`](site/) | Pure-static WCAG 2.2 AA Zero-XSS dashboard (`/`), `/network/`, `/breaches/`, `/region-unavailable/`, and `404.html` |
| [`migrations/d1/`](migrations/d1/) | D1 SQLite schema migrations (`0001`–`0008`) |
| [`scripts/`](scripts/) | Offline invariant verifier (`verify_repo.py`) and geo-aware live smoke checker (`verify_live.py`) |
| [`SECURITY.md`](SECURITY.md) | Coordinated vulnerability disclosure policy |

## Git Format & Offline Verification

This repository uses **64-character SHA-256 Git object format** (`Git 2.41+`).

```bash
python3 scripts/verify_repo.py
npm run typecheck
node --test tests/ts/*.test.ts
python3 -m unittest discover -s tests -v
python3 scripts/verify_live.py --dry-run
```

## Contact & Security

- **Security Advisories:** [GitHub Private Vulnerability Reporting](https://github.com/TitanHold/EyeEh/security/advisories/new) or `security@titanhold.ca` (see [SECURITY.md](SECURITY.md))
- **Direct Messaging:** `+1 (437) 332-1211` via Telegram ([`TitanHoldCA`](https://t.me/TitanHoldCA)) or Signal
