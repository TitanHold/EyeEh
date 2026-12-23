# EyeEh Operating Invariants (`E1`–`E12`)

Every contributor, maintainer, and automated agent working on **EyeEh** (`https://github.com/TitanHold/EyeEh`) MUST uphold these 12 invariants without exception:

1. **`E1` — Zero-Worker Hot Read Plane:**
   - `eyeeh.ca` is served from pure-static Cloudflare Pages project `eyeeh` (`site/`), with **zero** `_worker.js` and **zero** `functions/` directories.
   - `eyeeh.pages.dev` issues a `301` redirect to `https://eyeeh.ca/`.
   - `data.eyeeh.ca` is an R2 Custom Domain on bucket `eyeeh-snapshots` with `r2.dev` disabled, `minTLS: "1.3"`, and Smart Tiered Cache ON.
   - Public traffic triggers **0** Worker invocations on `eyeeh.ca` and `data.eyeeh.ca`. Note: R2 custom domains serve HTTP/1.1 and HTTP/2 only.
   - Public breach tips use an isolated write/triage Worker (`eyeeh-breach-intake`, `intake.eyeeh.ca`, `workers/breach-intake/`) with 0 crons and its own D1 database (`eyeeh-breach-intake`).
   - Centralized entity impact & legal litigation intelligence (`/intelligence/`) runs via scheduled GitHub Actions (`intelligence-sync.yml`, 0 Cloudflare Crons) syncing metadata-only snapshots into `eyeeh-entities` D1 and `site/assets/data/` (zero full-text judgment mirroring; CanLII ToS compliant).

2. **`E2` — Route-less Single-Cron Poller:**
   - Worker `eyeeh-poller` has `workersDev: false`, `previewUrls: false`, **zero** HTTP routes or custom domains, and **zero** Cloudflare API tokens or third-party secrets.
   - Uses **1 Cron Trigger** (`*/2 * * * *`), staying strictly within the shared Cloudflare account's 5-Cron Free-tier limit.

3. **`E3` — Sharded Polling & Free-Tier Compute Bounds:**
   - `33` services are partitioned across `3` deterministic shards of `11` services per tick (`6`-minute full cycle).
   - Max `4` concurrent outbound fetches (of Cloudflare's `6` simultaneous connection limit), each with `AbortSignal.timeout(4000)`.
   - Mandatory `await res.body?.cancel()` on unused, `304`, non-`200`, or oversized response bodies.
   - Each shard performs `20`/`19`/`18` service + advisory fetches (`<= 40` worst-case external subrequests including scheduled `:00`/`:02`/`:04` breach or `:12`–`:58` network batches and redirect hops, within the `50` subrequest cap); probe lightweight documented platform/API/OIDC/gateway endpoints directly with `<= 128 KB` streaming probe caps (`<= 512 KB` advisories) so parsing stays inside the `10 ms` Free CPU limit.
   - **Zero** Cloudflare Workflows (to avoid the `3,000` steps/day Free-tier cap).

4. **`E4` — Edge Cache-Busting, RFC 9111 `Cache-Control` & Random-Path `404` R2 Class B Shield:**
   - `http_request_transform` strips query strings on `data.eyeeh.ca`.
   - Cache Rule sets `cache: true`, Ignore Query String, and `edge_ttl.mode: "respect_origin"` (never `override_origin`, which enforces a 2-hour floor on Free plans).
   - **Never** include `s-maxage` alongside `stale-while-revalidate` (per RFC 9111 §4.2.4, `s-maxage` disables `stale-while-revalidate`):
     - `/v1/status.json`, `/feed.xml`, & `/rss.xml`: `"public, max-age=60, stale-while-revalidate=300, stale-if-error=86400"`
     - `/v1/history-24h.json`, `/v1/history-90d.json`, `/v1/incidents.json`, `/v1/catalog.json`, `/v1/breaches.json`, `/breaches.xml`, `/v1/network-ca.json`, `/network.xml`, & `/badges/*.svg`: `"public, max-age=300, stale-while-revalidate=900, stale-if-error=86400"`
   - Exact 44-path allowlist in `ceh_waf_1` blocks unknown paths at WAF Phase 1 with `0` R2 Class B reads (11 static artifacts incl. `/rss.xml`, `/breaches.xml`, `/v1/network-ca.json`, `/network.xml` + 33 `/badges/<slug>.svg`).
   - `eyeeh-breach-intake` (`intake.eyeeh.ca`) enforces its own daily `intake_quota_ledger` circuit breaker (`submissions <= 250/day`, `d1_writes <= 2,500/day`) so public write traffic cannot impact shared-account Free-tier limits.
   - `\$1` Cloudflare account budget alert serves as the R2 overage backstop.

5. **`E5` — Coalesced D1 & Delta-Gated R2 Shared-Account Circuit Breakers:**
   - No raw per-poll rows. Coalesce into `service_state`, `hourly_rollups`, `state_transitions`, `incidents`, and `daily_rollups`.
   - SHA-256 delta-gated R2 `put()` only; **zero** `R2.list()`.
   - Authoritative `quota_ledger` caps EyeEh at `d1_writes <= 25,000/day`, `d1_reads <= 500,000/day`, `r2_class_a <= 5,000/day`, and `ai_calls <= 25/day` (`@cf/ibm-granite/granite-4.0-h-micro`) using actual `meta.rows_read` / `meta.rows_written` so shared-account Free limits cannot impact other services.

6. **`E6` — Strict Upstream Fetch & Parser Quarantine:**
   - Static HTTPS port-443 vendor allowlist; no IP literals, RFC 1918, link-local, or ULA addresses.
   - `redirect: "manual"` with at most 1 allowlisted HTTPS hop.
   - `<= 512 KB` default streaming byte cap (`<= 3 MiB` strictly for conditional-`GET` cached bulk JSON breach catalogs `hibp_ca`, `cisa_kev`, `xposedornot_ca`), zero auth/cookie headers, `User-Agent: EyeEh-StatusMonitor/1.0 (+https://eyeeh.ca)`.
   - `429` / `Retry-After` exponential backoff (`6m -> 18m -> 60m`).
   - Linear non-DTD XML token parser capped at 20 entries per feed.

7. **`E7` — Zero-XSS Output Pipeline:**
   - Strip all HTML at ingestion into length-capped plain text (`title <= 160`, `summary <= 400`).
   - Validate incident links match `https://` + vendor `allowed_hosts`.
   - SVG badges render strictly from hardcoded vendor display names + fixed status enum with `Content-Security-Policy: default-src 'none'; sandbox` and `X-Content-Type-Options: nosniff`.
   - Atom `<summary type="text">` only (no raw `CDATA`).
   - Dashboard UI loads only `<script src="/assets/js/eyeeh.js" defer></script>` (zero inline scripts, styles, or event handlers) and uses `textContent` / `createElement` exclusively — zero `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, or `eval`.

8. **`E8` — `eyeeh.ca` Edge Hardening & `ceh_*` Preservation:**
   - Never exceed the Cloudflare Free-plan 5-rule custom WAF cap or overwrite live zone rulesets without a verified backup.
   - Use scoped `eyeeh.ca` zone edge-hardening configuration + live ruleset backup + `cf rulesets entrypoint replace --validate-only`, preserving `ceh_waf_1..4`, `ceh_hdr_1..2`, `ceh_cfg_1` (`disable_rum: true`), `ceh_rw_eyeeh_strip_qs`, `ceh_cache_eyeeh_data`, `ceh_redir_www_to_root`, and `ceh_rl_1`.
   - Add `data.eyeeh.ca` `GET`/`HEAD`/`OPTIONS` (`allow_options: true` CORS preflight) + 44-path lock to `ceh_waf_1`, `skip_hosts` to `ceh_waf_2..4`, and `ceh_hdr_2` ordered after `ceh_hdr_1` setting `Cross-Origin-Resource-Policy: cross-origin`, `Access-Control-Allow-Origin: *`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'; sandbox`, and `Referrer-Policy: no-referrer`.
   - `ceh_waf_5` enforces Canada-only access (exempting regional notice/CSS/discovery paths) and strict path allowlists for `intake.eyeeh.ca` (and `eh.eyeeh.ca` when present). `ceh_hdr_4` sets `Cross-Origin-Resource-Policy: cross-origin` and strict security headers on `intake.eyeeh.ca` (`ceh_hdr_3` covers `eh.eyeeh.ca/deployer/*`).

9. **`E9` — RUM & Frontend Poll Hygiene:**
   - Preserve `ceh_cfg_1` `disable_rum: true`.
   - Dedicated `auto_install: false` Pages Web Analytics site via `build_config`-only PATCH + fresh deploy + cookieless disclosure.
   - Auto-refresh `>= 60s` with jitter + `document.hidden` pause; simple `GET` only with zero CORS preflights.

10. **`E10` — IP, Trademark, ToS & Contact Policy:**
   - Direct `platform_probe` endpoints only (never externally hosted status pages or bare marketing homepages), retaining `official_status_url` as visitor links. All `33` catalog services use `platform_probe` (`32` direct probes + `rogers` monitored via RIPEstat/IODA BGP telemetry); any `401`/`403` liveness probe MUST verify structured vendor `Content-Type` or body markers so generic CDN WAF HTML `403`s fail cleanly, while any `official_link_only` fallback entry is never probed or shown as an outage. `429` rate limits back off and are not outages; zero Downdetector scraping; no redistributed vendor logos; explicit non-affiliation disclaimer.
    - Public contact: `+1 (437) 332-1211` (Telegram `TitanHoldCA` / Signal) and `security@titanhold.ca` only.

11. **`E11` — Zero Raw IDs, SHA-256 Git & Supply-Chain Hygiene:**
    - `cloudflare.config.ts` + placeholder `wrangler.jsonc` (`<D1_DATABASE_ID>`).
    - 64-character SHA-256 Git format + `actions/checkout@v7` pinned by full SHA.
    - BOM-free UTF-8 + LF (`\n`); `gh api advisories` pre-check; `"allowScripts": ["workerd", "esbuild"]`.

12. **`E12` — Protected Title Restriction:**
    - Never refer to Andrew Paolucci with the legally protected Canadian title or any compound variant anywhere in the repository, wiki, code, comments, or metadata.
