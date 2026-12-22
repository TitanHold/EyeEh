# Audit & Review Report: `TitanHold/EyeEh`

**Date:** 2026-12-22  
**Target Commit:** `main` (`HEAD`: `6f0affdc370999f4bfec442733864ef4b8bd355335ed964fbe690cc9244b7c52`, visibility: `PRIVATE`)  
**Edge Counterpart:** `cloudflare-edge-hardening/zones/eyeeh.ca.d/` (`00-base.json`, `eyeeh.json`)  
**Live Origins Verified:** `https://eyeeh.ca/`, `https://eyeeh.pages.dev/`, `https://data.eyeeh.ca/`

---

## 1. Executive Summary

**Overall Verdict:** Strong core Cloudflare Free-tier architecture paired with **2 High-severity live data-quality bugs**, **4 Medium-severity operational/CI/policy gaps**, and **3 Low-severity scalability/UX polish items**.

EyeEh cleanly implements a zero-Worker hot read plane (`eyeeh.ca` on pure-static Pages, `data.eyeeh.ca` on R2 + 44-path WAF allowlist + query-string stripping), strict zero-XSS vanilla JS rendering (`textContent`/`createElement`, strict CSP with `script-src-attr 'none'`), linear non-DTD XML tokenization, conservative D1 coalescing (`poll_cache` + delta-gated R2 writes + `quota_ledger`), and SHA-256 Git provenance.

At the same time, live production telemetry checks against `https://data.eyeeh.ca/` (archived in [`artifacts/live_telemetry_audit.json`](artifacts/live_telemetry_audit.json)) confirmed two defects that were also identified statically in code:
1. **20 of 26 Canadian ASNs permanently lack RIPEstat `routing-status` data** in `network-ca.json` due to a timestamp tie-break starvation bug in [`fetchDueCanadianNetworkHealth`](../src/adapters/network-health.ts#L957-L1005).
2. **`rogers` (`AS812`) repeatedly flips to `unknown` and reports ~`80%` 24-hour uptime** (`1–4` timeouts per `10`-check hour across `20` consecutive hours) due to `4000ms` RIPEstat `as-overview` timeouts in [`pollPlatformProbe`](../src/adapters/platform-probe.ts#L282-L331) and lacks an IODA/RIS contradiction cross-check on HTTP `200` `"announced":false` responses.

---

## 2. Verification & Live Evidence Summary

All captured logs are stored in [`logs/`](logs/verify_repo.log).

| Check / Command | Outcome | Observed Scope & Log |
| --- | --- | --- |
| `python3 scripts/verify_repo.py` | **PASS** (`0`) | [`logs/verify_repo.log`](logs/verify_repo.log) (`33` services, `11/11/11` shards, `ceh_waf_1=1073` chars, `0 wiki files checked`). |
| `python3 -m unittest discover -s tests -v` | **PASS** (`0`) | [`logs/unittest.log`](logs/unittest.log) (`29` tests, `OK`). |
| `python3 -O -m unittest discover -s tests` | **PASS** (`0`) | [`logs/unittest_opt.log`](logs/unittest_opt.log) (`29` tests, `OK`). |
| `node --test tests/ts/*.test.ts` | **PASS** (`0`) | [`logs/node_test.log`](logs/node_test.log) (`63` tests across `18` suites, `0` failures). |
| `python3 scripts/verify_live.py --dry-run` | **PASS** (`0`) | [`logs/verify_live_dry_run.log`](logs/verify_live_dry_run.log) (`22` probes planned). |
| `python3 scripts/verify_live.py --timeout 5` | **PASS** (`0`) | [`logs/verify_live.log`](logs/verify_live.log) (**Live production**: `22/22` `[PASS]`). |
| GitHub Actions (`CI` run `50945083110`) | **PASS** | [`logs/gh_repo_and_actions.log`](logs/gh_repo_and_actions.log) (`22s`). |
| GitHub Actions (`CodeQL` run `50945082944`) | **SKIPPED** | Skipped by `if: github.event.repository.private == false` ([`codeql.yml`](../.github/workflows/codeql.yml#L18)). |
| TypeScript (`tsc --noEmit`) | **NOT RUN** | No `node_modules/` installed locally; [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) does not run `tsc` or `cf deploy --dry-run`. |

---

## 3. Operating Invariants Compliance Matrix (`E1`–`E12`)

| ID | Invariant | Status | Notes & Evidence |
| --- | --- | --- | --- |
| `E1` | Zero-Worker hot read plane (`eyeeh.ca` Pages, `data.eyeeh.ca` R2, `301` `pages.dev`) | **PASS** | Verified live (`22/22` PASS). Static `site/` only; Worker `fetch()` returns `404` ([`src/index.ts`](../src/index.ts#L865-L876)). |
| `E2` | Route-less single-cron (`*/2 * * * *`) Worker, zero API tokens/secrets | **PASS** | [`cloudflare.config.ts`](../cloudflare.config.ts#L4-L29) and [`wrangler.jsonc`](../wrangler.jsonc#L3-L42): `workers_dev: false`, `preview_urls: false`. Optional `RADAR_API_TOKEN` active in prod for `network-ca.json`. |
| `E3` | Sharded polling, `4` concurrent, `4000ms` timeout, `body.cancel`, zero Workflows, fetch/byte bounds | **DRIFT (Doc)** | Concurrency/timeout/cancel/zero-Workflows enforced. Schema v4 runs `20/19/18` shard fetches (`29/26/25` max subreqs, peaking `39/38/37` with breaches — under Workers Free `50`, above [`AGENTS.md`](../AGENTS.md#L19) `<=12`/`<=24` spec). See [`artifacts/catalog_and_shard_metrics.json`](artifacts/catalog_and_shard_metrics.json). |
| `E4` | Edge cache-busting, RFC 9111 `Cache-Control` (no `s-maxage`), `44`-path WAF lock | **PASS** | Live headers, query-collapse `HIT`, and `403` unknown-path shield pass. No `s-maxage` anywhere. |
| `E5` | Coalesced D1 + `poll_cache`, delta-gated R2 `put()` (no `list()`), `quota_ledger` | **PASS** | [`quota_ledger`](../migrations/d1/0001_init.sql#L78-L85) + [`poll_cache`](../src/index.ts#L570-L635) active. Minor retention index and throw-reconcile caveats (L2). |
| `E6` | HTTPS `:443` allowlist, max `1` redirect, `<= 512 KB` body cap, `429` backoff, non-DTD XML | **PARTIAL** | SSRF, `1`-hop redirect, backoff, and linear XML parser enforced. [`MAX_LARGE_CATALOG_BYTES`](../src/quarantine-fetch.ts#L11) (`3 MiB`) exceeds `E6` `<= 512 KB` cap (M2). |
| `E7` | Zero-XSS pipeline, HTML stripping, sandboxed SVG/R2 CSP, `textContent`-only DOM | **PASS** | Enforced end-to-end; live CSP/headers verified (`default-src 'none'; sandbox` on `data.eyeeh.ca`; `script-src-attr 'none'` in [`_headers`](../site/_headers#L3)). |
| `E8` | Edge hardening & `ceh_*` preservation | **MINOR DRIFT** | Live `ceh_waf_1..4`, `ceh_hdr_1..2`, `ceh_rw_eyeeh_strip_qs`, `ceh_cache_eyeeh_data` active. Repo helper [`render_edge_rules.py`](../scripts/render_edge_rules.py) drifted behind `cloudflare-edge-hardening/zones/eyeeh.ca.d/eyeeh.json`; `eyeeh.json` enables `allow_options: true` (`OPTIONS` returns `204`). |
| `E9` | RUM disabled globally + Web Analytics + `>= 60s` hidden-aware UI polling | **PASS** | `eyeeh.js` obeys backoff, jitter, `document.hidden` pause, simple `GET`s. Minor `network.js` visibility optimization (L3). |
| `E10` | Direct platform probes, structured `401`/`403` verification, `429` non-outage, contact policy | **DRIFT (Doc/Test)** | [`AGENTS.md`](../AGENTS.md#L61) still cites `rogers AS812` as `official_link_only` despite `33/33` `platform_probe` telemetry; contacts compliant (`+1 (437) 332-1211`, `security@titanhold.ca`). |
| `E11` | Zero raw IDs, SHA-256 Git, pinned actions, `allowScripts`, LF/UTF-8 | **PARTIAL** | Clean ID placeholders, pinned SHAs, `"allowScripts": ["workerd", "esbuild"]`. Missing `package-lock.json` prevents deterministic `npm ci` (M4). |
| `E12` | Protected title restriction | **PASS** | [`verify_repo.py`](../scripts/verify_repo.py#L788-L789) enforces regex ban across all checked repo files; zero violations observed. |

---

## 4. Detailed Findings

### High Severity

#### [H1] RIPEstat `routing-status` Tie-Break Starvation Permanently Excludes 20 of 26 Canadian ASNs
* **Locations:** [`fetchDueCanadianNetworkHealth`](../src/adapters/network-health.ts#L957-L1005)
* **Mechanism:** Every 2 hours (`CADENCE_RIPESTAT_ASN_MS`), stale ASNs are sorted ascending by `last_ripestat_at_ms`, sliced to `batch = staleAsns.slice(0, 3)`, and all `3` ASNs receive the **exact same timestamp** `row.last_ripestat_at_ms = nowMs` upon `as-overview` completion (or failure). Only `entry === batch[0]` fetches RIPEstat `routing-status` (`v4_prefixes_ris`, `v6_prefixes_ris`, `ris_peers_v4_seeing`, `ris_peers_v4_total`). Because all `3` share an identical `last_ripestat_at_ms`, two hours later `ta - tb === 0` preserves static [`canadian-networks.json`](../config/canadian-networks.json) order—so only `batch[0]` indices ever receive `routing-status`, while indices `1, 2 mod 3` (plus `0` after partial timeout/skip alignment) are permanently starved.
* **Live Production Evidence (`2026-12-22T19:54Z`, [`artifacts/live_telemetry_audit.json`](artifacts/live_telemetry_audit.json)):**
  * Only **`6 / 26` ASNs** have populated RIS routing-status fields (`AS5769` idx `6`, `AS11260` idx `9`, `AS32277` idx `12`, `AS1403` idx `15`, `AS7794` idx `18`, `AS27299` idx `24` — every single one a multiple of `3`).
  * **`20 / 26` ASNs remain `null`**, including Canada's core networks (`AS812` Rogers, `AS6327` Shaw, `AS577` Bell Canada, `AS852` TELUS, `AS5645` TekSavvy, `AS14593` Starlink, `AS6509` CANARIE), blinding both the `< 60%` RIS peer outage detector and RIS contradiction safeguard in [`deriveIspStatus`](../src/adapters/network-health.ts#L165-L215).
* **Recommendation:** Track `routing_status` freshness separately (or stagger `last_ripestat_at_ms` by rotating sort preference toward whichever ASN has stale/null RIS `routing-status`, or refresh `routing-status` in an independent rotating pointer).

#### [H2] `rogers` (`AS812`) Suffers Chronic RIPEstat `4000ms` Timeouts in Production and Lacks IODA/RIS Contradiction Guard
* **Locations:** [`config/services.json`](../config/services.json#L1668-L1682), [`pollPlatformProbe`](../src/adapters/platform-probe.ts#L230-L331), [`FETCH_TIMEOUT_MS`](../src/quarantine-fetch.ts#L12), [`quarantine-and-adapters.test.ts`](../tests/ts/quarantine-and-adapters.test.ts#L365)
* **Mechanism & Live Production Evidence ([`artifacts/live_telemetry_audit.json`](artifacts/live_telemetry_audit.json)):**
  1. On live `https://data.eyeeh.ca/v1/status.json` (`2026-12-22T19:54:33Z`), **`rogers` was the sole non-operational service (`status: "unknown"`, `"RIPEstat telemetry timeout (AS812 route status unverified)"`)**.
  2. In `rogers`'s live `24h` rollup (`20` active hours from `00:00Z` to `19:00Z`), **all 20 hours logged `1–4` `unknown` timeouts out of `10` checks per hour**, pushing `rogers` to `uptime_24h_pct: 80` (`60%` in `19:00Z`) and marking every sparkline bar `unknown` even when Rogers had zero outage. Third-party RIPEstat `as-overview` latency frequently exceeds `4000ms`.
  3. Unlike [`deriveIspStatus`](../src/adapters/network-health.ts#L159-L180), [`pollPlatformProbe`](../src/adapters/platform-probe.ts#L282-L331) only shields timeouts/`429`/`5xx`/network errors under `isThirdPartyTelemetryError`; a clean HTTP `200` RIPEstat response with `"announced": false` is **not** cross-checked against IODA or RIPE RIS peers before escalating to `major_outage` after 2 checks.
  4. `config/services.json` probes `AS812` only (no `secondary_url` for `AS6327`), even though [`quarantine-and-adapters.test.ts`](../tests/ts/quarantine-and-adapters.test.ts#L365) is named `"monitors rogers AS812 + AS6327 via dual-ASN RIPEstat BGP route-announcement probe"`.
* **Recommendation:** Either revert `rogers` to `official_link_only` (aligned with `E10` + the dedicated `/network/` tracker which already monitors `AS812` & `AS6327` with multi-source IODA + RIS contradiction guards), or derive `rogers` service state from the multi-source network health state rather than a raw `4s` single-endpoint RIPEstat `as-overview` poll on the `6m` service loop.

---

### Medium Severity

#### [M1] Vendor Advisory Conditional `GET` Headers Never Supplied (`23` Feeds Uncached Every Cycle)
* **Locations:** [`runPollTick`](../src/index.ts#L309-L314), [`pollVendorAdvisory`](../src/adapters/vendor-advisories.ts#L305-L323), [`persistVendorAdvisories`](../src/d1-ledger.ts#L1006-L1101)
* **Mechanism:** `pollVendorAdvisory` accepts `options.etag` / `options.lastModified` and `persistVendorAdvisories` implements a `res.notModified` fast path, yet `src/index.ts` invokes `pollVendorAdvisory(svc, { nowMs, fetchImpl })` without loading or storing per-advisory validators (e.g., in `feed_sync_state`). Every `6`-minute cycle downloads all `23` vendor status/Atom feeds in full (`~5,520` full downloads/day). Furthermore, whenever an authoritative JSON feed returns `200` with `0` active incidents, [`persistVendorAdvisories`](../src/d1-ledger.ts#L1075-L1101) still appends a D1 `UPDATE incidents ... WHERE resolved_at_ms IS NULL` statement unconditionally.
* **Recommendation:** Track `adv:<slug>` rows in `feed_sync_state` (`etag`, `last_modified`, `content_sha256`), pass them to `pollVendorAdvisory`, skip `UPDATE incidents` when `openAdvisorySlugs` has no active rows for that slug, and short-circuit on matching body SHA-256.

#### [M2] Breach Catalog `3 MiB` Cap Exceeds `E6` (`<= 512 KB`) & Free CPU Headroom; RansomLook Enriches Only Top `3` Leaks
* **Locations:** [`MAX_LARGE_CATALOG_BYTES`](../src/quarantine-fetch.ts#L11), [`fetchDueCanadianBreachFeeds`](../src/adapters/breach-feeds.ts#L800-L808), [`parseRansomLookLeaksList`](../src/adapters/breach-feeds.ts#L494-L535)
* **Mechanism:**
  * `hibp_ca`, `cisa_kev`, and `xposedornot_ca` raise `maxBytes` to `3,145,728` bytes (`3 MiB`), exceeding `E6`'s `<= 512 KB` streaming body limit ([`AGENTS.md`](../AGENTS.md#L39)) and increasing full-payload `JSON.parse()` CPU pressure against the Workers Free `10 ms` CPU budget (partially mitigated by conditional `304` handling and SHA-256 dedup — confirmed live where `xposedornot_ca` returned `304`).
  * `parseRansomLookLeaksList` sorts the top `30` Canadian entries by `id DESC`, and the enrichment loop (`i < MAX_RANSOMLOOK_DETAILS_PER_SYNC` = `3` at lines `852–874`) **always fetches indices `0..2`** whenever the global leak list SHA changes—re-fetching already enriched top-3 IDs while `candidates[3..29]` never receive record counts or exposed data classes (confirmed live: `15` of `17` `ransomlook_leaks` entries in `breaches.json` carry `data_classes: []` and no `pwn_count`; only `rlook:4577` and `rlook:4559` were enriched).
* **Recommendation:** Use lighter/incremental endpoints if available for large catalogs (or update `E6` explicitly after measuring Workers trace CPU time), and track already-enriched RansomLook IDs (filtering out IDs whose D1 row already has populated `pwn_count`/`data_classes` or tracking cursor in `feed_sync_state`) so `MAX_RANSOMLOOK_DETAILS_PER_SYNC` backfills all `30` entries over consecutive syncs.

#### [M3] `platform_probe` Incidents Split Across `major_outage` <-> `partial_outage` Transitions
* **Locations:** [`pollPlatformProbe`](../src/adapters/platform-probe.ts#L463-L472), [`toUpdatedStateRow`](../src/index.ts#L155-L163)
* **Mechanism:** When a `platform_probe` outage starts or shifts severity (e.g., AWS both `ca-central-1` and `ca-west-1` failing -> `major_outage`, then one recovering -> `partial_outage`), `toUpdatedStateRow` sets `last_changed_at_ms = lastCheckedAtMs` because `prev.status !== result.status`. On the next check (`pollPlatformProbe`), `outageAnchorMs` uses `prevState.last_changed_at_ms`, producing a new `vendorIncidentId = "probe-" + Math.trunc(outageAnchorMs / 60_000)` and causing [`persistShardResults`](../src/d1-ledger.ts) to close the first incident and insert a second incident for the same continuous outage.
* **Recommendation:** Pass the active open `platform_probe` incident (or its `started_at_ms`) into `pollPlatformProbe`, or reuse the existing open `probe-*` `incident_id` whenever an unresolved `platform_probe` incident already exists for that slug.

#### [M4] Edge Helper Script Drift & CI / Supply-Chain Reproducibility Gaps
* **Locations:** [`render_edge_rules.py`](../scripts/render_edge_rules.py#L511-L555), [`wave4_cutover.sh`](../scripts/wave4_cutover.sh), `cloudflare-edge-hardening/zones/eyeeh.ca.d/eyeeh.json`, [`package.json`](../package.json), [`tsconfig.json`](../tsconfig.json#L11), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml#L18)
* **Findings:**
  1. **Dual Edge Tooling Drift:** Production `eyeeh.ca` edge rules are now generated via `cloudflare-edge-hardening/zones/eyeeh.ca.d/eyeeh.json` (including `ceh_cache_eyeeh_pages`, `http.request.uri.query ne ""` transform condition, and `"allow_options": true` so `OPTIONS` preflights return HTTP `204`, verified in [`artifacts/live_telemetry_audit.json`](artifacts/live_telemetry_audit.json)). EyeEh's own [`render_edge_rules.py`](../scripts/render_edge_rules.py) / [`wave4_cutover.sh`](../scripts/wave4_cutover.sh) are legacy `titanhold.ca` artifacts (hardcode `ceh_waf_5`, omit `ceh_cache_eyeeh_pages`). [`AGENTS.md`](../AGENTS.md#L53) `E8` phrasing (`GET`/`HEAD` lock) should explicitly document `allow_options: true`.
  2. **Unpinned Lockfile & Missing CI Typecheck:** [`package.json`](../package.json) declares `devDependencies` (`"cf": "^1.1.0"`, `"wrangler": "^4.173.1"`) with **no `package-lock.json`**, preventing reproducible `npm ci` supply-chain installs under `E11`. [`tsconfig.json`](../tsconfig.json#L11) sets `"types": []` with no `typescript` / `@types/node` dependency, and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs `node --test` (type-stripping) and Python tests without running `tsc --noEmit` or `cf deploy --dry-run`.
  3. **CodeQL Inactive:** [`.github/workflows/codeql.yml`](../.github/workflows/codeql.yml#L18) skips on private repos (`EyeEh` is currently `PRIVATE`).
* **Recommendation:** Deprecate or remove legacy `render_edge_rules.py`/`wave4_cutover.sh` in favor of `cloudflare-edge-hardening`; commit a verified `package-lock.json` (`npm ci --allow-scripts=workerd,esbuild` after advisory checks); install `typescript` + `@types/node` (or run strict `tsc --noEmit` on `src/` in CI); and document `allow_options: true` in `E8`.

---

### Low Severity

#### [L1] `AGENTS.md` `E3` / `E10` & Subrequest Math Comment Drift
* **Locations:** [`AGENTS.md`](../AGENTS.md#L19), [`src/index.ts`](../src/index.ts#L392), [`scripts/verify_repo.py`](../scripts/verify_repo.py#L125)
* **Details:**
  * [`AGENTS.md`](../AGENTS.md#L19) specifies `<= 12` external fetches (`<= 24` subrequests) and `<= 128 KB` caps, whereas Schema v4 runs `20` / `19` / `18` service/advisory fetches per shard (`29` / `26` / `25` worst-case subrequests since [`pollPlatformProbe`](../src/adapters/platform-probe.ts#L123) sets `maxRedirects: 0` and advisories set `maxRedirects: 1`) plus `:00`/`:02`/`:04` breach batches (`+10`/`+12`/`+12` = `39`/`38`/`37`, safely under Workers Free `50`; [`verify_repo.py`](../scripts/verify_repo.py#L125) sets `MAX_EXTERNAL_FETCHES_PER_SHARD = 30`). Note [`src/index.ts`](../src/index.ts#L392) slightly miscounts Shard 1 as `28` instead of `26` (and ignores `:00` being Shard 0 with `29 + 10 = 39` vs `:02` Shard 1 with `26 + 12 = 38`).
  * [`AGENTS.md`](../AGENTS.md#L61) still uses `rogers AS812` as an `official_link_only` example while `services.json` defines `33/33` `platform_probe`.

#### [L2] Network / D1 / Cron Scalability & Quota Guard Edge Cases
* **Locations:** [`fetchDueCanadianNetworkHealth`](../src/adapters/network-health.ts#L832-L848), [`pruneRetentionTick`](../src/d1-ledger.ts#L679-L713), [`0001_init.sql`](../migrations/d1/0001_init.sql#L93-L94), [`0003_advisories_ai_breaches.sql`](../migrations/d1/0003_advisories_ai_breaches.sql#L7), [`runPollTick`](../src/index.ts#L196-L225)
* **Details:**
  1. **RIPE Atlas Unpaginated `page_size=500`:** Live `network-ca.json` reported `372` connected + `66` disconnected probes (`438` total). Any growth past `500` connected Canadian probes silently truncates ASN probe totals without following `next`.
  2. **Retention Pruning Table Scans & Missing SQL `CHECK`:** `pruneRetentionTick` deletes `state_transitions WHERE observed_at_ms < ?1` and `breaches WHERE source NOT IN ('hibp', 'xposedornot') AND reported_at_ms < ?1` without dedicated indexes on `(observed_at_ms)` (`idx_transitions_slug_time` leads with `slug`) or `(source, reported_at_ms)`. `quota_ledger.ai_calls` lacks a DDL `CHECK (ai_calls <= 25)` constraint matching `d1_reads`/`d1_writes`/`r2_class_a` (only guarded in app SQL `WHERE`).
  3. **Mid-Tick Exception Reconciliation & Idle Windows:** `runPollTick` does not wrap [`adjustQuotaDelta`](../src/index.ts#L836-L845) in `try/finally` (safe fail-closed ceiling, though an exception mid-tick after heavy reads does not reconcile the delta). On even-minute schedules, ticks `:06`, `:08`, and `:10` perform no breach or network work (`needBreaches` stops at `:05`, `isNetworkWindow` starts at `:12`), and `isNetworkWindow` skips `:16/:30/:46` rather than `minuteOfHour % 15 <= 1` (`:15/:30/:45` edge).

#### [L3] Frontend UX, Copy, & Accessibility Polish
* **Locations:** [`eyeeh.js`](../site/assets/js/eyeeh.js#L159-L163), [`network.js`](../site/assets/js/network.js#L538-L542), [`eyeeh.css`](../site/assets/css/eyeeh.css#L1448-L1479), [`breaches/index.html`](../site/breaches/index.html#L55), [`security.txt`](../site/.well-known/security.txt#L2), [`SECURITY.md`](../SECURITY.md#L7)
* **Details:**
  * [`PROBE_SCOPE_NOTES.aws`](../site/assets/js/eyeeh.js#L159-L163) describes only `ca-central-1 (Montreal)` and omits `ca-west-1` (Calgary).
  * Filtering [`renderIncidents`](../site/assets/js/eyeeh.js#L2580-L2583) in `"all"` (`90d` archive) scope with status `"operational"` matches historical resolved incidents for services whose current status is `"operational"` because of `(!svc || svc.status !== state.filters.status)`.
  * [`network.js`](../site/assets/js/network.js#L984-L995) `visibilitychange` waits another full 5-minute interval when returning to a stale tab instead of triggering an immediate check like `eyeeh.js`, and [`radar.status === "error"`](../site/assets/js/network.js#L538-L542) lacks the fallback external Radar dashboard links shown in `token_required`.
  * [`eyeeh.css`](../site/assets/css/eyeeh.css#L1448-L1479) `24h` sparkline `<button>` elements (`18px` height, `2px` gap) fall short of WCAG 2.2 SC 2.5.8 (`24x24px` target minimum / spacing).
  * Minor parity items: [`site/breaches/index.html`](../site/breaches/index.html#L55) omits `lang-switch` class; [`security.txt`](../site/.well-known/security.txt#L2) and HTML footers reference org `TitanHold/.github` `SECURITY.md`, while [`SECURITY.md`](../SECURITY.md#L7) lists `TitanHold/EyeEh/security/advisories/new` (inactive while private); and `TitanHold/EyeEh.wiki.git` exists yet [`verify_repo.py`](../scripts/verify_repo.py) checked `0 wiki files` (no local sibling wiki directory).

---

## 5. Recommended Remediation Order

1. **Fix `network-health.ts` RIS `routing-status` rotation (`H1`)** so all `26` Canadian ASNs populate and maintain `v4_prefixes_ris` / `ris_peers_v4_*`.
2. **Stabilize or decouple `rogers` (`H2`)** by switching `rogers` either back to `official_link_only` (letting `/network/` own multi-source `AS812` + `AS6327` health) or reading `network_isp_state` with IODA/RIS contradiction guards instead of a `4s` RIPEstat poll on the `6m` service cron.
3. **Wire `feed_sync_state` caching for the `23` vendor advisory feeds (`M1`)** and incremental backfill cursoring for `ransomlook_leaks` (`M2`).
4. **Preserve open `platform_probe` `incident_id` across `major_outage` <-> `partial_outage` severity transitions (`M3`)**.
5. **Lock dependencies & CI (`M4`)**: add `package-lock.json` + TypeScript typecheck in CI, clean up legacy edge scripts (`render_edge_rules.py` / `wave4_cutover.sh`), and sync `AGENTS.md` `E3`/`E6`/`E8`/`E10` wording to match production reality.
