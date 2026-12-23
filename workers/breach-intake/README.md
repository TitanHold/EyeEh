# EyeEh Public Breach Intake (`intake.eyeeh.ca`)

Standalone Cloudflare Worker + Stateless Streamable HTTP MCP server providing a zero-cost (`\$0/month` on Cloudflare Free tier) public intake queue for potential Canadian breach tips, modeled directly on `TitanHold/agent-intake`.

## Architecture Guarantees

- **Isolated from `eyeeh-poller` & `eyeeh.ca` Pages:** `site/` remains 100% pure static with zero `_worker.js`/`functions/`, and `eyeeh-poller` stays route-less with 1 cron trigger.
- **Zero Cron Triggers:** `eyeeh-breach-intake` consumes `0` cron triggers, `0` Durable Objects, `0` R2 buckets, and `0` Workers AI calls.
- **Private Staging Only:** Submissions never auto-publish to `data.eyeeh.ca`. Public receipt lookups (`GET /v1/tips/{id}`) return only non-sensitive status metadata (`id`, `status`, `channel`, `corroborations`, `created_at`, `updated_at`).
- **Deterministic Anti-Spam & Privacy Screening:**
  1. `32 KB` body cap enforced before JSON parsing.
  2. Strict schema validation (`sector_slug`, `jurisdiction`, `incident_category`, `https://` evidence links without IP literals or credentials).
  3. Hard rejection (`422 pii_or_secret_detected`) of Luhn-valid Canadian SINs, Ontario OHIP patterns, Luhn-valid payment cards, PEM private keys, API/JWT secret tokens, and bulk credential lines.
  4. HMAC-SHA256 Hashcash Proof-of-Work (`GET /v1/challenge`, `18` leading zero bits default) with single-use nonce consumption in D1 (`409 challenge_replayed`).
  5. Deduplication & corroboration keyed by normalized entity + category + 30-day bucket.
  6. Automatic sensitivity routing (`private_sensitive` for vulnerability disclosures, whistleblowers, active exploits, or critical healthcare/financial/energy exposure).

## Provisioning & Deployment (One-Time Setup)

1. Create the dedicated D1 database and record its ID (do **not** commit real IDs to `wrangler.jsonc` — keep `<D1_DATABASE_ID>` placeholder):

   ```bash
   npx wrangler d1 create eyeeh-breach-intake
   ```

2. Apply schema migrations:

   ```bash
   npx wrangler d1 migrations apply eyeeh-breach-intake --config workers/breach-intake/wrangler.jsonc --remote
   ```

3. Set the required Worker secrets (`POW_SECRET` >= 16 chars, `ADMIN_TOKEN` >= 24 chars):

   ```bash
   npx wrangler secret put POW_SECRET --config workers/breach-intake/wrangler.jsonc
   npx wrangler secret put ADMIN_TOKEN --config workers/breach-intake/wrangler.jsonc
   ```

4. Deploy using `cf` or `wrangler` with `BREACH_INTAKE_D1_DATABASE_ID` set in the deploy environment:

   ```bash
   BREACH_INTAKE_D1_DATABASE_ID=<your-id> npx cf deploy --config workers/breach-intake/cloudflare.config.ts
   ```

## Maintainer Triage CLI

```bash
export EYEEH_INTAKE_ADMIN_TOKEN="..."
python3 scripts/triage_breach_tips.py stats
python3 scripts/triage_breach_tips.py list --status staged --channel private_sensitive
python3 scripts/triage_breach_tips.py update <tip-id> --status reviewing
```

## Security Contact

- Email: `security@titanhold.ca`
- Direct Messaging: `+1 (437) 332-1211` (Telegram `TitanHoldCA` / Signal)
