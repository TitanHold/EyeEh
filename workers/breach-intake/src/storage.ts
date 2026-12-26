import type {
  BreachTipSubmission,
  D1Database,
  ObservedClientTelemetry,
  PublicTipReceipt,
  StoredTipOutcome,
  TipChannel,
  TipStatus,
} from "./types.ts";

const encoder = new TextEncoder();

export const VALID_TIP_STATUSES: ReadonlyArray<TipStatus> = [
  "staged",
  "reviewing",
  "verified",
  "duplicate",
  "rejected",
  "published",
];

export const MAX_DAILY_SUBMISSIONS = 250;
export const MAX_DAILY_D1_WRITES = 2500;

export async function reserveIntakeWriteQuota(
  db: D1Database,
  utcDay: string,
  estimatedWrites: number,
  nowIso: string,
): Promise<boolean> {
  const safeWrites = Math.max(1, Math.trunc(estimatedWrites));
  const res = await db
    .prepare(
      `INSERT INTO intake_quota_ledger (utc_day, submissions, d1_writes, updated_at)
       VALUES (?, 1, ?, ?)
       ON CONFLICT(utc_day) DO UPDATE SET
         submissions = intake_quota_ledger.submissions + 1,
         d1_writes = intake_quota_ledger.d1_writes + excluded.d1_writes,
         updated_at = excluded.updated_at
       WHERE intake_quota_ledger.submissions + 1 <= ?
         AND intake_quota_ledger.d1_writes + excluded.d1_writes <= ?`,
    )
    .bind(utcDay, safeWrites, nowIso, MAX_DAILY_SUBMISSIONS, MAX_DAILY_D1_WRITES)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export async function isNonceUsed(db: D1Database, challengeId: string): Promise<boolean> {
  const row = await db
    .prepare("SELECT 1 AS used FROM used_nonces WHERE challenge_id = ? LIMIT 1")
    .bind(challengeId)
    .first<{ used: number }>();
  return row !== null;
}

export async function consumeNonce(
  db: D1Database,
  challengeId: string,
  expiresAt: number,
  nowSec: number,
): Promise<boolean> {
  // Insert first so replayed nonces trigger 0 extra DELETE writes.
  // Let D1 errors propagate (HTTP 500) rather than masking outages as 409 replays.
  const res = await db
    .prepare("INSERT OR IGNORE INTO used_nonces (challenge_id, expires_at) VALUES (?, ?)")
    .bind(challengeId, expiresAt)
    .run();
  const changes = res.meta?.changes ?? 0;
  if (changes !== 1) {
    return false;
  }
  // Opportunistic cleanup of expired nonces only after accepting a fresh nonce.
  await db.prepare("DELETE FROM used_nonces WHERE expires_at < ?").bind(nowSec).run();
  return true;
}

export async function computeTipFingerprint(
  submission: BreachTipSubmission,
  nowMs: number,
): Promise<string> {
  const normEntity = submission.entity_name.toLowerCase().replace(/[^a-z0-9]+/g, " ").trim();
  const normDomain = submission.entity_domain ?? "";
  const bucket30d = Math.floor(nowMs / (30 * 24 * 3600 * 1000));
  const key = `${normEntity}|${normDomain}|${submission.incident_category}|${bucket30d}`;
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(key));
  return bytesToHex(new Uint8Array(digest));
}

function generateTipId(): string {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return `tip_${bytesToHex(bytes)}`;
}

async function corroborateExistingTip(
  db: D1Database,
  existing: {
    id: string;
    status: TipStatus;
    channel: TipChannel;
    corroborations: number;
    created_at: string;
    updated_at: string;
  },
  input: {
    submission: BreachTipSubmission;
    observedClient: ObservedClientTelemetry;
    channel: TipChannel;
  },
  nowIso: string,
): Promise<StoredTipOutcome> {
  const escalatedChannel: TipChannel =
    existing.channel === "private_sensitive" || input.channel === "private_sensitive"
      ? "private_sensitive"
      : "private_triage";
  const [updateRes] = await db.batch<{ corroborations: number }>([
    db
      .prepare(
        "UPDATE breach_tips SET corroborations = corroborations + 1, channel = ?, updated_at = ? WHERE id = ? RETURNING corroborations",
      )
      .bind(escalatedChannel, nowIso, existing.id),
    db
      .prepare(
        `INSERT INTO tip_corroborations
          (tip_id, reporter_role, reporter_contact, evidence_urls_json, summary_note, observed_client_json, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bind(
        existing.id,
        input.submission.reporter_role,
        input.submission.reporter_contact,
        JSON.stringify(input.submission.evidence_urls),
        input.submission.summary.slice(0, 500),
        JSON.stringify(input.observedClient),
        nowIso,
      ),
  ]);

  const returnedCount = updateRes?.results?.[0]?.corroborations;

  return {
    id: existing.id,
    status: existing.status,
    channel: escalatedChannel,
    deduplicated: true,
    corroborations:
      typeof returnedCount === "number" ? returnedCount : existing.corroborations + 1,
    created_at: existing.created_at,
    updated_at: nowIso,
  };
}

export async function storeOrCorroborateTip(
  db: D1Database,
  input: {
    submission: BreachTipSubmission;
    observedClient: ObservedClientTelemetry;
    channel: TipChannel;
    sensitivityReasons: string[];
  },
  nowMs: number,
): Promise<StoredTipOutcome> {
  const nowIso = new Date(nowMs).toISOString();
  const fingerprint = await computeTipFingerprint(input.submission, nowMs);

  const selectExisting = () =>
    db
      .prepare(
        "SELECT id, status, channel, corroborations, created_at, updated_at FROM breach_tips WHERE fingerprint = ?",
      )
      .bind(fingerprint)
      .first<{
        id: string;
        status: TipStatus;
        channel: TipChannel;
        corroborations: number;
        created_at: string;
        updated_at: string;
      }>();

  const existing = await selectExisting();
  if (existing) {
    return corroborateExistingTip(db, existing, input, nowIso);
  }

  const id = generateTipId();
  try {
    await db
      .prepare(
        `INSERT INTO breach_tips (
          id, fingerprint, entity_name, entity_domain, sector_slug, jurisdiction,
          incident_category, severity, incident_date, summary,
          affected_data_types_json, evidence_urls_json, reporter_role, reporter_contact,
          channel, sensitivity_reasons_json, observed_client_json,
          status, corroborations, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'staged', 1, ?, ?)`,
      )
      .bind(
        id,
        fingerprint,
        input.submission.entity_name,
        input.submission.entity_domain,
        input.submission.sector_slug,
        input.submission.jurisdiction,
        input.submission.incident_category,
        input.submission.severity,
        input.submission.incident_date,
        input.submission.summary,
        JSON.stringify(input.submission.affected_data_types),
        JSON.stringify(input.submission.evidence_urls),
        input.submission.reporter_role,
        input.submission.reporter_contact,
        input.channel,
        JSON.stringify(input.sensitivityReasons),
        JSON.stringify(input.observedClient),
        nowIso,
        nowIso,
      )
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE constraint|SQLITE_CONSTRAINT/i.test(msg)) {
      const raced = await selectExisting();
      if (raced) {
        return corroborateExistingTip(db, raced, input, nowIso);
      }
    }
    throw err;
  }

  return {
    id,
    status: "staged",
    channel: input.channel,
    deduplicated: false,
    corroborations: 1,
    created_at: nowIso,
    updated_at: nowIso,
  };
}

export async function getPublicTipReceipt(
  db: D1Database,
  id: string,
): Promise<PublicTipReceipt | null> {
  if (!/^tip_[0-9a-f]{16}$/.test(id)) {
    return null;
  }
  const row = await db
    .prepare(
      "SELECT id, status, channel, corroborations, created_at, updated_at FROM breach_tips WHERE id = ?",
    )
    .bind(id)
    .first<PublicTipReceipt>();
  if (!row) return null;
  return {
    id: row.id,
    status: row.status,
    channel: row.channel,
    corroborations: row.corroborations,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export async function listAdminTips(
  db: D1Database,
  filters: {
    channel?: string;
    status?: string;
    sector?: string;
    jurisdiction?: string;
    limit?: number;
  },
): Promise<Array<Record<string, unknown>>> {
  const clauses: string[] = [];
  const params: unknown[] = [];

  if (filters.channel) {
    clauses.push("channel = ?");
    params.push(filters.channel);
  }
  if (filters.status) {
    clauses.push("status = ?");
    params.push(filters.status);
  }
  if (filters.sector) {
    clauses.push("sector_slug = ?");
    params.push(filters.sector);
  }
  if (filters.jurisdiction) {
    clauses.push("jurisdiction = ?");
    params.push(filters.jurisdiction.toUpperCase());
  }

  const limit = Math.max(1, Math.min(100, filters.limit ?? 25));
  const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
  const sql = `SELECT * FROM breach_tips ${where} ORDER BY created_at DESC LIMIT ?`;
  params.push(limit);

  const res = await db.prepare(sql).bind(...params).all<Record<string, unknown>>();
  return res.results ?? [];
}

export async function getAdminTipStats(db: D1Database): Promise<Record<string, unknown>> {
  const [byStatus, byChannel, bySector, byPt] = await Promise.all([
    db.prepare("SELECT status, COUNT(*) AS count FROM breach_tips GROUP BY status").all(),
    db.prepare("SELECT channel, COUNT(*) AS count FROM breach_tips GROUP BY channel").all(),
    db.prepare("SELECT sector_slug, COUNT(*) AS count FROM breach_tips GROUP BY sector_slug").all(),
    db.prepare("SELECT jurisdiction, COUNT(*) AS count FROM breach_tips GROUP BY jurisdiction").all(),
  ]);
  return {
    by_status: byStatus.results ?? [],
    by_channel: byChannel.results ?? [],
    by_sector: bySector.results ?? [],
    by_jurisdiction: byPt.results ?? [],
  };
}

export async function getAdminTipDetail(
  db: D1Database,
  id: string,
): Promise<Record<string, unknown> | null> {
  if (!/^tip_[0-9a-f]{16}$/.test(id)) return null;
  const tip = await db
    .prepare("SELECT * FROM breach_tips WHERE id = ?")
    .bind(id)
    .first<Record<string, unknown>>();
  if (!tip) return null;
  const corrs = await db
    .prepare(
      `SELECT id, reporter_role, reporter_contact, evidence_urls_json, summary_note, observed_client_json, created_at
       FROM tip_corroborations
       WHERE tip_id = ?
       ORDER BY created_at DESC
       LIMIT 50`,
    )
    .bind(id)
    .all<Record<string, unknown>>();
  return {
    ...tip,
    corroborations_list: corrs.results ?? [],
  };
}

export async function updateAdminTipStatus(
  db: D1Database,
  id: string,
  nextStatus: string,
  updatedAtIso: string,
): Promise<boolean> {
  if (!/^tip_[0-9a-f]{16}$/.test(id)) return false;
  if (!VALID_TIP_STATUSES.includes(nextStatus as TipStatus)) return false;
  const res = await db
    .prepare("UPDATE breach_tips SET status = ?, updated_at = ? WHERE id = ?")
    .bind(nextStatus, updatedAtIso, id)
    .run();
  return (res.meta?.changes ?? 0) === 1;
}
