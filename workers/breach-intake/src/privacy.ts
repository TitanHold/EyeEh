import type { BreachTipSubmission, TipChannel } from "./types.ts";

export interface PiiScreenResult {
  ok: boolean;
  reasons: string[];
}

export interface SensitivityRoutingResult {
  channel: TipChannel;
  reasons: string[];
}

export function passesLuhn(digits: string): boolean {
  if (!/^\d+$/.test(digits)) return false;
  let sum = 0;
  let alternate = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let n = Number(digits[i]);
    if (alternate) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alternate = !alternate;
  }
  return sum > 0 && sum % 10 === 0;
}

const CRA_BN_RE = /\b\d{9}\s?(?:RC|RP|RT|RM|RZ)\d{4}\b/gi;
const SIN_CANDIDATE_RE = /\b(\d{3})[-\s]?(\d{3})[-\s]?(\d{3})\b/g;
const OHIP_RE =
  /\b\d{4}[-\s]?\d{3}[-\s]?\d{3}[-\s]?[A-Z]{2}\b|\b(?:ohip|health\s*card)\s*(?:#|no\.?|number)?\s*[:=]?\s*\d{4}[-\s]?\d{3}[-\s]?\d{3}\b/i;
const RAMQ_RE =
  /\b(?:ramq|nam|assurance\s+maladie)\s*(?:#|no\.?|number|num[eé]ro)?\s*[:=]?\s*[A-Z]{4}[-\s]?\d{4}[-\s]?\d{4}\b|\b[A-Z]{4}\s\d{4}\s\d{4}\b/i;
const PHN_RE =
  /\b(?:phn|care\s*card|personal\s+health\s+(?:number|id))\s*(?:#|no\.?|number)?\s*[:=]?\s*\d{3,4}[-\s]?\d{3}[-\s]?\d{3,4}\b/i;
const CARD_CANDIDATE_RE = /\b(?:\d[-\s]?){13,19}\b/g;
const PEM_KEY_RE = /-----BEGIN\s+(?:[A-Z0-9\s]+)?PRIVATE\s+KEY-----/i;
const SECRET_TOKEN_RE =
  /\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[baprs]-[A-Za-z0-9-]{20,}|eyJ[A-Za-z0-9_-]{15,}\.eyJ[A-Za-z0-9_-]{15,}\.[A-Za-z0-9_-]{15,}|cf_[A-Za-z0-9_-]{30,}|sk_(?:live|test)_[A-Za-z0-9]{20,})\b/;
const CREDENTIAL_LINE_RE =
  /^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\s*:\s*[^\s]{6,}$/gm;

/**
 * Deterministic hard-block against accidental PII, PHI, payment cards, or secret dumps.
 * Never returns or logs matched values — only abstract reason codes.
 */
export function detectProhibitedPiiOrSecrets(submission: BreachTipSubmission): PiiScreenResult {
  const reasons = new Set<string>();
  const textFields = [
    submission.entity_name,
    submission.summary,
    submission.reporter_contact ?? "",
    ...submission.evidence_urls,
  ];
  const corpus = textFields.join("\n");

  if (PEM_KEY_RE.test(corpus)) reasons.add("pem_private_key");
  if (SECRET_TOKEN_RE.test(corpus)) reasons.add("secret_or_api_token");
  if (OHIP_RE.test(corpus) || RAMQ_RE.test(corpus) || PHN_RE.test(corpus)) {
    reasons.add("health_card_identifier");
  }

  const credMatches = corpus.match(CREDENTIAL_LINE_RE);
  if (credMatches && credMatches.length >= 2) {
    reasons.add("bulk_credential_dump");
  }

  // Exclude CRA Business Numbers (9 digits + RC/RP/RT/RM/RZ + 4 digits) from SIN Luhn scan.
  const sinCorpus = corpus.replace(CRA_BN_RE, " ");
  SIN_CANDIDATE_RE.lastIndex = 0;
  let sinMatch: RegExpExecArray | null;
  while ((sinMatch = SIN_CANDIDATE_RE.exec(sinCorpus)) !== null) {
    const digits = `${sinMatch[1]}${sinMatch[2]}${sinMatch[3]}`;
    if (digits[0] !== "0" && digits[0] !== "8" && passesLuhn(digits)) {
      reasons.add("canadian_sin_pattern");
      break;
    }
  }

  CARD_CANDIDATE_RE.lastIndex = 0;
  let cardMatch: RegExpExecArray | null;
  while ((cardMatch = CARD_CANDIDATE_RE.exec(corpus)) !== null) {
    const digits = cardMatch[0].replace(/[-\s]/g, "");
    if (digits.length >= 13 && digits.length <= 19 && passesLuhn(digits)) {
      reasons.add("payment_card_number");
      break;
    }
  }

  return { ok: reasons.size === 0, reasons: [...reasons] };
}

const SENSITIVE_KEYWORDS: ReadonlyArray<{ id: string; regex: RegExp }> = [
  { id: "zero_day", regex: /\b(zero[- ]day|0[- ]day|unpatched|actively\s+exploited)\b/i },
  { id: "active_ransomware", regex: /\b(ongoing\s+ransomware|ransomware\s+in\s+progress|active\s+extortion)\b/i },
  { id: "live_exposure", regex: /\b(open\s+bucket|unauthenticated\s+(database|api|admin)|exposed\s+credentials|publicly\s+accessible\s+patient)\b/i },
  { id: "cve_rce", regex: /\b(cve-\d{4}-\d{4,}|rce|remote\s+code\s+execution|sql\s+injection|auth(entication)?\s+bypass)\b/i },
];

/**
 * Classifies quarantined tips into private_sensitive vs private_triage.
 * Neither channel ever auto-publishes to data.eyeeh.ca.
 */
export function classifyTipChannel(submission: BreachTipSubmission): SensitivityRoutingResult {
  const reasons: string[] = [];

  if (submission.incident_category === "vulnerability_disclosure") {
    reasons.push("category:vulnerability_disclosure");
  }
  if (submission.reporter_role === "employee_whistleblower") {
    reasons.push("role:employee_whistleblower");
  }
  if (
    submission.severity === "critical" &&
    (submission.sector_slug === "healthcare" ||
      submission.sector_slug === "energy-utilities" ||
      submission.sector_slug === "financial-services")
  ) {
    reasons.push(`critical_sector:${submission.sector_slug}`);
  }

  for (const rule of SENSITIVE_KEYWORDS) {
    if (rule.regex.test(submission.summary)) {
      reasons.push(`keyword:${rule.id}`);
    }
  }

  return {
    channel: reasons.length > 0 ? "private_sensitive" : "private_triage",
    reasons,
  };
}
