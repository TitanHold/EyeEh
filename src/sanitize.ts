/**
 * Input sanitization, URL allowlist validation, XML escaping, and hashing helpers.
 * Enforces invariants E6 (SSRF/fetch quarantine) and E7 (zero-XSS output pipeline).
 */

export const MAX_TITLE_LEN = 160;
export const MAX_SUMMARY_LEN = 400;

const SAFE_RFC4151_RE = /^[A-Za-z0-9._~-]{1,48}$/;
const IPV4_DOTTED_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const NUMERIC_OR_HEX_LABEL_RE = /^(?:0x[0-9a-f]+|\d+)$/i;
const SHORT_IPV4_RE = /^(?:\d+|0x[0-9a-f]+)(?:\.(?:\d+|0x[0-9a-f]+)){1,3}$/i;
const ENTITY_RE = /&(?:#([0-9]{1,7})|#x([0-9a-fA-F]{1,6})|(amp|lt|gt|quot|apos|nbsp));/g;
const DISALLOWED_HOST_SUFFIXES = [".localhost", ".local", ".internal", ".home.arpa"] as const;

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
};

function isValidCodePoint(cp: number): boolean {
  if (!Number.isInteger(cp) || cp < 0 || cp > 0x10ffff) {
    return false;
  }
  if (cp >= 0xd800 && cp <= 0xdfff) {
    return false;
  }
  return true;
}

function decodeBasicEntitiesSinglePass(text: string): string {
  return text.replace(ENTITY_RE, (match, dec?: string, hex?: string, named?: string) => {
    if (named !== undefined) {
      return NAMED_ENTITIES[named] ?? match;
    }
    const raw = dec !== undefined ? parseInt(dec, 10) : parseInt(hex ?? "", 16);
    if (!isValidCodePoint(raw)) {
      return "";
    }
    return String.fromCodePoint(raw);
  });
}

function stripBlockElement(input: string, tagName: string): string {
  const lower = input.toLowerCase();
  const openToken = `<${tagName}`;
  const closeToken = `</${tagName}`;
  let out = "";
  let pos = 0;

  while (pos < input.length) {
    const start = lower.indexOf(openToken, pos);
    if (start === -1) {
      out += input.slice(pos);
      break;
    }
    const nextChar = lower[start + openToken.length] ?? "";
    const validOpen =
      nextChar === ">" ||
      nextChar === "/" ||
      nextChar === " " ||
      nextChar === "\t" ||
      nextChar === "\n" ||
      nextChar === "\r";
    if (!validOpen) {
      out += input.slice(pos, start + openToken.length);
      pos = start + openToken.length;
      continue;
    }
    out += input.slice(pos, start);
    const closeStart = lower.indexOf(closeToken, start + openToken.length);
    if (closeStart === -1) {
      // Unclosed <script> or <style>: drop trailing bytes safely.
      break;
    }
    const closeEnd = lower.indexOf(">", closeStart + closeToken.length);
    if (closeEnd === -1) {
      break;
    }
    pos = closeEnd + 1;
  }
  return out;
}

function stripTagsLinear(input: string): string {
  let out = "";
  let pos = 0;
  const len = input.length;

  while (pos < len) {
    const lt = input.indexOf("<", pos);
    if (lt === -1) {
      out += input.slice(pos);
      break;
    }
    out += input.slice(pos, lt);
    if (input.startsWith("<!--", lt)) {
      const commentEnd = input.indexOf("-->", lt + 4);
      if (commentEnd === -1) {
        break;
      }
      pos = commentEnd + 3;
      continue;
    }
    const next = input[lt + 1] ?? "";
    const isTagLike =
      (next >= "a" && next <= "z") ||
      (next >= "A" && next <= "Z") ||
      next === "/" ||
      next === "!" ||
      next === "?";
    if (!isTagLike) {
      out += "<";
      pos = lt + 1;
      continue;
    }
    const gt = input.indexOf(">", lt + 1);
    if (gt === -1) {
      // Truncated tag-like markup: drop remainder so attributes cannot leak.
      break;
    }
    out += " ";
    pos = gt + 1;
  }
  return out;
}

function isStrippedControlCodePoint(cp: number): boolean {
  // Keep whitespace (tab, LF, CR) to normalize later into spaces.
  if (cp === 0x09 || cp === 0x0a || cp === 0x0d) {
    return false;
  }
  // C0, DEL, C1
  if (cp < 0x20 || (cp >= 0x7f && cp <= 0x9f)) {
    return true;
  }
  // Zero-width, directional marks, bidi overrides/isolates, BOM
  if (
    (cp >= 0x200b && cp <= 0x200f) ||
    (cp >= 0x202a && cp <= 0x202e) ||
    (cp >= 0x2060 && cp <= 0x2069) ||
    cp === 0xfeff
  ) {
    return true;
  }
  return false;
}

const TRAILING_PUNCT_RE = /[\s,.;:!?\u2014\u2013\-([{'""\u201c\u2018]+$/;
const DANGLING_WORD_RE =
  /\s+(?:or|and|the|of|to|in|for|with|on|at|by|as|a|an|that|from|is|are|was|were)$/i;

function truncateAtWordBoundary(out: string, maxLen: number): string {
  const endedOnSpace = out.length > 0 && out[out.length - 1] === " ";
  let cut: string;
  if (endedOnSpace) {
    cut = out.trimEnd();
  } else {
    const lastSpace = out.lastIndexOf(" ");
    if (lastSpace <= 0 || out.length - lastSpace > 25) {
      return out.trim();
    }
    cut = out.slice(0, lastSpace);
  }

  for (let i = 0; i < 4; i += 1) {
    const strippedPunct = cut.replace(TRAILING_PUNCT_RE, "");
    if (strippedPunct.length > 0) {
      cut = strippedPunct;
    }
    if (DANGLING_WORD_RE.test(cut)) {
      const strippedWord = cut.replace(DANGLING_WORD_RE, "");
      if (strippedWord.trim().length > 0) {
        cut = strippedWord;
        continue;
      }
    }
    break;
  }

  while (cut.length + 1 > maxLen) {
    const prevSpace = cut.lastIndexOf(" ");
    if (prevSpace <= 0) {
      return out.trim();
    }
    cut = cut.slice(0, prevSpace).replace(TRAILING_PUNCT_RE, "");
  }

  return cut.length > 0 ? `${cut}\u2026` : out.trim();
}

function normalizeAndTruncate(text: string, maxLen: number): string {
  let out = "";
  let prevSpace = true;
  let truncated = false;

  for (let i = 0; i < text.length; i += 1) {
    const cp = text.codePointAt(i);
    if (cp === undefined) {
      continue;
    }
    const step = cp > 0xffff ? 2 : 1;
    if (step === 2) {
      i += 1;
    }
    if (isStrippedControlCodePoint(cp)) {
      continue;
    }
    if (cp === 0x20 || cp === 0x09 || cp === 0x0a || cp === 0x0d || cp === 0xa0) {
      if (!prevSpace) {
        out += " ";
        prevSpace = true;
      }
      continue;
    }
    const ch = String.fromCodePoint(cp);
    if (out.length + ch.length > maxLen) {
      truncated = true;
      break;
    }
    out += ch;
    prevSpace = false;
  }

  if (truncated) {
    return truncateAtWordBoundary(out, maxLen);
  }
  return out.trim();
}

/**
 * Strips HTML (<script>/<style> blocks, comments, tags), decodes basic HTML entities
 * in a single non-recursive pass, strips C0/C1/zero-width/bidi controls, collapses
 * whitespace, and caps output length without splitting surrogate pairs.
 */
export function stripHtmlAndControl(text: string, maxLen: number): string {
  if (typeof text !== "string" || text.length === 0 || maxLen <= 0) {
    return "";
  }
  let cleaned = stripBlockElement(text, "script");
  cleaned = stripBlockElement(cleaned, "style");
  cleaned = stripTagsLinear(cleaned);
  cleaned = decodeBasicEntitiesSinglePass(cleaned);
  // Strip any tag/script/style blocks revealed by the single entity decode pass.
  cleaned = stripBlockElement(cleaned, "script");
  cleaned = stripBlockElement(cleaned, "style");
  cleaned = stripTagsLinear(cleaned);
  return normalizeAndTruncate(cleaned, maxLen);
}

function hasAsciiControl(text: string): boolean {
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function extractRawAuthority(raw: string): string | null {
  const schemeEnd = raw.indexOf("://");
  if (schemeEnd === -1) {
    return null;
  }
  const rest = raw.slice(schemeEnd + 3);
  let end = rest.length;
  for (const delim of ["/", "?", "#"]) {
    const idx = rest.indexOf(delim);
    if (idx !== -1 && idx < end) {
      end = idx;
    }
  }
  return rest.slice(0, end);
}

/** Detects IPv4 (including decimal/hex/octal shorthands) and IPv6 literals. */
export function isIpLiteral(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower.startsWith("[") || lower.includes(":")) {
    return true;
  }
  if (IPV4_DOTTED_RE.test(lower) || NUMERIC_OR_HEX_LABEL_RE.test(lower) || SHORT_IPV4_RE.test(lower)) {
    return true;
  }
  return false;
}

function isDisallowedHostname(hostname: string): boolean {
  if (hostname.length === 0 || hostname.endsWith(".") || hostname.includes("%")) {
    return true;
  }
  if (hostname === "localhost") {
    return true;
  }
  for (const suffix of DISALLOWED_HOST_SUFFIXES) {
    if (hostname.endsWith(suffix)) {
      return true;
    }
  }
  return isIpLiteral(hostname);
}

/**
 * Validates that raw is an HTTPS URL on port 443 with no credentials, no IP literal,
 * no localhost/.local host, and a hostname exactly matching allowedHosts.
 * Returns normalized URL href on success, or null on rejection.
 */
export function validateHttpsUrl(
  raw: string,
  allowedHosts: readonly string[],
): string | null {
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0 || hasAsciiControl(trimmed)) {
    return null;
  }
  const rawAuthority = extractRawAuthority(trimmed);
  if (rawAuthority === null || rawAuthority.length === 0 || rawAuthority.includes("@")) {
    return null;
  }
  if (rawAuthority.includes("\\")) {
    return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") {
    return null;
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return null;
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return null;
  }

  const host = parsed.hostname.toLowerCase();
  if (isDisallowedHostname(host)) {
    return null;
  }

  const allowed = new Set(allowedHosts.map((h) => h.trim().toLowerCase()));
  if (!allowed.has(host)) {
    return null;
  }

  return parsed.href;
}

/**
 * Validates a public HTTPS port-443 URL without requiring a fixed host list
 * (rejects IP literals, private/local hosts, credentials, non-443 ports, and non-HTTPS schemes).
 */
export function validatePublicHttpsUrl(raw: string): string | null {
  if (typeof raw !== "string") return null;
  let host: string;
  try {
    const parsed = new URL(raw.trim());
    host = parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
  if (!host) return null;
  return validateHttpsUrl(raw, [host]);
}

function fnv1a64Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193 ^ 0x9e3779b9;
  for (let i = 0; i < bytes.length; i += 1) {
    const b = bytes[i];
    h1 ^= b;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= (b + i) & 0xff;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
}

/**
 * Synchronous RFC 4151 tag-safe ID normalizer for Atom IDs and internal incident keys.
 * Preserves [A-Za-z0-9._~-]{1,48}; otherwise returns a deterministic 16-hex dual-lane
 * FNV-1a digest (non-cryptographic; use async safeRfc4151Id when SHA-256 is required).
 */
export function safeRfc4151IdSync(raw: string): string {
  if (SAFE_RFC4151_RE.test(raw)) {
    return raw;
  }
  return fnv1a64Hex(raw);
}

/**
 * Async RFC 4151 tag-safe ID normalizer backed by Web Crypto SHA-256 (16-hex prefix).
 */
export async function safeRfc4151Id(raw: string): Promise<string> {
  if (SAFE_RFC4151_RE.test(raw)) {
    return raw;
  }
  const digest = await sha256Hex(raw);
  return digest.slice(0, 16);
}

/** Escapes XML special characters for Atom/SVG text and attribute contexts. */
export function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Determines whether an incident impacts Canadian operations.
 * Returns true when either regionFilters or regions is empty; returns false ONLY
 * when both are non-empty and completely disjoint (case-insensitive substring match).
 */
export function deriveCaImpacted(
  regionFilters: readonly string[],
  regions: readonly string[],
): boolean {
  if (regionFilters.length === 0 || regions.length === 0) {
    return true;
  }
  const lowerFilters = regionFilters.map((f) => f.toLowerCase()).filter((f) => f.length > 0);
  if (lowerFilters.length === 0) {
    return true;
  }
  for (const region of regions) {
    const regionLower = region.toLowerCase();
    for (const filter of lowerFilters) {
      if (regionLower.includes(filter)) {
        return true;
      }
    }
  }
  return false;
}

/** Computes lowercase 64-char SHA-256 hex digest using Web Crypto. */
export async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const view = new Uint8Array(digest);
  let hex = "";
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, "0");
  }
  return hex;
}
