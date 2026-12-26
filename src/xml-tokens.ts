/**
 * Linear-time, non-DTD XML token extractor for RSS 2.0 and Atom 1.0 status feeds.
 * Enforces invariant E6: rejects <!DOCTYPE/<!ENTITY, caps entries at 20, zero ReDoS.
 */

export const MAX_FEED_ENTRIES = 20;
export const MAX_FEED_ENTRIES_HARD_CAP = 250;
export const MAX_FEED_XML_CHARS = 524_288;

export class XmlPolicyError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "XmlPolicyError";
    this.code = code;
  }
}

export interface ParsedFeedEntry {
  id: string;
  title: string;
  summary: string;
  link: string;
  updated: string;
}

export interface ParsedFeed {
  format: "rss" | "atom" | "unknown";
  entries: ParsedFeedEntry[];
}

const XML_ENTITY_RE = /&(?:#([0-9]{1,7})|#x([0-9a-fA-F]{1,6})|(amp|lt|gt|quot|apos));/g;
const XML_NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
};

function isValidXmlCodePoint(cp: number): boolean {
  if (!Number.isInteger(cp) || cp <= 0 || cp > 0x10ffff) {
    return false;
  }
  if (cp >= 0xd800 && cp <= 0xdfff) {
    return false;
  }
  if (cp < 0x20 && cp !== 0x09 && cp !== 0x0a && cp !== 0x0d) {
    return false;
  }
  return true;
}

/** Single-pass decoder strictly limited to the 5 standard XML entities + valid numeric refs. */
function decodeXmlEntities(text: string): string {
  return text.replace(XML_ENTITY_RE, (match, dec?: string, hex?: string, named?: string) => {
    if (named !== undefined) {
      return XML_NAMED_ENTITIES[named] ?? match;
    }
    const cp = dec !== undefined ? parseInt(dec, 10) : parseInt(hex ?? "", 16);
    if (!isValidXmlCodePoint(cp)) {
      return "";
    }
    return String.fromCodePoint(cp);
  });
}

function localTagName(rawName: string): string {
  const colon = rawName.indexOf(":");
  const name = colon === -1 ? rawName : rawName.slice(colon + 1);
  return name.toLowerCase();
}

function isWhitespace(ch: string): boolean {
  return ch === " " || ch === "\t" || ch === "\n" || ch === "\r";
}

interface ParsedTag {
  name: string;
  attrs: Record<string, string>;
  selfClosing: boolean;
  isEnd: boolean;
  endPos: number;
}

function readTag(xml: string, start: number): ParsedTag | "eof" | null {
  const len = xml.length;
  let pos = start + 1;
  if (pos >= len) {
    return "eof";
  }
  let isEnd = false;
  if (xml[pos] === "/") {
    isEnd = true;
    pos += 1;
  }
  while (pos < len && isWhitespace(xml[pos])) {
    pos += 1;
  }
  if (pos >= len) {
    return "eof";
  }
  const nameStart = pos;
  while (pos < len) {
    const ch = xml[pos];
    if (isWhitespace(ch) || ch === ">" || ch === "/") {
      break;
    }
    pos += 1;
  }
  if (pos >= len) {
    return "eof";
  }
  const rawName = xml.slice(nameStart, pos);
  if (rawName.length === 0) {
    return null;
  }

  const attrs: Record<string, string> = Object.create(null) as Record<string, string>;
  let selfClosing = false;

  while (pos < len) {
    while (pos < len && isWhitespace(xml[pos])) {
      pos += 1;
    }
    if (pos >= len) {
      return "eof";
    }
    const ch = xml[pos];
    if (ch === ">") {
      return {
        name: localTagName(rawName),
        attrs,
        selfClosing,
        isEnd,
        endPos: pos + 1,
      };
    }
    if (ch === "/" && xml[pos + 1] === ">") {
      selfClosing = true;
      return {
        name: localTagName(rawName),
        attrs,
        selfClosing,
        isEnd,
        endPos: pos + 2,
      };
    }

    const attrStart = pos;
    while (pos < len) {
      const ac = xml[pos];
      if (isWhitespace(ac) || ac === "=" || ac === ">" || ac === "/") {
        break;
      }
      pos += 1;
    }
    const attrName = xml.slice(attrStart, pos).toLowerCase();
    if (attrName.length === 0) {
      pos += 1;
      continue;
    }
    while (pos < len && isWhitespace(xml[pos])) {
      pos += 1;
    }
    let attrVal = "";
    if (xml[pos] === "=") {
      pos += 1;
      while (pos < len && isWhitespace(xml[pos])) {
        pos += 1;
      }
      const quote = xml[pos];
      if (quote === '"' || quote === "'") {
        pos += 1;
        const valStart = pos;
        const closeQuote = xml.indexOf(quote, pos);
        if (closeQuote === -1) {
          return "eof";
        }
        attrVal = decodeXmlEntities(xml.slice(valStart, closeQuote));
        pos = closeQuote + 1;
      } else {
        const valStart = pos;
        while (pos < len && !isWhitespace(xml[pos]) && xml[pos] !== ">") {
          pos += 1;
        }
        attrVal = decodeXmlEntities(xml.slice(valStart, pos));
      }
    }
    if (!isEnd) {
      attrs[attrName] = attrVal;
    }
  }
  return "eof";
}

type FieldName = "id" | "title" | "summary" | "content" | "link" | "updated" | "published";

function mapEntryField(tagName: string): FieldName | null {
  switch (tagName) {
    case "id":
    case "guid":
      return "id";
    case "title":
      return "title";
    case "summary":
    case "description":
      return "summary";
    case "content":
      return "content";
    case "link":
      return "link";
    case "updated":
    case "pubdate":
      return "updated";
    case "published":
    case "date":
      return "published";
    default:
      return null;
  }
}

interface EntryDraft {
  id: string;
  title: string;
  summary: string;
  content: string;
  link: string;
  linkPriority: number;
  updated: string;
  published: string;
}

function emptyDraft(): EntryDraft {
  return {
    id: "",
    title: "",
    summary: "",
    content: "",
    link: "",
    linkPriority: -1,
    updated: "",
    published: "",
  };
}

function finalizeDraft(draft: EntryDraft): ParsedFeedEntry {
  return {
    id: draft.id.trim(),
    title: draft.title.trim(),
    summary: (draft.summary.trim() || draft.content.trim()),
    link: draft.link.trim(),
    updated: (draft.updated.trim() || draft.published.trim()),
  };
}

function atomLinkPriority(attrs: Record<string, string>): number {
  const rel = (attrs.rel ?? "").toLowerCase();
  if (rel === "alternate" || rel === "") {
    return 2;
  }
  if (rel === "self" || rel === "hub") {
    return 0;
  }
  return 1;
}

/**
 * Parses RSS 2.0 or Atom 1.0 XML linearly without DTD/entity expansion.
 * Throws XmlPolicyError if <!DOCTYPE or <!ENTITY is present or payload exceeds 512 KB.
 */
export function parseFeedXml(xmlText: string, maxEntries = MAX_FEED_ENTRIES): ParsedFeed {
  const effectiveMax = Math.max(
    1,
    Math.min(MAX_FEED_ENTRIES_HARD_CAP, Math.trunc(maxEntries)),
  );
  if (typeof xmlText !== "string") {
    throw new XmlPolicyError("INVALID_INPUT", "Feed XML must be a string");
  }
  if (xmlText.length > MAX_FEED_XML_CHARS) {
    throw new XmlPolicyError(
      "FEED_TOO_LARGE",
      `Feed XML exceeds ${MAX_FEED_XML_CHARS} characters`,
    );
  }
  const lower = xmlText.toLowerCase();
  if (lower.includes("<!doctype") || lower.includes("<!entity")) {
    throw new XmlPolicyError(
      "DTD_FORBIDDEN",
      "DTD and ENTITY declarations are forbidden in feed XML",
    );
  }

  let format: "rss" | "atom" | "unknown" = "unknown";
  const entries: ParsedFeedEntry[] = [];
  let current: EntryDraft | null = null;
  let activeField: FieldName | null = null;
  let activeFieldTagName: string | null = null;
  let activeFieldDepth = 0;
  let skipDepth = 0;
  let skipTagName: string | null = null;

  let pos = 0;
  const len = xmlText.length;

  while (pos < len) {
    const lt = xmlText.indexOf("<", pos);
    if (lt === -1) {
      if (current !== null && activeField !== null && skipDepth === 0) {
        appendFieldText(current, activeField, decodeXmlEntities(xmlText.slice(pos)));
      }
      break;
    }

    if (lt > pos && current !== null && activeField !== null && skipDepth === 0) {
      appendFieldText(current, activeField, decodeXmlEntities(xmlText.slice(pos, lt)));
    }

    if (xmlText.startsWith("<![CDATA[", lt)) {
      const cdataEnd = xmlText.indexOf("]]>", lt + 9);
      if (cdataEnd === -1) {
        throw new XmlPolicyError("MALFORMED_XML", "Unterminated CDATA section");
      }
      if (current !== null && activeField !== null && skipDepth === 0) {
        // Keep CDATA raw (do not decode XML entities); adapters strip HTML afterwards.
        appendFieldText(current, activeField, xmlText.slice(lt + 9, cdataEnd));
      }
      pos = cdataEnd + 3;
      continue;
    }

    if (xmlText.startsWith("<!--", lt)) {
      const commentEnd = xmlText.indexOf("-->", lt + 4);
      if (commentEnd === -1) {
        throw new XmlPolicyError("MALFORMED_XML", "Unterminated XML comment");
      }
      pos = commentEnd + 3;
      continue;
    }

    if (xmlText.startsWith("<?", lt)) {
      const piEnd = xmlText.indexOf("?>", lt + 2);
      if (piEnd === -1) {
        throw new XmlPolicyError("MALFORMED_XML", "Unterminated processing instruction");
      }
      pos = piEnd + 2;
      continue;
    }

    const tag = readTag(xmlText, lt);
    if (tag === "eof") {
      break;
    }
    if (tag === null) {
      pos = lt + 1;
      continue;
    }
    pos = tag.endPos;

    if (format === "unknown" && !tag.isEnd) {
      if (tag.name === "feed") {
        format = "atom";
      } else if (tag.name === "rss" || tag.name === "channel") {
        format = "rss";
      }
    }

    if (current === null) {
      if (!tag.isEnd && !tag.selfClosing && (tag.name === "item" || tag.name === "entry")) {
        if (format === "unknown") {
          format = tag.name === "entry" ? "atom" : "rss";
        }
        current = emptyDraft();
        activeField = null;
        activeFieldTagName = null;
        activeFieldDepth = 0;
        skipDepth = 0;
        skipTagName = null;
      }
      continue;
    }

    // Always allow </item> or </entry> to close the current record even if an
    // embedded HTML void tag (e.g. <br>, <hr>, <img>) left a nested field open.
    if (tag.isEnd && (tag.name === "item" || tag.name === "entry")) {
      activeField = null;
      activeFieldTagName = null;
      activeFieldDepth = 0;
      skipDepth = 0;
      skipTagName = null;
      entries.push(finalizeDraft(current));
      current = null;
      if (entries.length >= effectiveMax) {
        break;
      }
      continue;
    }

    // Inside an <item> or <entry>.
    if (skipDepth > 0) {
      if (tag.name === skipTagName) {
        if (tag.isEnd) {
          skipDepth -= 1;
          if (skipDepth <= 0) {
            skipDepth = 0;
            skipTagName = null;
          }
        } else if (!tag.selfClosing) {
          skipDepth += 1;
        }
      }
      continue;
    }

    if (!tag.isEnd && activeField === null && (tag.name === "author" || tag.name === "source")) {
      if (!tag.selfClosing) {
        skipDepth = 1;
        skipTagName = tag.name;
      }
      continue;
    }

    if (activeField !== null) {
      if (tag.name === activeFieldTagName) {
        if (tag.isEnd) {
          activeFieldDepth -= 1;
          if (activeFieldDepth <= 0) {
            activeField = null;
            activeFieldTagName = null;
            activeFieldDepth = 0;
          }
        } else if (!tag.selfClosing) {
          activeFieldDepth += 1;
        }
      }
      continue;
    }

    const field = mapEntryField(tag.name);
    if (field === null) {
      continue;
    }
    if (field === "link" && !tag.isEnd && typeof tag.attrs.href === "string") {
      const priority = atomLinkPriority(tag.attrs);
      if (priority > current.linkPriority) {
        current.link = tag.attrs.href;
        current.linkPriority = Math.max(priority, 1);
      }
      continue;
    }
    if (!tag.isEnd && !tag.selfClosing) {
      activeField = field;
      activeFieldTagName = tag.name;
      activeFieldDepth = 1;
    }
  }

  if (current !== null && entries.length < effectiveMax) {
    entries.push(finalizeDraft(current));
  }

  return { format, entries };
}

function appendFieldText(draft: EntryDraft, field: FieldName, text: string): void {
  if (text.length === 0) {
    return;
  }
  switch (field) {
    case "id":
      draft.id += text;
      break;
    case "title":
      draft.title += text;
      break;
    case "summary":
      draft.summary += text;
      break;
    case "content":
      draft.content += text;
      break;
    case "link":
      if (draft.linkPriority < 1) {
        draft.link += text;
      }
      break;
    case "updated":
      draft.updated += text;
      break;
    case "published":
      draft.published += text;
      break;
  }
}
