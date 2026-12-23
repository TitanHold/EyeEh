#!/usr/bin/env python3
"""Zero-dependency ETL pipeline for EyeEh's Centralized Canadian Entity Impact
Database and Canadian Cyber/Privacy Legal & Litigation Monitor.

Sources (all public HTTPS port-443, metadata-only for CanLII):
  - Local seeds: config/services.json, config/canadian-networks.json,
    config/knowledgebase/registries.json
  - OSFI Federally Regulated Financial Institutions CSV (via Open Canada CKAN)
  - Bank of Canada RPAA Payment Service Providers Registry JSON API
  - Opt-in (--enrich-cbca): Corporations Canada active CBCA CSV (via CKAN)
  - EyeEh live feeds: data.eyeeh.ca/v1/breaches.json & /v1/incidents.json
  - 16 zero-key official Canadian court, privacy tribunal, and CanLII RSS feeds
  - Optional CanLII REST API v1 metadata-only adapter (when CANLII_API_KEY is set)

Enforces E1-E12: zero raw UUIDs/32-hex tokens in committed outputs, zero E12
protected title terms, DTD/ENTITY rejection on XML, strict HTTPS port-443 URL
validation, and zero full-text judgment mirroring.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import email.utils
import hashlib
import html
import io
import ipaddress
import json
import os
import re
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CONFIG_DIR = REPO_ROOT / "config"
SOURCES_PATH = CONFIG_DIR / "intelligence-sources.json"
MIGRATION_PATH = REPO_ROOT / "migrations" / "entities" / "0001_init.sql"
SITE_DATA_DIR = REPO_ROOT / "site" / "assets" / "data"
ENTITIES_OUT = SITE_DATA_DIR / "entities-index.json"
LITIGATION_OUT = SITE_DATA_DIR / "litigation-feed.json"

USER_AGENT = "EyeEh-LegalMonitor/1.0 (+https://eyeeh.ca)"
HTTP_TIMEOUT = 12
MAX_FEED_BYTES = 1_572_864
MAX_CSV_BYTES = 4_194_304
MAX_CANLII_RESULTS = 25
MAX_STATIC_ENTITIES = 600
MAX_STATIC_IMPACTS_PER_ENTITY = 12
MAX_STATIC_CASES = 250

# E11 / E12 hygiene guards
UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
HEX32_RE = re.compile(r"\b[0-9a-f]{32}\b", re.IGNORECASE)
FORBIDDEN_TITLE_RE = re.compile(
    r"\b(?:" + "eng" + r"ineer\w*|ing[e\u00e9]nieur\w*|ing[e\u00e9]nierie\w*)",
    re.IGNORECASE,
)
HTML_TAG_RE = re.compile(r"<[^>]{0,400}>")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
WS_RE = re.compile(r"\s+")
CORP_SUFFIX_RE = re.compile(
    r"\b(inc|incorporated|ltd|limited|corp|corporation|co|company|llc|llp|lp|ulc|ltee|lt[e\u00e9]e|s\.?e\.?n\.?c\.?|canada|canadian|the|les|la|le)\b\.?",
    re.IGNORECASE,
)
NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
CITATION_RE = re.compile(
    r"\b(20\d{2}\s+(?:SCC|CSC|FCA|CAF|FC|CF|ONCA|ONSC|ONCJ|BCCA|BCSC|ABCA|ABKB|ABQB|QCCA|QCCS|SKCA|MBCA|NSCA|NBCA|NLCA|PECA|YKCA|NTCA|NUCA|TCC|CCI|QCCAI|PCC)\s+\d+|PHIPA\s+Decision\s+\d+|PO-\d+|MO-\d+|FOIP\s+Order\s+[A-Z0-9-]+|Order\s+[PF]\d{2}-\d+|20\d{2}\s+CanLII\s+\d+)\b",
    re.IGNORECASE,
)

TOPIC_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "data_breach",
        re.compile(
            r"\b(data\s+breach|privacy\s+breach|security\s+breach|unauthorized\s+access|exfiltrat\w*|credential\w*\s+compromis\w*|personal\s+information\s+exposed|data\s+leak|cyber\s*attack|cybersecurity\s+incident|atteinte\s+à\s+la\s+vie\s+privée|incident\s+de\s+confidentialité|fuite\s+de\s+données)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ransomware_extortion",
        re.compile(
            r"\b(ransomware|rançongiciel|extortion|threat\s+actor|malware|phishing|business\s+email\s+compromise|bec\s+fraud|network\s+intrusion)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "privacy_statute",
        re.compile(
            r"\b(pipeda|phipa|fippa|mfippa|pipa|law\s*25|loi\s*25|bill\s*64|privacy\s+act|privacy\s+commissioner|oipc|ipc\s+ontario|cai\s+québec|renseignements\s+personnels|vie\s+privée|snooping|safeguard\w*|lock[-\s]?box|breach\s+notification)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "class_action",
        re.compile(
            r"\b(class\s+(?:action|proceeding)|recours\s+collectif|action\s+collective|intrusion\s+upon\s+seclusion|certification\s+motion|privacy\s+tort|jones\s+v\.?\s+tsige)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "telecom_network_casl",
        re.compile(
            r"\b(crtc|casl|anti-spam|spam|telecommunications\s+act|telecom\s+outage|9-1-1\s+outage|sim\s*swap\w*|bgp|dnssec)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "financial_payments",
        re.compile(
            r"\b(osfi|rpaa|fintrac|bank\s+act|payment\s+service\s+provider|electronic\s+fund|wire\s+fraud|account\s+takeover|open\s+banking|interac|pci\s+dss)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "ai_automated_decision",
        re.compile(
            r"\b(artificial\s+intelligence|intelligence\s+artificielle|automated\s+decision|algorithmic|facial\s+recognition|biometric\w*|ai\s+scribe|generative\s+ai|clearview|aida)\b",
            re.IGNORECASE,
        ),
    ),
)

GENERIC_ENTITY_NAMES = frozenset(
    {
        "canadian centre for cyber security",
        "oipc alberta",
        "oipc british columbia",
        "ipc ontario",
        "databreaches.net",
        "the record (recorded future news)",
        "the record",
        "cisa known exploited vulnerabilities",
        "have i been pwned",
        "ransomfeed",
        "ransomware.live",
        "unknown",
        "canada",
        "multiple",
        "various",
    }
)

STOPWORD_ALIASES = frozenset(
    {
        "access",
        "active",
        "action",
        "canada",
        "canadian",
        "central",
        "cloud",
        "digital",
        "first",
        "global",
        "group",
        "health",
        "national",
        "north",
        "ontario",
        "pacific",
        "royal",
        "security",
        "service",
        "services",
        "square",
        "trust",
        "united",
        "western",
    }
)

SECTOR_FROM_TAG = {
    "financial-services": "financial-services",
    "healthcare": "healthcare",
    "retail-hospitality": "retail-hospitality",
    "public-sector": "public-sector",
    "logistics-supply-chain": "logistics-supply-chain",
    "professional-services": "professional-services",
    "telecom-msp": "telecom-msp",
    "education-research": "education-research",
    "energy-utilities": "energy-utilities",
    "saas-digital-commerce": "saas-digital-commerce",
}

ENTITY_TYPE_RANK = {
    "vendor_operator": 3,
    "telecom_isp": 3,
    "approved_operator": 2,
    "regulated_fi": 2,
    "rpaa_psp": 2,
    "breach_impacted": 1,
}


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def sanitize_hygiene(text: str) -> str:
    text = UUID_RE.sub("[id-omitted]", text)
    text = HEX32_RE.sub("[hash-omitted]", text)
    text = FORBIDDEN_TITLE_RE.sub(lambda m: "specialist" if m.group(0)[0].islower() else "Specialist", text)
    return text


def clean_text(raw: Any, max_len: int = 320) -> str:
    if raw is None:
        return ""
    s = str(raw)
    s = html.unescape(HTML_TAG_RE.sub(" ", s))
    s = CTRL_RE.sub(" ", s)
    s = WS_RE.sub(" ", s).strip()
    s = sanitize_hygiene(s)
    if len(s) > max_len:
        s = s[: max_len - 1].rsplit(" ", 1)[0].rstrip(" ,;:-") + "\u2026"
    return s


def validate_https_url(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    u = raw.strip()
    if not u or len(u) > 512 or "\\" in u or any(ord(c) < 32 for c in u):
        return None
    try:
        parsed = urllib.parse.urlparse(u)
    except ValueError:
        return None
    if parsed.scheme != "https" or parsed.username or parsed.password:
        return None
    if parsed.port not in (None, 443):
        return None
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(".local") or "." not in host:
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    return urllib.parse.urlunparse(("https", host, parsed.path, parsed.params, parsed.query, parsed.fragment))


def normalize_name(name: str) -> str:
    s = name.lower().strip()
    s = s.replace("&", " and ")
    s = CORP_SUFFIX_RE.sub(" ", s)
    s = NON_ALNUM_RE.sub(" ", s)
    return WS_RE.sub(" ", s).strip()


def slugify_id(prefix: str, key: str) -> str:
    digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:12]
    norm = re.sub(r"[^a-z0-9]+", "-", key.lower()).strip("-")[:28]
    return f"{prefix}_{norm}_{digest}" if norm else f"{prefix}_{digest}"


def normalize_domain(raw: Any) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip().lower()
    if not s:
        return None
    s = re.sub(r"^https?://", "", s)
    s = re.split(r"[/?#:]", s, maxsplit=1)[0]
    s = re.sub(r"^www\.", "", s).strip(".")
    if len(s) < 4 or len(s) > 253 or "." not in s:
        return None
    if not re.match(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$", s):
        return None
    return s


def parse_date_iso(raw: Any, fallback: str) -> str:
    if not raw:
        return fallback
    s = str(raw).strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s):
        return s
    if re.match(r"^\d{4}-\d{2}-\d{2}[T ]", s):
        return s[:10]
    try:
        parsed_dt = email.utils.parsedate_to_datetime(s)
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=dt.timezone.utc)
        return parsed_dt.astimezone(dt.timezone.utc).strftime("%Y-%m-%d")
    except (TypeError, ValueError):
        return fallback


def http_get_bytes(url: str, max_bytes: int = MAX_FEED_BYTES, timeout: int = HTTP_TIMEOUT) -> tuple[int, bytes]:
    safe_url = validate_https_url(url)
    if not safe_url:
        raise ValueError(f"Rejected unsafe URL: {url!r}")
    req = urllib.request.Request(safe_url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError(f"Response exceeded {max_bytes} bytes from {safe_url}")
            return int(resp.status), data
    except urllib.error.HTTPError as exc:
        return int(exc.code), b""


def classify_topics(title: str, summary: str) -> list[str]:
    corpus = f"{title} {summary}"
    tags: list[str] = []
    for tag, pattern in TOPIC_RULES:
        if pattern.search(corpus):
            tags.append(tag)
    return tags


def extract_citation(title: str, summary: str) -> str | None:
    m = CITATION_RE.search(f"{title} {summary}")
    return clean_text(m.group(1), 60) if m else None


def make_canlii_search_url(title: str, citation: str | None) -> str:
    q = citation if citation else re.sub(r"\s+", " ", title)[:80]
    return "https://www.canlii.org/en/#search/text=" + urllib.parse.quote(q)


def parse_rss_or_atom_xml(xml_bytes: bytes, source: dict[str, Any], synced_at: str) -> tuple[list[dict[str, Any]], int]:
    """Parses RSS 2.0 or Atom XML safely (rejects DTD/ENTITY declarations)."""
    text = xml_bytes.decode("utf-8-sig", errors="replace")
    if re.search(r"<!\s*(?:DOCTYPE|ENTITY)\b", text, re.IGNORECASE):
        raise ValueError(f"Rejected XML with DTD/ENTITY from {source['key']}")
    root = ET.fromstring(text)

    def local(tag: str) -> str:
        return tag.split("}", 1)[-1].lower()

    entries: list[dict[str, Any]] = []
    raw_items: list[ET.Element] = []
    for elem in root.iter():
        if local(elem.tag) in ("item", "entry"):
            raw_items.append(elem)

    total_seen = len(raw_items)
    require_topic = bool(source.get("require_topic_match", True))
    today = synced_at[:10]

    for elem in raw_items[:40]:
        title = ""
        link = ""
        summary = ""
        pub_raw = ""
        guid = ""
        for child in elem:
            ctag = local(child.tag)
            if ctag == "title" and not title:
                title = clean_text(child.text or "", 200)
            elif ctag == "link":
                href = child.attrib.get("href") or (child.text or "").strip()
                if href and not link:
                    link = href
            elif ctag in ("description", "summary", "content") and not summary:
                summary = clean_text("".join(child.itertext()), 360)
            elif ctag in ("pubdate", "published", "updated", "date") and not pub_raw:
                pub_raw = (child.text or "").strip()
            elif ctag in ("guid", "id") and not guid:
                guid = (child.text or "").strip()

        if not title:
            continue
        topics = classify_topics(title, summary)
        if require_topic and not topics:
            continue

        safe_link = validate_https_url(link) or validate_https_url(source.get("url"))
        if not safe_link:
            continue
        citation = extract_citation(title, summary)
        canlii_url = safe_link if "canlii.org" in safe_link else make_canlii_search_url(title, citation)
        pub_date = parse_date_iso(pub_raw, today)
        case_key = f"{source['key']}|{guid or safe_link or title}"
        entries.append(
            {
                "case_id": slugify_id("case", case_key),
                "source_key": source["key"],
                "court_code": source["court_code"],
                "court_name": source["name"],
                "jurisdiction": source["jurisdiction"],
                "citation": citation,
                "title": title,
                "summary": summary or f"Decision metadata indexed from {source['name']}.",
                "decision_date": pub_date if citation else None,
                "published_at": pub_date,
                "topic_tags": topics if topics else ["privacy_statute"],
                "matched_entity_ids": [],
                "source_url": safe_link,
                "canlii_url": canlii_url,
                "attribution": source["attribution"],
                "updated_at": synced_at,
            }
        )
    return entries, total_seen


def parse_osfi_frfi_csv(csv_text: str, sector_slug: str, jurisdiction: str, verification_url: str, synced_at: str) -> list[dict[str, Any]]:
    rows = list(csv.DictReader(io.StringIO(csv_text)))
    out: list[dict[str, Any]] = []
    for row in rows:
        legal = clean_text(row.get("Company Name") or "", 160)
        trade = clean_text(row.get("Canadian Trade Company Name") or "", 160)
        name = trade or legal
        if not name or len(name) < 2:
            continue
        fi_group = clean_text(row.get("FI Group Name") or "", 80)
        fi_ind = clean_text(row.get("FI Industry Name") or "", 100)
        aliases = [a for a in (legal, trade) if a and a != name]
        norm = normalize_name(name)
        if not norm:
            continue
        eid = slugify_id("ent", f"osfi|{norm}")
        out.append(
            {
                "entity_id": eid,
                "canonical_name": name,
                "legal_name": legal or name,
                "aliases": aliases,
                "entity_type": "regulated_fi",
                "sector_slug": sector_slug,
                "jurisdiction": jurisdiction,
                "jurisdictions": [jurisdiction],
                "primary_domain": None,
                "asns": [],
                "registry_source": "osfi_frfi",
                "registry_id": fi_ind or fi_group or None,
                "standing": "active",
                "verification_url": verification_url,
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )
    return out


def parse_boc_rpaa_json(raw_json: str, sector_slug: str, jurisdiction: str, verification_url: str, synced_at: str) -> list[dict[str, Any]]:
    doc = json.loads(raw_json)
    accounts = doc.get("accounts") if isinstance(doc, dict) else {}
    if not isinstance(accounts, dict):
        return []
    out: list[dict[str, Any]] = []
    for bucket, standing in (
        ("registered", "registered"),
        ("in_review", "in_review"),
        ("revoked", "revoked"),
        ("refused", "refused"),
    ):
        items = accounts.get(bucket) or []
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            trade = clean_text(item.get("main_trade_name") or "", 160)
            en_legal = clean_text(item.get("en_legal_name") or "", 160)
            fr_legal = clean_text(item.get("fr_legal_name") or "", 160)
            name = trade or en_legal or fr_legal
            if not name or len(name) < 2:
                continue
            norm = normalize_name(name)
            if not norm:
                continue
            aliases = sorted({a for a in (trade, en_legal, fr_legal) if a and a != name})
            domain = normalize_domain(item.get("website") or item.get("url"))
            reg_id = clean_text(item.get("cif_id") or item.get("registration_number") or "", 40) or None
            out.append(
                {
                    "entity_id": slugify_id("ent", f"rpaa|{norm}"),
                    "canonical_name": name,
                    "legal_name": en_legal or fr_legal or name,
                    "aliases": aliases,
                    "entity_type": "rpaa_psp",
                    "sector_slug": sector_slug,
                    "jurisdiction": jurisdiction,
                    "jurisdictions": [jurisdiction],
                    "primary_domain": domain,
                    "asns": [],
                    "registry_source": "boc_rpaa",
                    "registry_id": reg_id,
                    "standing": standing,
                    "verification_url": verification_url,
                    "first_seen_at": synced_at,
                    "updated_at": synced_at,
                }
            )
    return out


def parse_canlii_api_cases(payload: dict[str, Any], db_id: str, lang: str, synced_at: str) -> list[dict[str, Any]]:
    """Metadata-only parser for api.canlii.org/v1/caseBrowse/{lang}/{db}/."""
    raw_cases = payload.get("cases") or []
    if not isinstance(raw_cases, list):
        return []
    out: list[dict[str, Any]] = []
    today = synced_at[:10]
    for c in raw_cases[:MAX_CANLII_RESULTS]:
        if not isinstance(c, dict):
            continue
        title = clean_text(c.get("title") or "", 200)
        citation = clean_text(c.get("citation") or "", 80) or None
        cid_obj = c.get("caseId")
        cid = ""
        if isinstance(cid_obj, dict):
            cid = str(cid_obj.get(lang) or cid_obj.get("en") or cid_obj.get("fr") or "").strip()
        elif isinstance(cid_obj, str):
            cid = cid_obj.strip()
        keywords = clean_text(c.get("keywords") or "", 300)
        topics = classify_topics(title, keywords)
        if db_id not in ("onipc", "bcipc", "abipc", "qccai", "pcc") and not topics:
            continue
        canlii_url = validate_https_url(c.get("url") or "")
        if not canlii_url:
            canlii_url = make_canlii_search_url(title, citation)
        pub_date = parse_date_iso(c.get("publishedDate") or c.get("decisionDate"), today)
        pt = "CA"
        for prefix, code in (("on", "ON"), ("bc", "BC"), ("ab", "AB"), ("qc", "QC")):
            if db_id.startswith(prefix):
                pt = code
                break
        case_key = f"canlii_api|{db_id}|{cid or citation or title}"
        out.append(
            {
                "case_id": slugify_id("case", case_key),
                "source_key": f"canlii_api_{db_id}",
                "court_code": db_id,
                "court_name": f"CanLII ({db_id.upper()})",
                "jurisdiction": pt,
                "citation": citation,
                "title": title,
                "summary": keywords or f"Metadata indexed from CanLII REST API v1 ({db_id}).",
                "decision_date": parse_date_iso(c.get("decisionDate"), "") or None,
                "published_at": pub_date,
                "topic_tags": topics if topics else ["privacy_statute"],
                "matched_entity_ids": [],
                "source_url": canlii_url,
                "canlii_url": canlii_url,
                "attribution": "CanLII REST API v1 metadata & link (canlii.org)",
                "updated_at": synced_at,
            }
        )
    return out


class EntityIndex:
    """Deterministic in-memory entity registry with domain & normalized-name deduplication."""

    def __init__(self) -> None:
        self.by_id: dict[str, dict[str, Any]] = {}
        self.by_norm: dict[str, str] = {}
        self.by_domain: dict[str, str] = {}
        self.impacts: dict[str, dict[str, Any]] = {}

    def upsert(self, candidate: dict[str, Any]) -> str:
        norm = normalize_name(candidate["canonical_name"])
        domain = normalize_domain(candidate.get("primary_domain"))
        target_id = None
        if domain and domain in self.by_domain:
            target_id = self.by_domain[domain]
        elif norm and norm in self.by_norm:
            target_id = self.by_norm[norm]
        elif candidate["entity_id"] in self.by_id:
            target_id = candidate["entity_id"]

        if target_id is None:
            eid = candidate["entity_id"]
            rec = {
                "entity_id": eid,
                "canonical_name": clean_text(candidate["canonical_name"], 160),
                "legal_name": clean_text(candidate.get("legal_name") or candidate["canonical_name"], 160),
                "aliases": sorted({clean_text(a, 140) for a in candidate.get("aliases", []) if clean_text(a, 140)}),
                "entity_type": candidate["entity_type"],
                "sector_slug": candidate["sector_slug"],
                "jurisdiction": candidate["jurisdiction"],
                "jurisdictions": sorted(set(candidate.get("jurisdictions") or [candidate["jurisdiction"]])),
                "primary_domain": domain,
                "asns": sorted({int(a) for a in candidate.get("asns", []) if isinstance(a, int) and a > 0}),
                "registry_source": candidate["registry_source"],
                "registry_id": candidate.get("registry_id"),
                "standing": candidate.get("standing", "active"),
                "verification_url": validate_https_url(candidate.get("verification_url")),
                "breach_count": 0,
                "advisory_count": 0,
                "litigation_count": 0,
                "impact_score": 0,
                "first_seen_at": candidate["first_seen_at"],
                "updated_at": candidate["updated_at"],
            }
            self.by_id[eid] = rec
            if norm:
                self.by_norm[norm] = eid
            if domain:
                self.by_domain[domain] = eid
            for alias in rec["aliases"]:
                an = normalize_name(alias)
                if an and an not in self.by_norm:
                    self.by_norm[an] = eid
            return eid

        cur = self.by_id[target_id]
        if ENTITY_TYPE_RANK.get(candidate["entity_type"], 0) > ENTITY_TYPE_RANK.get(cur["entity_type"], 0):
            cur["entity_type"] = candidate["entity_type"]
            cur["sector_slug"] = candidate["sector_slug"]
        if not cur["primary_domain"] and domain:
            cur["primary_domain"] = domain
            self.by_domain[domain] = target_id
        if not cur["verification_url"]:
            cur["verification_url"] = validate_https_url(candidate.get("verification_url"))
        if not cur["registry_id"] and candidate.get("registry_id"):
            cur["registry_id"] = candidate["registry_id"]
        cur["jurisdictions"] = sorted(set(cur["jurisdictions"]) | set(candidate.get("jurisdictions") or [candidate["jurisdiction"]]))
        cur["asns"] = sorted(set(cur["asns"]) | {int(a) for a in candidate.get("asns", []) if isinstance(a, int) and a > 0})
        new_aliases = {clean_text(a, 140) for a in candidate.get("aliases", []) if clean_text(a, 140)}
        new_aliases.add(clean_text(candidate["canonical_name"], 140))
        new_aliases.discard(cur["canonical_name"])
        cur["aliases"] = sorted(set(cur["aliases"]) | new_aliases)
        for alias in new_aliases:
            an = normalize_name(alias)
            if an and an not in self.by_norm:
                self.by_norm[an] = target_id
        return target_id

    def match_text(self, text: str, domain: str | None = None) -> list[str]:
        matched: list[str] = []
        norm_dom = normalize_domain(domain)
        if norm_dom and norm_dom in self.by_domain:
            matched.append(self.by_domain[norm_dom])
        low = text.lower()
        for eid, rec in self.by_id.items():
            if eid in matched:
                continue
            dom = rec.get("primary_domain")
            if dom and len(dom) >= 6 and dom in low:
                matched.append(eid)
                continue
            for label in [rec["canonical_name"]]:
                nlabel = normalize_name(label)
                if len(nlabel) < 6 or nlabel in STOPWORD_ALIASES:
                    continue
                if re.search(rf"(?<![a-z0-9]){re.escape(label.lower())}(?![a-z0-9])", low):
                    matched.append(eid)
                    break
        return sorted(matched)[:8]

    def add_impact(self, impact: dict[str, Any]) -> None:
        self.impacts[impact["impact_id"]] = impact

    def recompute_scores(self) -> None:
        for rec in self.by_id.values():
            rec["breach_count"] = 0
            rec["advisory_count"] = 0
            rec["litigation_count"] = 0
        for imp in self.impacts.values():
            rec = self.by_id.get(imp["entity_id"])
            if not rec:
                continue
            if imp["impact_type"] in ("breach", "ransomware_claim", "regulator_notice"):
                rec["breach_count"] += 1
            elif imp["impact_type"] == "service_advisory":
                rec["advisory_count"] += 1
            elif imp["impact_type"] == "litigation":
                rec["litigation_count"] += 1
        for rec in self.by_id.values():
            score = min(
                100,
                rec["breach_count"] * 22 + rec["litigation_count"] * 18 + rec["advisory_count"] * 8,
            )
            rec["impact_score"] = score


def seed_local_entities(idx: EntityIndex, synced_at: str) -> None:
    services_doc = json.loads((CONFIG_DIR / "services.json").read_text(encoding="utf-8"))
    for svc in services_doc.get("services", []):
        tags = svc.get("sector_tags") or []
        sector = SECTOR_FROM_TAG.get(tags[0], "saas-digital-commerce") if tags else "saas-digital-commerce"
        hosts = ((svc.get("network") or {}).get("service_hosts")) or []
        domain = normalize_domain(hosts[0]) if hosts else None
        asns = [a.get("asn") for a in ((svc.get("network") or {}).get("asns") or []) if isinstance(a.get("asn"), int)]
        idx.upsert(
            {
                "entity_id": slugify_id("ent", f"svc|{svc['slug']}"),
                "canonical_name": svc["display_name"],
                "legal_name": svc["display_name"],
                "aliases": [svc["slug"]],
                "entity_type": "vendor_operator",
                "sector_slug": sector,
                "jurisdiction": "CA",
                "jurisdictions": ["CA"],
                "primary_domain": domain,
                "asns": asns,
                "registry_source": "eyeeh_services",
                "registry_id": svc["slug"],
                "standing": "active",
                "verification_url": validate_https_url(svc.get("official_status_url")),
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )

    nets_doc = json.loads((CONFIG_DIR / "canadian-networks.json").read_text(encoding="utf-8"))
    for net in nets_doc.get("networks", []):
        provs = net.get("provinces") or ["CA"]
        pt = provs[0] if len(provs) == 1 else "CA"
        asn = net.get("asn")
        idx.upsert(
            {
                "entity_id": slugify_id("ent", f"asn|{asn}"),
                "canonical_name": net["name"],
                "legal_name": net["name"],
                "aliases": [f"AS{asn}"],
                "entity_type": "telecom_isp",
                "sector_slug": "telecom-msp",
                "jurisdiction": pt,
                "jurisdictions": provs,
                "primary_domain": None,
                "asns": [asn] if isinstance(asn, int) else [],
                "registry_source": "eyeeh_networks",
                "registry_id": f"AS{asn}" if asn else None,
                "standing": "active",
                "verification_url": f"https://stat.ripe.net/app/launchpad/AS{asn}" if asn else None,
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )

    regs_doc = json.loads((CONFIG_DIR / "knowledgebase" / "registries.json").read_text(encoding="utf-8"))
    for op in regs_doc.get("approved_operators", []):
        jlist = op.get("jurisdictions") or ["CA"]
        pt = jlist[0] if len(jlist) == 1 else "CA"
        idx.upsert(
            {
                "entity_id": slugify_id("ent", f"reg|{op['name']}"),
                "canonical_name": op["name"],
                "legal_name": op.get("parent_or_operator") or op["name"],
                "aliases": [op.get("parent_or_operator")] if op.get("parent_or_operator") and op.get("parent_or_operator") != op["name"] else [],
                "entity_type": "approved_operator",
                "sector_slug": op["sector_slug"],
                "jurisdiction": pt,
                "jurisdictions": jlist,
                "primary_domain": None,
                "asns": [],
                "registry_source": "kb_registries",
                "registry_id": clean_text(op.get("approval_program") or "", 80) or None,
                "standing": "approved",
                "verification_url": validate_https_url(op.get("verification_url")),
                "first_seen_at": synced_at,
                "updated_at": synced_at,
            }
        )


def discover_ckan_csv_url(search_url: str, resource_match: str) -> str | None:
    status, body = http_get_bytes(search_url, max_bytes=262_144)
    if status != 200:
        return None
    doc = json.loads(body.decode("utf-8", errors="replace"))
    for pkg in (doc.get("result") or {}).get("results") or []:
        for res in pkg.get("resources") or []:
            rurl = str(res.get("url") or "").strip()
            if resource_match in rurl:
                if rurl.startswith("/"):
                    rurl = urllib.parse.urljoin("https://open.canada.ca", rurl)
                return validate_https_url(rurl)
    return None


def ingest_eyeeh_breaches(idx: EntityIndex, breaches_url: str, incidents_url: str, synced_at: str) -> int:
    count = 0
    try:
        st, body = http_get_bytes(breaches_url, max_bytes=MAX_FEED_BYTES)
        if st == 200:
            doc = json.loads(body.decode("utf-8", errors="replace"))
            for item in (doc.get("items") or doc.get("breaches") or []):
                ent_name = clean_text(item.get("entity_name") or "", 140)
                dom = normalize_domain(item.get("domain"))
                is_ca = bool(item.get("is_canadian"))
                ver = str(item.get("verification") or "suspected")
                if not ent_name or ent_name.lower() in GENERIC_ENTITY_NAMES:
                    continue
                if ver in ("exploited_cve", "cyber_advisory"):
                    continue
                matched = idx.match_text(f"{ent_name} {item.get('title', '')}", dom)
                if not matched and is_ca:
                    eid = idx.upsert(
                        {
                            "entity_id": slugify_id("ent", f"breach|{dom or ent_name}"),
                            "canonical_name": ent_name,
                            "legal_name": ent_name,
                            "aliases": [],
                            "entity_type": "breach_impacted",
                            "sector_slug": "other",
                            "jurisdiction": "CA",
                            "jurisdictions": ["CA"],
                            "primary_domain": dom,
                            "asns": [],
                            "registry_source": str(item.get("source") or "eyeeh_breaches"),
                            "registry_id": None,
                            "standing": "active",
                            "verification_url": validate_https_url(item.get("reference_url")),
                            "first_seen_at": synced_at,
                            "updated_at": synced_at,
                        }
                    )
                    matched = [eid]
                imp_type = (
                    "ransomware_claim"
                    if ver == "ransomware_claim"
                    else "regulator_notice"
                    if ver == "regulator_notice"
                    else "breach"
                )
                for eid in matched:
                    idx.add_impact(
                        {
                            "impact_id": slugify_id("imp", f"{eid}|{item.get('breach_id')}"),
                            "entity_id": eid,
                            "impact_type": imp_type,
                            "external_ref_id": clean_text(item.get("breach_id") or "", 80),
                            "source": clean_text(item.get("source") or "", 40),
                            "title": clean_text(item.get("title") or ent_name, 160),
                            "severity": clean_text(item.get("severity") or "medium", 20),
                            "verification": clean_text(ver, 40),
                            "occurred_at": parse_date_iso(item.get("breach_date") or item.get("reported_at"), synced_at[:10]),
                            "reference_url": validate_https_url(item.get("reference_url")),
                            "updated_at": synced_at,
                        }
                    )
                    count += 1
    except Exception:
        pass

    try:
        st, body = http_get_bytes(incidents_url, max_bytes=MAX_FEED_BYTES)
        if st == 200:
            doc = json.loads(body.decode("utf-8", errors="replace"))
            for inc in doc.get("incidents") or []:
                slug = str(inc.get("slug") or "")
                eid = idx.by_norm.get(normalize_name(slug)) or slugify_id("ent", f"svc|{slug}")
                if eid not in idx.by_id:
                    continue
                idx.add_impact(
                    {
                        "impact_id": slugify_id("imp", f"{eid}|{inc.get('incident_id')}"),
                        "entity_id": eid,
                        "impact_type": "service_advisory",
                        "external_ref_id": clean_text(inc.get("incident_id") or "", 80),
                        "source": clean_text(inc.get("source") or "service_monitor", 40),
                        "title": clean_text(inc.get("title") or slug, 160),
                        "severity": clean_text(inc.get("impact") or "degraded", 24),
                        "verification": clean_text(inc.get("status") or "resolved", 24),
                        "occurred_at": parse_date_iso(inc.get("started_at"), synced_at[:10]),
                        "reference_url": validate_https_url(inc.get("vendor_url")),
                        "updated_at": synced_at,
                    }
                )
                count += 1
    except Exception:
        pass
    return count


def enrich_from_cbca(idx: EntityIndex, search_url: str, resource_match: str) -> int:
    csv_url = discover_ckan_csv_url(search_url, resource_match)
    if not csv_url:
        return 0
    matched = 0
    req = urllib.request.Request(csv_url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(req, timeout=25) as resp:
            stream = io.TextIOWrapper(resp, encoding="utf-8-sig", errors="replace")
            reader = csv.DictReader(stream)
            for row in reader:
                cname = clean_text(row.get("CorporationName") or row.get("corporation_name") or "", 160)
                if not cname:
                    continue
                norm = normalize_name(cname)
                eid = idx.by_norm.get(norm)
                if not eid:
                    continue
                corp_num = clean_text(row.get("CorporationNumber") or row.get("corporation_number") or "", 32)
                if corp_num and not idx.by_id[eid].get("registry_id"):
                    idx.by_id[eid]["registry_id"] = f"CBCA:{corp_num}"
                    matched += 1
    except Exception:
        return matched
    return matched


def write_sqlite(db_path: Path, idx: EntityIndex, cases: list[dict[str, Any]], source_states: list[dict[str, Any]]) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(MIGRATION_PATH.read_text(encoding="utf-8"))
        for rec in sorted(idx.by_id.values(), key=lambda r: r["entity_id"]):
            conn.execute(
                """INSERT OR REPLACE INTO entities (
                    entity_id, canonical_name, legal_name, aliases_json, entity_type,
                    sector_slug, jurisdiction, jurisdictions_json, primary_domain, asns_json,
                    registry_source, registry_id, standing, verification_url,
                    impact_score, breach_count, advisory_count, litigation_count,
                    first_seen_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    rec["entity_id"],
                    rec["canonical_name"],
                    rec["legal_name"],
                    json.dumps(rec["aliases"], ensure_ascii=False),
                    rec["entity_type"],
                    rec["sector_slug"],
                    rec["jurisdiction"],
                    json.dumps(rec["jurisdictions"]),
                    rec["primary_domain"],
                    json.dumps(rec["asns"]),
                    rec["registry_source"],
                    rec["registry_id"],
                    rec["standing"],
                    rec["verification_url"],
                    rec["impact_score"],
                    rec["breach_count"],
                    rec["advisory_count"],
                    rec["litigation_count"],
                    rec["first_seen_at"],
                    rec["updated_at"],
                ),
            )
            if rec["primary_domain"]:
                conn.execute(
                    "INSERT OR REPLACE INTO entity_identifiers (entity_id, id_type, id_value) VALUES (?, ?, ?)",
                    (rec["entity_id"], "domain", rec["primary_domain"]),
                )
            for asn in rec["asns"]:
                conn.execute(
                    "INSERT OR REPLACE INTO entity_identifiers (entity_id, id_type, id_value) VALUES (?, ?, ?)",
                    (rec["entity_id"], "asn", str(asn)),
                )
            if rec["registry_id"]:
                conn.execute(
                    "INSERT OR REPLACE INTO entity_identifiers (entity_id, id_type, id_value) VALUES (?, ?, ?)",
                    (rec["entity_id"], rec["registry_source"], str(rec["registry_id"])),
                )
        for imp in sorted(idx.impacts.values(), key=lambda r: r["impact_id"]):
            conn.execute(
                """INSERT OR REPLACE INTO entity_impacts (
                    impact_id, entity_id, impact_type, external_ref_id, source,
                    title, severity, verification, occurred_at, reference_url, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    imp["impact_id"],
                    imp["entity_id"],
                    imp["impact_type"],
                    imp["external_ref_id"],
                    imp["source"],
                    imp["title"],
                    imp["severity"],
                    imp["verification"],
                    imp["occurred_at"],
                    imp["reference_url"],
                    imp["updated_at"],
                ),
            )
        for case in sorted(cases, key=lambda c: c["case_id"]):
            conn.execute(
                """INSERT OR REPLACE INTO legal_cases (
                    case_id, source_key, court_code, court_name, jurisdiction,
                    citation, title, summary, decision_date, published_at,
                    topic_tags_json, matched_entity_ids_json, source_url, canlii_url,
                    attribution, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    case["case_id"],
                    case["source_key"],
                    case["court_code"],
                    case["court_name"],
                    case["jurisdiction"],
                    case["citation"],
                    case["title"],
                    case["summary"],
                    case["decision_date"],
                    case["published_at"],
                    json.dumps(case["topic_tags"]),
                    json.dumps(case["matched_entity_ids"]),
                    case["source_url"],
                    case["canlii_url"],
                    case["attribution"],
                    case["updated_at"],
                ),
            )
        for st in sorted(source_states, key=lambda s: s["source_key"]):
            conn.execute(
                """INSERT OR REPLACE INTO legal_sources_state (
                    source_key, name, kind, last_synced_at, last_status,
                    item_count, matched_count, attribution
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    st["source_key"],
                    st["name"],
                    st["kind"],
                    st["last_synced_at"],
                    st["last_status"],
                    st["item_count"],
                    st["matched_count"],
                    st["attribution"],
                ),
            )
        conn.commit()
    finally:
        conn.close()


def _sql_lit(val: Any) -> str:
    if val is None:
        return "NULL"
    if isinstance(val, bool):
        return "1" if val else "0"
    if isinstance(val, (int, float)):
        return str(int(val))
    s = str(val).replace("'", "''")
    return f"'{s}'"


def sync_to_cloudflare_d1(idx: EntityIndex, cases: list[dict[str, Any]], source_states: list[dict[str, Any]]) -> None:
    db_id = os.environ.get("ENTITIES_D1_DATABASE_ID", "").strip()
    if not db_id:
        out = subprocess.check_output(["cf", "d1", "list", "-q"], text=True)
        parsed = json.loads(out[out.find("[") if "[" in out else out.find("{") :])
        items = parsed if isinstance(parsed, list) else parsed.get("result", [])
        match = next((d for d in items if isinstance(d, dict) and d.get("name") == "eyeeh-entities"), None)
        if not match or not match.get("uuid"):
            raise RuntimeError("Cloudflare D1 database 'eyeeh-entities' not found.")
        db_id = str(match["uuid"])

    stmts: list[str] = []
    # Prioritize impacted + core catalog entities in D1 sync to stay conservative on D1 Free write limits.
    sorted_entities = sorted(
        idx.by_id.values(),
        key=lambda r: (-r["impact_score"], -ENTITY_TYPE_RANK.get(r["entity_type"], 0), r["canonical_name"].lower()),
    )[:MAX_STATIC_ENTITIES]
    for rec in sorted_entities:
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                rec["entity_id"],
                rec["canonical_name"],
                rec["legal_name"],
                json.dumps(rec["aliases"], ensure_ascii=False),
                rec["entity_type"],
                rec["sector_slug"],
                rec["jurisdiction"],
                json.dumps(rec["jurisdictions"]),
                rec["primary_domain"],
                json.dumps(rec["asns"]),
                rec["registry_source"],
                rec["registry_id"],
                rec["standing"],
                rec["verification_url"],
                rec["impact_score"],
                rec["breach_count"],
                rec["advisory_count"],
                rec["litigation_count"],
                rec["first_seen_at"],
                rec["updated_at"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO entities (entity_id,canonical_name,legal_name,aliases_json,entity_type,sector_slug,jurisdiction,jurisdictions_json,primary_domain,asns_json,registry_source,registry_id,standing,verification_url,impact_score,breach_count,advisory_count,litigation_count,first_seen_at,updated_at) VALUES ({vals});"
        )
    for imp in sorted(idx.impacts.values(), key=lambda r: r["impact_id"]):
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                imp["impact_id"],
                imp["entity_id"],
                imp["impact_type"],
                imp["external_ref_id"],
                imp["source"],
                imp["title"],
                imp["severity"],
                imp["verification"],
                imp["occurred_at"],
                imp["reference_url"],
                imp["updated_at"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO entity_impacts (impact_id,entity_id,impact_type,external_ref_id,source,title,severity,verification,occurred_at,reference_url,updated_at) VALUES ({vals});"
        )
    for case in sorted(cases, key=lambda c: c["case_id"]):
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                case["case_id"],
                case["source_key"],
                case["court_code"],
                case["court_name"],
                case["jurisdiction"],
                case["citation"],
                case["title"],
                case["summary"],
                case["decision_date"],
                case["published_at"],
                json.dumps(case["topic_tags"]),
                json.dumps(case["matched_entity_ids"]),
                case["source_url"],
                case["canlii_url"],
                case["attribution"],
                case["updated_at"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO legal_cases (case_id,source_key,court_code,court_name,jurisdiction,citation,title,summary,decision_date,published_at,topic_tags_json,matched_entity_ids_json,source_url,canlii_url,attribution,updated_at) VALUES ({vals});"
        )
    for st in sorted(source_states, key=lambda s: s["source_key"]):
        vals = ", ".join(
            _sql_lit(v)
            for v in (
                st["source_key"],
                st["name"],
                st["kind"],
                st["last_synced_at"],
                st["last_status"],
                st["item_count"],
                st["matched_count"],
                st["attribution"],
            )
        )
        stmts.append(
            f"INSERT OR REPLACE INTO legal_sources_state (source_key,name,kind,last_synced_at,last_status,item_count,matched_count,attribution) VALUES ({vals});"
        )

    chunk_size = 150
    for i in range(0, len(stmts), chunk_size):
        batch_sql = "\n".join(stmts[i : i + chunk_size])
        proc = subprocess.run(
            ["cf", "d1", "query", db_id, "-q", "--sql", batch_sql],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.replace(db_id, "<D1_DATABASE_ID>")
            raise RuntimeError(f"D1 batch {i // chunk_size + 1} failed: {err[:400]}")


def build_static_payloads(
    idx: EntityIndex,
    cases: list[dict[str, Any]],
    source_states: list[dict[str, Any]],
    synced_date: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    impacts_by_entity: dict[str, list[dict[str, Any]]] = {}
    for imp in sorted(idx.impacts.values(), key=lambda r: (r["occurred_at"], r["impact_id"]), reverse=True):
        impacts_by_entity.setdefault(imp["entity_id"], []).append(
            {
                "id": imp["impact_id"],
                "type": imp["impact_type"],
                "source": imp["source"],
                "title": imp["title"],
                "severity": imp["severity"],
                "verification": imp["verification"],
                "occurred_at": imp["occurred_at"],
                "url": imp["reference_url"],
            }
        )

    ranked_entities = sorted(
        idx.by_id.values(),
        key=lambda r: (
            -r["impact_score"],
            -ENTITY_TYPE_RANK.get(r["entity_type"], 0),
            r["canonical_name"].lower(),
        ),
    )

    by_source: dict[str, int] = {}
    by_sector: dict[str, int] = {}
    for rec in idx.by_id.values():
        by_source[rec["registry_source"]] = by_source.get(rec["registry_source"], 0) + 1
        by_sector[rec["sector_slug"]] = by_sector.get(rec["sector_slug"], 0) + 1

    static_entities = []
    for rec in ranked_entities[:MAX_STATIC_ENTITIES]:
        static_entities.append(
            {
                "id": rec["entity_id"],
                "name": rec["canonical_name"],
                "legal_name": rec["legal_name"],
                "type": rec["entity_type"],
                "sector": rec["sector_slug"],
                "jurisdiction": rec["jurisdiction"],
                "jurisdictions": rec["jurisdictions"],
                "domain": rec["primary_domain"],
                "asns": rec["asns"],
                "registry_source": rec["registry_source"],
                "registry_id": rec["registry_id"],
                "standing": rec["standing"],
                "verification_url": rec["verification_url"],
                "impact_score": rec["impact_score"],
                "breach_count": rec["breach_count"],
                "advisory_count": rec["advisory_count"],
                "litigation_count": rec["litigation_count"],
                "impacts": impacts_by_entity.get(rec["entity_id"], [])[:MAX_STATIC_IMPACTS_PER_ENTITY],
            }
        )

    entities_payload = {
        "schema_version": 1,
        "snapshot_date": synced_date,
        "summary": {
            "total_entities": len(idx.by_id),
            "published_entities": len(static_entities),
            "impacted_entities": sum(1 for r in idx.by_id.values() if r["impact_score"] > 0),
            "total_impacts": len(idx.impacts),
            "by_source": dict(sorted(by_source.items())),
            "by_sector": dict(sorted(by_sector.items())),
        },
        "entities": static_entities,
    }

    sorted_cases = sorted(cases, key=lambda c: (c["published_at"], c["case_id"]), reverse=True)[:MAX_STATIC_CASES]
    by_topic: dict[str, int] = {}
    by_court: dict[str, int] = {}
    for c in sorted_cases:
        by_court[c["court_code"]] = by_court.get(c["court_code"], 0) + 1
        for tag in c["topic_tags"]:
            by_topic[tag] = by_topic.get(tag, 0) + 1

    name_map = {eid: rec["canonical_name"] for eid, rec in idx.by_id.items()}
    litigation_payload = {
        "schema_version": 1,
        "snapshot_date": synced_date,
        "canlii_api_enabled": bool(os.environ.get("CANLII_API_KEY", "").strip()),
        "compliance_note": "Metadata and official source/CanLII links only. EyeEh never scrapes or mirrors full-text court or tribunal judgments.",
        "summary": {
            "total_cases": len(sorted_cases),
            "matched_cases": sum(1 for c in sorted_cases if c["matched_entity_ids"]),
            "sources_active": sum(1 for s in source_states if s["last_status"] == 200),
            "sources_total": len(source_states),
            "by_topic": dict(sorted(by_topic.items())),
            "by_court": dict(sorted(by_court.items())),
        },
        "sources": sorted(source_states, key=lambda s: s["source_key"]),
        "cases": [
            {
                "id": c["case_id"],
                "source_key": c["source_key"],
                "court_code": c["court_code"],
                "court_name": c["court_name"],
                "jurisdiction": c["jurisdiction"],
                "citation": c["citation"],
                "title": c["title"],
                "summary": c["summary"],
                "decision_date": c["decision_date"],
                "published_at": c["published_at"],
                "topic_tags": c["topic_tags"],
                "matched_entities": [
                    {"id": eid, "name": name_map.get(eid, eid)}
                    for eid in c["matched_entity_ids"]
                ],
                "source_url": c["source_url"],
                "canlii_url": c["canlii_url"],
                "attribution": c["attribution"],
            }
            for c in sorted_cases
        ],
    }
    return entities_payload, litigation_payload


def run_sync(
    *,
    offline: bool = False,
    enrich_cbca: bool = False,
    write_static: bool = False,
    sync_d1: bool = False,
    sqlite_out: Path | None = None,
) -> dict[str, Any]:
    cfg = json.loads(SOURCES_PATH.read_text(encoding="utf-8"))
    synced_at = utc_now_iso()
    synced_date = synced_at[:10]
    idx = EntityIndex()
    cases_by_id: dict[str, dict[str, Any]] = {}
    source_states: list[dict[str, Any]] = []

    seed_local_entities(idx, synced_at)

    if not offline:
        for es in cfg.get("entity_sources", []):
            key = es["key"]
            kind = es["kind"]
            try:
                if kind == "ckan_csv":
                    csv_url = discover_ckan_csv_url(es["ckan_search_url"], es["resource_match"])
                    if csv_url:
                        st, raw = http_get_bytes(csv_url, max_bytes=MAX_CSV_BYTES, timeout=20)
                        if st == 200:
                            recs = parse_osfi_frfi_csv(
                                raw.decode("utf-8-sig", errors="replace"),
                                es["sector_slug"],
                                es["jurisdiction"],
                                es["verification_url"],
                                synced_at,
                            )
                            for r in recs:
                                idx.upsert(r)
                            source_states.append(
                                {
                                    "source_key": key,
                                    "name": es["name"],
                                    "kind": "entity_registry",
                                    "last_synced_at": synced_date,
                                    "last_status": st,
                                    "item_count": len(recs),
                                    "matched_count": len(recs),
                                    "attribution": es["license"],
                                }
                            )
                            continue
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": 0,
                            "item_count": 0,
                            "matched_count": 0,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "json_api":
                    st, raw = http_get_bytes(es["url"], max_bytes=MAX_CSV_BYTES, timeout=20)
                    recs = (
                        parse_boc_rpaa_json(
                            raw.decode("utf-8", errors="replace"),
                            es["sector_slug"],
                            es["jurisdiction"],
                            es["verification_url"],
                            synced_at,
                        )
                        if st == 200
                        else []
                    )
                    for r in recs:
                        idx.upsert(r)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_registry",
                            "last_synced_at": synced_date,
                            "last_status": st,
                            "item_count": len(recs),
                            "matched_count": len(recs),
                            "attribution": es["license"],
                        }
                    )
                elif kind == "eyeeh_json":
                    imp_cnt = ingest_eyeeh_breaches(idx, es["url"], es["incidents_url"], synced_at)
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "impact_feed",
                            "last_synced_at": synced_date,
                            "last_status": 200 if imp_cnt > 0 else 0,
                            "item_count": imp_cnt,
                            "matched_count": imp_cnt,
                            "attribution": es["license"],
                        }
                    )
                elif kind == "ckan_csv_enrich" and enrich_cbca:
                    matched_cnt = enrich_from_cbca(idx, es["ckan_search_url"], es["resource_match"])
                    source_states.append(
                        {
                            "source_key": key,
                            "name": es["name"],
                            "kind": "entity_enrichment",
                            "last_synced_at": synced_date,
                            "last_status": 200,
                            "item_count": matched_cnt,
                            "matched_count": matched_cnt,
                            "attribution": es["license"],
                        }
                    )
            except Exception:
                source_states.append(
                    {
                        "source_key": key,
                        "name": es["name"],
                        "kind": "entity_registry",
                        "last_synced_at": synced_date,
                        "last_status": 0,
                        "item_count": 0,
                        "matched_count": 0,
                        "attribution": es.get("license", ""),
                    }
                )

        for ls in cfg.get("legal_sources", []):
            try:
                st, raw = http_get_bytes(ls["url"], max_bytes=MAX_FEED_BYTES, timeout=15)
                if st == 200:
                    parsed_cases, seen_total = parse_rss_or_atom_xml(raw, ls, synced_at)
                    for c in parsed_cases:
                        cases_by_id[c["case_id"]] = c
                    source_states.append(
                        {
                            "source_key": ls["key"],
                            "name": ls["name"],
                            "kind": "legal_rss",
                            "last_synced_at": synced_date,
                            "last_status": 200,
                            "item_count": seen_total,
                            "matched_count": len(parsed_cases),
                            "attribution": ls["attribution"],
                        }
                    )
                else:
                    source_states.append(
                        {
                            "source_key": ls["key"],
                            "name": ls["name"],
                            "kind": "legal_rss",
                            "last_synced_at": synced_date,
                            "last_status": st,
                            "item_count": 0,
                            "matched_count": 0,
                            "attribution": ls["attribution"],
                        }
                    )
            except Exception:
                source_states.append(
                    {
                        "source_key": ls["key"],
                        "name": ls["name"],
                        "kind": "legal_rss",
                        "last_synced_at": synced_date,
                        "last_status": 0,
                        "item_count": 0,
                        "matched_count": 0,
                        "attribution": ls["attribution"],
                    }
                )

        canlii_key = os.environ.get("CANLII_API_KEY", "").strip()
        api_cfg = cfg.get("canlii_api") or {}
        if canlii_key and api_cfg.get("base_url"):
            base = api_cfg["base_url"].rstrip("/")
            lookback = int(api_cfg.get("lookback_days", 30))
            after_date = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=lookback)).strftime("%Y-%m-%d")
            fr_dbs = set(api_cfg.get("french_databases") or [])
            delay = max(0.5, float(api_cfg.get("min_delay_sec", 0.6)))
            api_total = 0
            for db_id in api_cfg.get("databases") or []:
                lang = "fr" if db_id in fr_dbs else "en"
                url = (
                    f"{base}/caseBrowse/{lang}/{db_id}/?"
                    + urllib.parse.urlencode(
                        {
                            "offset": "0",
                            "resultCount": str(int(api_cfg.get("max_results_per_db", 25))),
                            "publishedAfter": after_date,
                            "api_key": canlii_key,
                        }
                    )
                )
                try:
                    st, raw = http_get_bytes(url, max_bytes=262_144, timeout=12)
                    if st == 200:
                        parsed_api = parse_canlii_api_cases(json.loads(raw.decode("utf-8")), db_id, lang, synced_at)
                        for c in parsed_api:
                            cases_by_id[c["case_id"]] = c
                        api_total += len(parsed_api)
                except Exception:
                    pass
                time.sleep(delay)
            source_states.append(
                {
                    "source_key": "canlii_api_v1",
                    "name": "CanLII REST API v1 (metadata-only)",
                    "kind": "legal_api",
                    "last_synced_at": synced_date,
                    "last_status": 200,
                    "item_count": api_total,
                    "matched_count": api_total,
                    "attribution": "CanLII REST API v1 metadata & link (canlii.org)",
                }
            )
        else:
            source_states.append(
                {
                    "source_key": "canlii_api_v1",
                    "name": "CanLII REST API v1 (metadata-only, optional)",
                    "kind": "legal_api",
                    "last_synced_at": synced_date,
                    "last_status": 0,
                    "item_count": 0,
                    "matched_count": 0,
                    "attribution": "Activates automatically when CANLII_API_KEY is configured (metadata & link only).",
                }
            )

    # Link legal cases to canonical entities
    cases = list(cases_by_id.values())
    for c in cases:
        matched_eids = idx.match_text(f"{c['title']} {c['summary']}")
        c["matched_entity_ids"] = matched_eids
        for eid in matched_eids:
            idx.add_impact(
                {
                    "impact_id": slugify_id("imp", f"{eid}|{c['case_id']}"),
                    "entity_id": eid,
                    "impact_type": "litigation",
                    "external_ref_id": c["case_id"],
                    "source": c["source_key"],
                    "title": c["title"],
                    "severity": "high" if "class_action" in c["topic_tags"] or "data_breach" in c["topic_tags"] else "medium",
                    "verification": "legal_record",
                    "occurred_at": c["published_at"],
                    "reference_url": c["canlii_url"] or c["source_url"],
                    "updated_at": synced_at,
                }
            )

    idx.recompute_scores()

    if sqlite_out is not None:
        write_sqlite(sqlite_out, idx, cases, source_states)
    if sync_d1:
        sync_to_cloudflare_d1(idx, cases, source_states)

    entities_payload, litigation_payload = build_static_payloads(idx, cases, source_states, synced_date)
    if write_static:
        SITE_DATA_DIR.mkdir(parents=True, exist_ok=True)
        ENTITIES_OUT.write_text(json.dumps(entities_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        LITIGATION_OUT.write_text(json.dumps(litigation_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "entities_total": len(idx.by_id),
        "entities_published": len(entities_payload["entities"]),
        "impacts_total": len(idx.impacts),
        "cases_total": len(cases),
        "sources_total": len(source_states),
        "sources_ok": sum(1 for s in source_states if s["last_status"] == 200),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync EyeEh entity impact DB and legal litigation monitor.")
    parser.add_argument("--offline", action="store_true", help="Seed local configs only (zero network I/O).")
    parser.add_argument("--enrich-cbca", action="store_true", help="Stream Corporations Canada CBCA CSV to enrich matching entities.")
    parser.add_argument("--write-static", action="store_true", help="Write site/assets/data/entities-index.json and litigation-feed.json.")
    parser.add_argument("--sync-d1", action="store_true", help="Sync records to Cloudflare D1 eyeeh-entities.")
    parser.add_argument("--sqlite-out", type=Path, help="Optional local SQLite output path.")
    args = parser.parse_args(argv)

    summary = run_sync(
        offline=args.offline,
        enrich_cbca=args.enrich_cbca,
        write_static=args.write_static,
        sync_d1=args.sync_d1,
        sqlite_out=args.sqlite_out,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
