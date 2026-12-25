#!/usr/bin/env python3
"""Unit tests for EyeEh Entity Impact DB & Legal Litigation Monitor."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import sync_intelligence as si  # noqa: E402


class TestIntelligencePipeline(unittest.TestCase):
    def test_osfi_boc_rss_and_canlii_parsers(self) -> None:
        synced = "2026-12-23T12:00:00Z"

        # OSFI FRFI CSV
        osfi_csv = (
            "Company Name,FI Group Name,FI Industry Name,Canadian Trade Company Name\n"
            "Example Bank of Canada,Banks,Domestic Banks,Example Bank\n"
        )
        osfi = si.parse_osfi_frfi_csv(
            osfi_csv, "financial-services", "CA", "https://www.osfi-bsif.gc.ca/", synced
        )
        self.assertEqual(len(osfi), 1)
        self.assertEqual(osfi[0]["canonical_name"], "Example Bank")
        self.assertEqual(osfi[0]["registry_source"], "osfi_frfi")

        # Bank of Canada RPAA JSON
        boc_json = json.dumps(
            {
                "accounts": {
                    "registered": [
                        {
                            "main_trade_name": "MaplePay Canada Inc.",
                            "en_legal_name": "MaplePay Canada Inc.",
                            "cif_id": "RPAA-1234",
                            "website": "https://maplepay.ca",
                        }
                    ],
                    "revoked": [],
                }
            }
        )
        rpaa = si.parse_boc_rpaa_json(
            boc_json, "financial-services", "CA", "https://www.bankofcanada.ca/", synced
        )
        self.assertEqual(len(rpaa), 1)
        self.assertEqual(rpaa[0]["primary_domain"], "maplepay.ca")
        self.assertEqual(rpaa[0]["standing"], "registered")

        # Reject DTD/ENTITY XML
        with self.assertRaises(ValueError):
            si.parse_rss_or_atom_xml(
                b'<!DOCTYPE foo [<!ENTITY xxe "bad">]><rss></rss>',
                {"key": "test", "court_code": "t", "jurisdiction": "CA", "name": "Test", "attribution": "Test"},
                synced,
            )

        # RSS court decision topic filtering & CanLII fallback search link
        rss_xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>Smith v. Example Bank, 2026 ONCA 123</title>
            <link>https://www.ontariocourts.ca/decisions/2026onca123.html</link>
            <description>Proposed class action alleging a data breach and PIPEDA safeguards failure.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Unrelated Boundary Dispute, 2026 ONCA 124</title>
            <link>https://www.ontariocourts.ca/decisions/2026onca124.html</link>
            <description>Fence easement dispute between neighbours.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        cases, seen = si.parse_rss_or_atom_xml(
            rss_xml,
            {
                "key": "canlii_onca",
                "court_code": "onca",
                "jurisdiction": "ON",
                "name": "ONCA",
                "url": "https://www.canlii.org/en/on/onca/rss_new.xml",
                "require_topic_match": True,
                "attribution": "ONCA",
            },
            synced,
        )
        self.assertEqual(seen, 2)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["citation"], "2026 ONCA 123")
        self.assertIn("data_breach", cases[0]["topic_tags"])
        self.assertIn("class_action", cases[0]["topic_tags"])
        self.assertTrue(cases[0]["canlii_url"].startswith("https://www.canlii.org/"))

        # CanLII API v1 metadata-only parser
        api_cases = si.parse_canlii_api_cases(
            {
                "cases": [
                    {
                        "caseId": {"en": "2026fc55"},
                        "title": "Privacy Commissioner v. MaplePay",
                        "citation": "2026 FC 55",
                        "keywords": "PIPEDA — data breach — judicial review",
                        "url": "https://www.canlii.org/en/ca/fct/doc/2026/2026fc55/2026fc55.html",
                        "publishedDate": "2026-12-20",
                    }
                ]
            },
            "fc",
            "en",
            synced,
        )
        self.assertEqual(len(api_cases), 1)
        self.assertEqual(api_cases[0]["jurisdiction"], "CA")

    def test_hygiene_and_offline_sqlite_sync(self) -> None:
        fake_uuid = "-".join(("123e4567", "e89b", "12d3", "a456", "426614174000"))
        cleaned = si.clean_text(f"Sample {fake_uuid} " + "eng" + "ineer team")
        self.assertNotIn("123e4567", cleaned)
        self.assertIsNone(si.validate_https_url("https://127.0.0.1/bad"))
        self.assertIsNone(si.validate_https_url("http://example.ca/bad"))

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "entities.sqlite"
            summary = si.run_sync(offline=True, sqlite_out=db_path)
            self.assertGreaterEqual(summary["entities_total"], 100)
            conn = sqlite3.connect(str(db_path))
            try:
                cnt = conn.execute("SELECT COUNT(*) FROM entities").fetchone()[0]
                self.assertEqual(cnt, summary["entities_total"])
            finally:
                conn.close()

    def test_zero_key_wave_parsers(self) -> None:
        synced = "2026-12-23T12:00:00Z"

        # Québec RENA: corporate-only, zero personal PII / address leakage
        rena_doc = {
            "rena": {
                "inscription": [
                    {
                        "NEQ": "1172411358",
                        "Nom_entreprise": "Example Construction Inc.",
                        "Adresse": "123 Secret Street, Montreal QC",
                        "Nom_personne_physique": "",
                        "Nom_personne_liee": "Private Person",
                    },
                    {
                        "NEQ": "2222222222",
                        "Nom_entreprise": "",
                        "Nom_personne_physique": "John Doe",
                    },
                ]
            }
        }
        rena = si.parse_donnees_qc_rena_json(
            rena_doc, "public-sector", "QC", "https://www.amp.gouv.qc.ca/rena/", synced
        )
        self.assertEqual(len(rena), 1)
        self.assertEqual(rena[0]["registry_id"], "NEQ:1172411358")
        self.assertEqual(rena[0]["standing"], "ineligible_public_contracts")
        serialized_rena = json.dumps(rena)
        self.assertNotIn("Private Person", serialized_rena)
        self.assertNotIn("123 Secret Street", serialized_rena)
        self.assertNotIn("John Doe", serialized_rena)

        # CRA Charities
        cra = si.parse_cra_charities_records(
            [
                {
                    "BN": "886972991RR0001",
                    "Legal Name": "Example General Hospital",
                    "Account Name": "Example General Hospital",
                    "Province": "ON",
                }
            ],
            "healthcare",
            "https://apps.cra-arc.gc.ca/ebci/hacc/srch/pub/dsplyBscSrch",
            synced,
        )
        self.assertEqual(len(cra), 1)
        self.assertEqual(cra[0]["registry_id"], "BN:886972991RR0001")
        self.assertEqual(cra[0]["jurisdiction"], "ON")
        self.assertEqual(cra[0]["sector_slug"], "healthcare")

        # SEC EDGAR dual-listed Canadian issuer + Item 1.05 disclosure
        ed_ent, ed_cases = si.parse_sec_edgar_submissions(
            {
                "cik": "0001594805",
                "name": "SHOPIFY INC.",
                "tickers": ["SHOP"],
                "filings": {
                    "recent": {
                        "form": ["8-K", "10-Q"],
                        "filingDate": ["2026-12-01", "2026-11-01"],
                        "items": [["1.05"], []],
                        "accessionNumber": ["0001594805-26-000010", "0001594805-26-000009"],
                        "primaryDocument": ["form8k.htm", "form10q.htm"],
                    }
                },
            },
            {"name": "Shopify Inc.", "cik": "0001594805", "sector_slug": "saas-digital-commerce", "jurisdiction": "ON"},
            synced,
        )
        self.assertEqual(ed_ent["sec_cik"], "0001594805")
        self.assertEqual(ed_ent["tickers"], ["SHOP"])
        self.assertEqual(len(ed_cases), 1)
        self.assertIn("sec_cyber_disclosure", ed_cases[0]["topic_tags"])

        # GLEIF LEI exact match rejects non-matching ETF
        gleif_doc = {
            "data": [
                {
                    "id": "25490082DZVFY78WQS93",
                    "attributes": {"entity": {"legalName": {"name": "SavvyLong Shopify ETF"}, "legalAddress": {"region": "CA-ON"}}},
                },
                {
                    "id": "549300HGQ43STJLLP808",
                    "attributes": {"entity": {"legalName": {"name": "SHOPIFY INC."}, "legalAddress": {"region": "CA-ON"}}},
                },
            ]
        }
        self.assertEqual(si.parse_gleif_match(gleif_doc, si.normalize_name("Shopify Inc.")), ("549300HGQ43STJLLP808", "ON"))
        self.assertIsNone(si.parse_gleif_match(gleif_doc, si.normalize_name("Unrelated Corp")))

        # BC OrgBook exact match
        orgbook_doc = {
            "results": [
                {"source_id": "BC1234567", "names": [{"text": "TELUS CORPORATION"}]},
                {"source_id": "BC9999999", "names": [{"text": "TELUS PENSION TRUST"}]},
            ]
        }
        self.assertEqual(si.parse_bc_orgbook_match(orgbook_doc, si.normalize_name("TELUS Corporation")), "BC1234567")
        self.assertIsNone(si.parse_bc_orgbook_match(orgbook_doc, si.normalize_name("Other Corp")))

        # ARIN & CIRA RDAP
        self.assertEqual(si.parse_arin_rdap({"name": "ROGERS-COMMUNICATIONS", "handle": "AS812"}), "ROGERS-COMMUNICATIONS")
        self.assertEqual(
            si.parse_cira_rdap({"secureDNS": {"delegationSigned": True}, "status": ["active"]}),
            (True, ["active"]),
        )

        # LEGISinfo bills
        bills_cases, seen_bills = si.parse_legisinfo_bills_json(
            [
                {
                    "NumberCode": "C-8",
                    "ShortTitleEn": "",
                    "LongTitleEn": "An Act respecting cyber security, amending the Telecommunications Act",
                    "StatusNameEn": "Royal assent received",
                    "ParliamentNumber": 45,
                    "SessionNumber": 1,
                },
                {
                    "NumberCode": "S-1",
                    "ShortTitleEn": "Railways Act",
                    "LongTitleEn": "An Act relating to railways",
                    "StatusNameEn": "First reading",
                    "ParliamentNumber": 45,
                    "SessionNumber": 1,
                },
            ],
            {"key": "parl_legisinfo", "court_code": "parl-ca", "name": "LEGISinfo", "attribution": "parl.ca"},
            synced,
        )
        self.assertEqual(seen_bills, 2)
        self.assertEqual(len(bills_cases), 1)
        self.assertIn("legislation", bills_cases[0]["topic_tags"])
        self.assertEqual(bills_cases[0]["citation"], "Bill C-8 (45-1)")

        # FIRST EPSS sorted descending
        epss = si.parse_first_epss_json(
            {
                "data": [
                    {"cve": "CVE-2026-0001", "epss": "0.01234", "percentile": "0.5000", "date": "2026-12-23"},
                    {"cve": "CVE-2024-3400", "epss": "0.99999", "percentile": "0.9999", "date": "2026-12-23"},
                ]
            }
        )
        self.assertEqual([x["cve"] for x in epss], ["CVE-2024-3400", "CVE-2026-0001"])
        self.assertEqual(epss[0]["nvd_url"], "https://nvd.nist.gov/vuln/detail/CVE-2024-3400")

    def test_url_redirect_hardening_and_d1_sync_fk_preservation(self) -> None:
        import urllib.request

        # Reject octal/shorthand IPv4, IPv6, internal suffixes, trailing dot, and non-443 ports
        for bad_url in (
            "https://0177.0.0.1/secret",
            "https://127.1/secret",
            "https://0x7f.0.0.1/secret",
            "https://[::1]/secret",
            "https://metadata.internal/latest",
            "https://app.localhost/test",
            "https://router.home.arpa/",
            "https://example.ca./path",
            "https://example.ca:8443/path",
            "file:///etc/passwd",
        ):
            self.assertIsNone(si.validate_https_url(bad_url), f"Expected rejection for {bad_url}")

        # Safe redirect handler enforces HTTPS validation and hop cap
        handler = si._SafeHttpsRedirectHandler(max_redirects=2)
        base_req = urllib.request.Request("https://example.ca/feed.xml")
        for unsafe_target in (
            "http://example.ca/downgrade",
            "https://169.254.169.254/latest/meta-data/",
            "https://0177.0.0.1/admin",
            "file:///etc/passwd",
        ):
            with self.assertRaises(ValueError):
                handler.redirect_request(base_req, None, 302, "Found", {}, unsafe_target)

        hop1 = handler.redirect_request(base_req, None, 302, "Found", {}, "https://www.example.ca/v2/feed.xml")
        self.assertEqual(hop1.full_url, "https://www.example.ca/v2/feed.xml")
        hop2 = handler.redirect_request(hop1, None, 302, "Found", {}, "/v3/feed.xml")
        self.assertEqual(hop2.full_url, "https://www.example.ca/v3/feed.xml")
        with self.assertRaises(ValueError):
            handler.redirect_request(hop2, None, 302, "Found", {}, "/v4/feed.xml")

        # OpenerDirector exposes HTTPS only (no HTTP or file:// handlers)
        opener = si._build_safe_https_opener()
        self.assertNotIn("http", opener.handle_open)
        self.assertNotIn("file", opener.handle_open)
        self.assertIn("https", opener.handle_open)

        # D1 sync SQL preserves historical impacts, identifiers, and first_seen_at under PRAGMA foreign_keys=ON
        idx = si.EntityIndex()
        e1 = idx.upsert(
            {
                "entity_id": "ent_alpha_111111111111",
                "canonical_name": "Alpha Bank Canada",
                "legal_name": "Alpha Bank Canada",
                "aliases": [],
                "entity_type": "regulated_fi",
                "sector_slug": "financial-services",
                "jurisdiction": "CA",
                "jurisdictions": ["CA"],
                "primary_domain": "alphabank.ca",
                "asns": [],
                "registry_source": "osfi_frfi",
                "registry_id": "Banks",
                "standing": "active",
                "verification_url": "https://www.osfi-bsif.gc.ca/",
                "first_seen_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        e2 = idx.upsert(
            {
                "entity_id": "ent_beta_222222222222",
                "canonical_name": "Beta Charity",
                "legal_name": "Beta Charity",
                "aliases": [],
                "entity_type": "cra_charity",
                "sector_slug": "healthcare",
                "jurisdiction": "ON",
                "jurisdictions": ["ON"],
                "primary_domain": None,
                "asns": [],
                "registry_source": "cra_charities",
                "registry_id": None,
                "standing": "registered",
                "verification_url": "https://apps.cra-arc.gc.ca/",
                "first_seen_at": "2026-01-01T00:00:00Z",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        idx.add_impact(
            {
                "impact_id": "imp_hist_111111111111",
                "entity_id": e1,
                "impact_type": "breach",
                "external_ref_id": "hibp:alpha",
                "source": "hibp",
                "title": "Historical Alpha Incident",
                "severity": "high",
                "verification": "confirmed",
                "occurred_at": "2026-01-01",
                "reference_url": "https://haveibeenpwned.com/",
                "updated_at": "2026-01-01T00:00:00Z",
            }
        )
        idx.recompute_scores()

        conn = sqlite3.connect(":memory:")
        try:
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.executescript(si.MIGRATION_PATH.read_text(encoding="utf-8"))
            for stmt in si._build_d1_sync_statements(idx, [], []):
                conn.execute(stmt)
            conn.execute(
                "INSERT INTO entity_identifiers (entity_id, id_type, id_value) VALUES (?, 'domain', 'alphabank.ca')",
                (e1,),
            )

            # Second sync: historical impact rolled off live feed, e2 also has impact but max_entities=1 slices e2 out
            idx2 = si.EntityIndex()
            idx2.upsert({**idx.by_id[e1], "first_seen_at": "2026-12-23T12:00:00Z", "updated_at": "2026-12-23T12:00:00Z"})
            idx2.upsert({**idx.by_id[e2], "first_seen_at": "2026-12-23T12:00:00Z", "updated_at": "2026-12-23T12:00:00Z"})
            idx2.add_impact(
                {
                    "impact_id": "imp_e2_orphan",
                    "entity_id": e2,
                    "impact_type": "service_advisory",
                    "external_ref_id": "adv:beta",
                    "source": "service_monitor",
                    "title": "Beta Advisory",
                    "severity": "low",
                    "verification": "resolved",
                    "occurred_at": "2026-12-23",
                    "reference_url": "https://eyeeh.ca/",
                    "updated_at": "2026-12-23T12:00:00Z",
                }
            )
            idx2.recompute_scores()
            # Keep e1 above e2 so max_entities=1 selects only e1
            idx2.by_id[e1]["impact_score"] = 50
            for stmt in si._build_d1_sync_statements(idx2, [], [], max_entities=1):
                conn.execute(stmt)

            # Historical impact, identifier, and original first_seen_at MUST survive re-sync
            hist_imp_cnt = conn.execute(
                "SELECT COUNT(*) FROM entity_impacts WHERE impact_id = 'imp_hist_111111111111'"
            ).fetchone()[0]
            self.assertEqual(hist_imp_cnt, 1)
            ident_cnt = conn.execute(
                "SELECT COUNT(*) FROM entity_identifiers WHERE entity_id = ?", (e1,)
            ).fetchone()[0]
            self.assertEqual(ident_cnt, 1)
            first_seen, updated = conn.execute(
                "SELECT first_seen_at, updated_at FROM entities WHERE entity_id = ?", (e1,)
            ).fetchone()
            self.assertEqual(first_seen, "2026-01-01T00:00:00Z")
            self.assertEqual(updated, "2026-12-23T12:00:00Z")
        finally:
            conn.close()

        # _resolve_cf_bin prefers local node_modules/.bin/cf when installed
        cf_bin = si._resolve_cf_bin()
        self.assertTrue(Path(cf_bin).name == "cf")

    def test_canlii_url_strict_hostname_validation(self) -> None:
        synced = "2026-12-23T12:00:00Z"
        source = {
            "key": "canlii_test",
            "court_code": "onca",
            "jurisdiction": "ON",
            "name": "ONCA",
            "url": "https://www.ontariocourts.ca/rss.xml",
            "require_topic_match": False,
            "attribution": "ONCA",
        }
        rss_xml = b"""<?xml version="1.0" encoding="utf-8"?>
        <rss version="2.0"><channel>
          <item>
            <title>Spoof Query Case, 2026 ONCA 1</title>
            <link>https://evil.example/?ref=canlii.org</link>
            <description>Data breach litigation.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Spoof Subdomain Case, 2026 ONCA 2</title>
            <link>https://canlii.org.evil.example/en/</link>
            <description>Data breach litigation.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
          <item>
            <title>Legit CanLII Case, 2026 ONCA 3</title>
            <link>https://www.canlii.org/en/on/onca/doc/2026/2026onca3/2026onca3.html</link>
            <description>Data breach litigation.</description>
            <pubDate>Tue, 22 Dec 2026 10:00:00 GMT</pubDate>
          </item>
        </channel></rss>"""
        cases, _ = si.parse_rss_or_atom_xml(rss_xml, source, synced)
        self.assertEqual(len(cases), 3)
        by_cit = {c["citation"]: c for c in cases}
        self.assertNotIn("evil.example", by_cit["2026 ONCA 1"]["canlii_url"])
        self.assertTrue(by_cit["2026 ONCA 1"]["canlii_url"].startswith("https://www.canlii.org/"))
        self.assertNotIn("evil.example", by_cit["2026 ONCA 2"]["canlii_url"])
        self.assertTrue(by_cit["2026 ONCA 2"]["canlii_url"].startswith("https://www.canlii.org/"))
        self.assertEqual(
            by_cit["2026 ONCA 3"]["canlii_url"],
            "https://www.canlii.org/en/on/onca/doc/2026/2026onca3/2026onca3.html",
        )

    def test_build_intelligence_check(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "build_intelligence.py"), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
