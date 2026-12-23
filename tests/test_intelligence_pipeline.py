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
