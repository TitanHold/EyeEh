#!/usr/bin/env python3
"""Unit tests for the regulated-industry knowledgebase config, generator, and mirrors."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


ACTIVE_SLUGS = [
    "registries",
    "funding",
    "medical-it",
    "financial-services",
    "public-sector",
    "legal-accounting",
    "energy-utilities",
    "telecom-msp",
    "education-research",
]

PLAYBOOK_SLUGS = [
    "financial-services",
    "public-sector",
    "legal-accounting",
    "energy-utilities",
    "telecom-msp",
    "education-research",
]

SECTOR_LINKS = {
    "healthcare": "/knowledge/medical-it/",
    "financial-services": "/knowledge/financial-services/",
    "public-sector": "/knowledge/public-sector/",
    "professional-services": "/knowledge/legal-accounting/",
    "energy-utilities": "/knowledge/energy-utilities/",
    "telecom-msp": "/knowledge/telecom-msp/",
    "education-research": "/knowledge/education-research/",
}


class TestKnowledgebaseGenerator(unittest.TestCase):
    def test_check_mode_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "scripts" / "build_knowledgebase.py"), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)

    def test_registry_and_roadmap_structure(self) -> None:
        cfg = json.loads((REPO_ROOT / "config" / "knowledgebase.json").read_text(encoding="utf-8"))
        mirror = json.loads(
            (REPO_ROOT / "site" / "assets" / "data" / "knowledgebase.json").read_text(encoding="utf-8")
        )
        self.assertEqual(cfg, mirror)
        self.assertEqual(cfg["schema_version"], 1)
        self.assertEqual(len(cfg["module_blueprint"]), 10)
        active = [i for i in cfg["industries"] if i["status"] == "active"]
        planned = [i for i in cfg["industries"] if i["status"] == "planned"]
        self.assertEqual([i["slug"] for i in active], ACTIVE_SLUGS)
        self.assertEqual(len(planned), 0)

    def test_medical_it_bundle_integrity(self) -> None:
        data = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "medical-it.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(data["core_modules"]), 8)
        self.assertEqual(len(data["translator"]), 6)
        self.assertEqual(len(data["self_assessment"]["questions"]), 10)
        self.assertEqual(len(data["vendor_audit"]["infrastructure_items"]), 9)
        self.assertEqual(len(data["vendor_audit"]["roles"]), 3)
        self.assertEqual(len(data["breach_playbook"]["steps"]), 4)
        self.assertEqual(len(data["templates"]), 6)
        self.assertEqual(len(data["legal_matrix"]), 12)
        self.assertEqual(len(data["decisions"]), 7)
        self.assertGreaterEqual(len(data["sources"]), 14)

        funding = data["funding"]
        self.assertEqual(funding["summary"]["verified_awards"], 139)
        self.assertEqual(funding["summary"]["verified_cad_total"], 307_935_281)
        self.assertEqual(len(funding["awards"]), 139)
        self.assertEqual(
            sum(a["amount_cad"] for a in funding["awards"]),
            307_935_281,
        )
        self.assertEqual(len(funding["policies"]), 4)
        self.assertEqual(len(funding["opportunities"]), 8)
        self.assertEqual(len(funding["provinces"]), 13)
        self.assertEqual(len(funding["programs"]), 18)
        self.assertEqual(len(funding["provincial_pathways"]), 13)
        self.assertEqual(len(data["approved_health_vendors"]["ontariomd_emrs"]), 10)

    def test_registries_and_funding_bundles(self) -> None:
        reg = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "registries.json").read_text(encoding="utf-8")
        )
        self.assertEqual(len(reg["corporate_registries"]), 15)
        self.assertEqual(len({r["sector_slug"] for r in reg["sector_registers"]}), 10)
        self.assertEqual(len(reg["approved_operators"]), 64)
        self.assertEqual(len(reg["due_diligence_checklist"]["steps"]), 8)

        fund = json.loads(
            (REPO_ROOT / "config" / "knowledgebase" / "funding.json").read_text(encoding="utf-8")
        )
        fed = [p for p in fund["programs"] if p["level"] == "federal"]
        prov = [p for p in fund["programs"] if p["level"] == "provincial"]
        self.assertEqual(len(fed), 23)
        self.assertEqual(len(prov), 30)
        self.assertEqual(len({j for p in prov for j in p["jurisdictions"]}), 13)
        self.assertEqual(len(fund["tax_credits_comparison"]), 14)
        self.assertEqual(len(fund["readiness_checklist"]["items"]), 8)

    def test_program_mode_bundles_integrity(self) -> None:
        for slug in PLAYBOOK_SLUGS:
            with self.subTest(slug=slug):
                src = REPO_ROOT / "config" / "knowledgebase" / f"{slug}.json"
                mirror = REPO_ROOT / "site" / "assets" / "data" / f"kb-{slug}.json"
                self.assertEqual(src.read_bytes().replace(b"\r\n", b"\n"), mirror.read_bytes())
                data = json.loads(src.read_text(encoding="utf-8"))
                self.assertEqual(data["slug"], slug)
                self.assertEqual(len(data["core_modules"]), 8)
                self.assertEqual(len(data["translator"]), 6)
                self.assertEqual(len(data["self_assessment"]["tiers"]), 3)
                self.assertEqual(
                    [q["id"] for q in data["self_assessment"]["questions"]],
                    [f"q{i}" for i in range(1, 11)],
                )
                self.assertEqual(len(data["vendor_audit"]["infrastructure_items"]), 9)
                self.assertEqual(len(data["vendor_audit"]["roles"]), 3)
                self.assertEqual(len(data["vendor_audit"]["contract_clauses"]), 6)
                self.assertEqual(len(data["vendor_audit"]["vendor_register"]), 7)
                self.assertEqual(len(data["breach_playbook"]["steps"]), 4)
                self.assertGreaterEqual(len(data["templates"]), 4)
                self.assertGreaterEqual(len(data["legal_matrix"]), 10)
                self.assertGreaterEqual(len(data["decisions"]), 4)
                self.assertGreaterEqual(len(data["sources"]), 12)
                self.assertIsInstance(data.get("labels"), dict)
                funding = data["funding"]
                self.assertEqual(funding["mode"], "programs")
                self.assertEqual(funding["awards"], [])
                self.assertEqual(funding["provinces"], [])
                self.assertGreaterEqual(len(funding["programs"]), 5)
                fsum = funding["summary"]
                self.assertEqual(fsum["programs_total"], len(funding["programs"]))
                self.assertEqual(fsum["policies_count"], len(funding["policies"]))
                self.assertEqual(fsum["opportunities_count"], len(funding["opportunities"]))
                self.assertEqual(fsum["sources_count"], len(data["sources"]))

    def test_sector_cross_links(self) -> None:
        for sector_slug, kb_url in SECTOR_LINKS.items():
            with self.subTest(sector=sector_slug):
                html = (REPO_ROOT / "site" / "sectors" / sector_slug / "index.html").read_text(
                    encoding="utf-8"
                )
                self.assertIn(f'href="{kb_url}"', html)
                self.assertIn(f'href="/knowledge/registries/#sector={sector_slug}"', html)
                self.assertIn(f'href="/knowledge/funding/#sector={sector_slug}"', html)
        hc_html = (REPO_ROOT / "site" / "sectors" / "healthcare" / "index.html").read_text(encoding="utf-8")
        self.assertIn("Medical IT, PHIPA", hc_html)

    def test_generated_pages_have_noscript_and_no_inline_code(self) -> None:
        rels = ["site/knowledge/index.html"] + [f"site/knowledge/{s}/index.html" for s in ACTIVE_SLUGS]
        for rel in rels:
            with self.subTest(page=rel):
                text = (REPO_ROOT / rel).read_text(encoding="utf-8")
                self.assertIn("<noscript>", text)
                self.assertIn('<script src="/assets/js/knowledge.js?v=4" defer></script>', text)
                self.assertNotIn("style=", text)
                if rel != "site/knowledge/index.html":
                    self.assertIn("data-kb-title=", text)
                if rel not in ("site/knowledge/index.html", "site/knowledge/medical-it/index.html"):
                    self.assertNotIn("0 matching award(s)", text)
                    self.assertNotIn("btn_live_sector", text)


if __name__ == "__main__":
    unittest.main()
