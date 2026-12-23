#!/usr/bin/env python3
"""Unit tests for the regulated-industry knowledgebase config, generator, and mirrors."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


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
        slugs = [i["slug"] for i in cfg["industries"]]
        self.assertIn("medical-it", slugs)
        active = [i for i in cfg["industries"] if i["status"] == "active"]
        planned = [i for i in cfg["industries"] if i["status"] == "planned"]
        self.assertEqual([i["slug"] for i in active], ["medical-it"])
        self.assertGreaterEqual(len(planned), 6)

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

    def test_healthcare_sector_cross_link(self) -> None:
        hc_html = (REPO_ROOT / "site" / "sectors" / "healthcare" / "index.html").read_text(encoding="utf-8")
        self.assertIn('href="/knowledge/medical-it/"', hc_html)
        self.assertIn("Medical IT, PHIPA", hc_html)

    def test_generated_pages_have_noscript_and_no_inline_code(self) -> None:
        for rel in ("site/knowledge/index.html", "site/knowledge/medical-it/index.html"):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn("<noscript>", text)
            self.assertIn('<script src="/assets/js/knowledge.js?v=1" defer></script>', text)
            self.assertNotIn("style=", text)


if __name__ == "__main__":
    unittest.main()
