import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import generate_edition, verify_repo

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_base_services() -> dict:
    return json.loads((REPO_ROOT / "config" / "services.json").read_text(encoding="utf-8"))


def _load_base_networks() -> dict:
    return json.loads(
        (REPO_ROOT / "config" / "canadian-networks.json").read_text(encoding="utf-8")
    )


class TestGenerateEditionCli(unittest.TestCase):
    def test_generate_full_byos_bundle_and_hygiene(self) -> None:
        base_services = _load_base_services()
        base_networks = _load_base_networks()

        custom_eps = [
            {
                "slug": "acme-auth-gateway",
                "display_name": "=CMD|Acme Auth Gateway",
                "category": "Customer Auth",
                "probe_type": "api_auth_gateway",
                "probe_endpoint": "https://auth.acme.example.ca/v1/token?api-version=2026-01-01",
                "method": "GET",
                "expect_status": [401],
                "expect_content_type": "application/json",
                "expect_json_keys": ["error"],
                "tier": "critical",
            },
            {
                "slug": "acme-edge-head",
                "display_name": "Acme Edge CDN",
                "category": "Edge Infrastructure",
                "probe_type": "http_head",
                "probe_endpoint": "https://cdn.acme.example.ca/health.txt",
                "method": "HEAD",
                "expect_status": [200, 204],
                "expect_headers": {"strict-transport-security": "max-age="},
                "tier": "high",
            },
            {
                "slug": "acme-vendor-portal",
                "display_name": "Acme Legacy Portal",
                "adapter": "official_link_only",
                "official_status_url": "https://portal.acme.example.ca/status",
                "tier": "supporting",
            },
        ]

        profile = {
            "title": "Acme Canada Operations",
            "provinces": ["ON", "QC", "BC"],
            "asns": [577, 812, 852],
            "sla_target_pct": 99.95,
            "latency_budget_ms": 1800,
            "services": [
                {"slug": "microsoft-365", "tier": "critical"},
                {"slug": "cloudflare", "tier": "critical"},
                {"slug": "interac", "tier": "high"},
            ],
        }

        bundle = generate_edition.generate_edition_bundle(
            base_services_cfg=base_services,
            base_networks_cfg=base_networks,
            profile=profile,
            custom_endpoints=custom_eps,
            site_origin="https://status.acme.example.ca",
            data_origin="https://data.acme.example.ca",
        )

        services = bundle["services_json"]["services"]
        self.assertEqual(len(services), 6)
        self.assertLess(len(bundle["waf_expr"]), 4096)
        self.assertIn('http.host eq "data.acme.example.ca"', bundle["waf_expr"])
        self.assertIn('"/badges/acme-auth-gateway.svg"', bundle["waf_expr"])
        self.assertIn("https://status.acme.example.ca", bundle["status_md"])
        self.assertIn("https://status.acme.example.ca", bundle["readme_deploy"])
        self.assertIn("https://data.acme.example.ca", bundle["headers_txt"])

        # CSV formula injection neutralization for "=CMD|Acme Auth Gateway"
        self.assertIn('"\'=CMD|Acme Auth Gateway"', bundle["services_csv"])

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "acme-bundle"
            written = generate_edition.write_edition_bundle(out_dir, bundle)
            self.assertEqual(len(written), 14)

            # Every generated file must pass repo text hygiene (LF, no BOM, no UUID/32-hex, no s-maxage, escaped $)
            checked = verify_repo.scan_text_hygiene(out_dir, skip_wiki_dir=False)
            self.assertEqual(checked, 14)

            fallback = json.loads(
                (out_dir / "site" / "assets" / "data" / "catalog-fallback.json").read_text(
                    encoding="utf-8"
                )
            )
            self.assertEqual(len(fallback["services"]), 6)
            for svc in fallback["services"]:
                leaked = verify_repo.CATALOG_INTERNAL_FIELDS & set(svc.keys())
                self.assertEqual(leaked, set())

            wrangler = json.loads((out_dir / "wrangler.jsonc").read_text(encoding="utf-8"))
            self.assertFalse(wrangler["workers_dev"])
            self.assertFalse(wrangler["preview_urls"])
            self.assertEqual(wrangler["d1_databases"][0]["database_id"], "<D1_DATABASE_ID>")
            self.assertEqual(wrangler["triggers"]["crons"], ["*/2 * * * *"])

            # Re-import generated eyeeh-profile.json cleanly
            reloaded_profile = json.loads(
                (out_dir / "eyeeh-profile.json").read_text(encoding="utf-8")
            )
            re_bundle = generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                base_networks_cfg=base_networks,
                profile=reloaded_profile,
            )
            self.assertEqual(len(re_bundle["services_json"]["services"]), 3)

    def test_sector_preset_generation_supports_schema_variants(self) -> None:
        base_services = _load_base_services()
        base_networks = _load_base_networks()
        sample_sectors = {
            "schema_version": 1,
            "sectors": [
                {
                    "slug": "financial-services",
                    "name": {"en": "Financial Services & Banking", "fr": "Services financiers"},
                    "regulatory": {"sla_target_pct": 99.99, "latency_budget_ms": 1500},
                    "services": [
                        {"slug": "interac", "tier": "critical"},
                        {"slug": "moneris", "tier": "critical"},
                        {"slug": "aws", "tier": "high"},
                    ],
                    "focus_regions": ["ON", "QC"],
                    "priority_asns": [577, 812],
                    "byos_presets": [
                        {
                            "slug": "bank-of-canada",
                            "display_name": "Bank of Canada Valet",
                            "category": "Canadian Banking",
                            "probe_type": "api_health",
                            "probe_endpoint": "https://www.bankofcanada.ca/valet/observations/FXUSDCAD/json?recent=1",
                            "official_status_url": "https://www.bankofcanada.ca/",
                            "allowed_hosts": ["www.bankofcanada.ca"],
                            "expect_status": [200],
                            "expect_json_keys": ["terms.url"],
                            "tier": "high",
                        }
                    ],
                }
            ],
        }

        bundle = generate_edition.generate_edition_bundle(
            base_services_cfg=base_services,
            base_networks_cfg=base_networks,
            sectors_cfg=sample_sectors,
            sector_slug="financial-services",
            include_sector_byos_presets=True,
        )
        slugs = [s["slug"] for s in bundle["services_json"]["services"]]
        self.assertEqual(slugs, ["interac", "moneris", "aws", "bank-of-canada"])
        self.assertEqual(bundle["edition_profile"]["sla_target_pct"], 99.99)
        self.assertEqual(bundle["edition_profile"]["latency_budget_ms"], 1500)
        self.assertEqual([n["asn"] for n in bundle["networks_json"]["networks"]], [577, 812])

    def test_rejects_adversarial_e6_e10_e11_e12_inputs(self) -> None:
        base_services = _load_base_services()

        bad_endpoints = [
            ("non-https", {"slug": "bad-http", "probe_endpoint": "http://api.example.ca/health"}),
            ("non-443", {"slug": "bad-port", "probe_endpoint": "https://api.example.ca:8443/health"}),
            ("userinfo", {"slug": "bad-auth", "probe_endpoint": "https://user:pass@api.example.ca/health"}),
            ("ipv4-literal", {"slug": "bad-ip", "probe_endpoint": "https://127.0.0.1/health"}),
            ("rfc1918", {"slug": "bad-priv", "probe_endpoint": "https://10.20.30.40/health"}),
            ("ipv6-literal", {"slug": "bad-v6", "probe_endpoint": "https://[::1]/health"}),
            ("hex-ip", {"slug": "bad-hex", "probe_endpoint": "https://0x7f000001/health"}),
            ("local-host", {"slug": "bad-local", "probe_endpoint": "https://api.local/health"}),
            ("secret-qs-token", {"slug": "bad-tok", "probe_endpoint": "https://api.example.ca/health?token=secret123"}),
            ("secret-qs-key", {"slug": "bad-key", "probe_endpoint": "https://api.example.ca/health?api_key=xyz"}),
            ("status-page", {"slug": "bad-status", "probe_endpoint": "https://status.example.ca/api/v2/status.json"}),
            ("statuspage-io", {"slug": "bad-spio", "probe_endpoint": "https://acme.statuspage.io/api/v2/status.json"}),
            ("bare-www", {"slug": "bad-www", "probe_endpoint": "https://www.example.ca/"}),
            (
                "same-official-url",
                {
                    "slug": "bad-same",
                    "probe_endpoint": "https://api.example.ca/health",
                    "official_status_url": "https://api.example.ca/health",
                },
            ),
            (
                "naked-403",
                {
                    "slug": "bad-403",
                    "probe_endpoint": "https://api.example.ca/health",
                    "expect_status": [403],
                },
            ),
            (
                "head-with-body",
                {
                    "slug": "bad-head",
                    "probe_type": "http_head",
                    "method": "HEAD",
                    "probe_endpoint": "https://api.example.ca/health",
                    "expect_body_contains": "ok",
                },
            ),
            (
                "e12-fr-title",
                {
                    "slug": "bad-fr",
                    "display_name": "Services d'" + "ing" + "\u00e9nierie",
                    "probe_endpoint": "https://api.example.ca/health",
                },
            ),
        ]

        for label, ep in bad_endpoints:
            with self.subTest(case=label):
                with self.assertRaises(generate_edition.EditionValidationError):
                    generate_edition.generate_edition_bundle(
                        base_services_cfg=base_services,
                        custom_endpoints=[ep],
                    )

        # Reject > 45 services
        too_many = [
            {
                "slug": f"svc-{idx}",
                "display_name": f"Service {idx}",
                "probe_endpoint": f"https://api{idx}.example.ca/health",
            }
            for idx in range(46)
        ]
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                custom_endpoints=too_many,
            )

        # Reject E12 / raw UUID / 32-hex / invalid province
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                title="Platform " + "Eng" + "ineer Team",
            )
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                title="11111111" + "-2222-3333-4444-" + "555555555555",
            )
        with self.assertRaises(generate_edition.EditionValidationError):
            generate_edition.generate_edition_bundle(
                base_services_cfg=base_services,
                provinces=["ZZ"],
            )

    def test_cli_main_validate_only_emit_waf_and_error_exit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "cli-out"
            rc_ok = generate_edition.main(
                [
                    "--title",
                    "Canadian Retail Stack",
                    "--provinces",
                    "ON,QC,BC",
                    "--asns",
                    "812,577",
                    "--out-dir",
                    str(out_dir),
                    "--emit-waf",
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue((out_dir / "services.custom.json").is_file())
            self.assertTrue((out_dir / "deploy" / "waf-allowlist.txt").is_file())

            bad_ep_path = Path(tmp) / "bad.json"
            bad_ep_path.write_text(
                json.dumps([{"slug": "bad", "probe_endpoint": "https://127.0.0.1/health"}]),
                encoding="utf-8",
            )
            rc_bad = generate_edition.main(
                ["--custom-endpoints", str(bad_ep_path), "--validate-only"]
            )
            self.assertEqual(rc_bad, 1)

    def test_live_sectors_config_and_builder_when_present(self) -> None:
        sectors_path = REPO_ROOT / "config" / "sectors.json"
        if sectors_path.is_file():
            sectors_cfg = json.loads(sectors_path.read_text(encoding="utf-8"))
            base_services = _load_base_services()
            base_networks = _load_base_networks()
            for sec in sectors_cfg.get("sectors", []):
                bundle = generate_edition.generate_edition_bundle(
                    base_services_cfg=base_services,
                    base_networks_cfg=base_networks,
                    sectors_cfg=sectors_cfg,
                    sector_slug=sec["slug"],
                    include_sector_byos_presets=True,
                )
                self.assertGreaterEqual(len(bundle["services_json"]["services"]), 1)

        builder_script = REPO_ROOT / "scripts" / "build_sector_editions.py"
        if builder_script.is_file():
            proc = subprocess.run(
                ["python3", str(builder_script), "--check"],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


class TestPrimaryNavShell(unittest.TestCase):
    def test_nav_shell_parity_and_static_discovery_files(self) -> None:
        import re

        pages = {
            "site/index.html": 'id="nav-status" href="/" class="nav-link" data-i18n="nav_status" aria-current="page"',
            "site/network/index.html": 'id="nav-network" href="/network/" class="nav-link" data-i18n="nav_network" aria-current="page"',
            "site/breaches/index.html": 'id="nav-breaches" href="/breaches/" class="nav-link" data-i18n="nav_breaches" aria-current="page"',
            "site/intelligence/index.html": 'id="nav-intelligence" href="/intelligence/" class="nav-link" data-i18n="nav_intelligence" aria-current="page"',
        }
        normalized_navs = []
        nav_re = re.compile(r'<nav id="primary-nav"[\s\S]*?</nav>')
        for rel, active_marker in pages.items():
            html = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertIn(active_marker, html)
            match = nav_re.search(html)
            self.assertIsNotNone(match, f"Missing #primary-nav in {rel}")
            cleaned = match.group(0).replace(' aria-current="page"', "")  # type: ignore[union-attr]
            normalized_navs.append(cleaned)
        self.assertEqual(len(set(normalized_navs)), 1, "Primary nav markup drifted across pages")

        for js_rel in ("site/assets/js/eyeeh.js", "site/assets/js/network.js", "site/assets/js/breaches.js"):
            js_text = (REPO_ROOT / js_rel).read_text(encoding="utf-8")
            for token in ("Sectors", "Secteurs", "Custom Builder", "Concepteur"):
                self.assertIn(token, js_text, f"Missing {token!r} in {js_rel}")

        sitemap = (REPO_ROOT / "site" / "sitemap.xml").read_text(encoding="utf-8")
        locs = re.findall(r"<loc>([^<]+)</loc>", sitemap)
        self.assertEqual(len(locs), 27)
        self.assertNotIn("https://eyeeh.ca/sectors/custom/", locs)
        self.assertNotIn("https://eyeeh.ca/region-unavailable/", locs)
        self.assertIn("https://eyeeh.ca/sectors/", locs)
        self.assertIn("https://eyeeh.ca/breaches/report/", locs)
        self.assertIn("https://eyeeh.ca/knowledge/", locs)
        for kb_slug in (
            "registries",
            "funding",
            "medical-it",
            "financial-services",
            "public-sector",
            "legal-accounting",
            "energy-utilities",
            "telecom-msp",
            "education-research",
        ):
            self.assertIn(f"https://eyeeh.ca/knowledge/{kb_slug}/", locs)
        self.assertIn("https://eyeeh.ca/builder/", locs)

        headers = (REPO_ROOT / "site" / "_headers").read_text(encoding="utf-8")
        for path_rule in ("/breaches/*", "/sectors/", "/sectors/*", "/knowledge/", "/knowledge/*", "/builder/", "/builder/index.html"):
            self.assertIn(path_rule, headers)
        self.assertNotIn("s-maxage", headers.lower())

        llms = (REPO_ROOT / "site" / "llms.txt").read_text(encoding="utf-8")
        for url in (
            "https://eyeeh.ca/sectors/",
            "https://eyeeh.ca/breaches/report/",
            "https://eyeeh.ca/knowledge/",
            "https://eyeeh.ca/knowledge/registries/",
            "https://eyeeh.ca/knowledge/funding/",
            "https://eyeeh.ca/knowledge/medical-it/",
            "https://eyeeh.ca/knowledge/financial-services/",
            "https://eyeeh.ca/knowledge/public-sector/",
            "https://eyeeh.ca/knowledge/legal-accounting/",
            "https://eyeeh.ca/knowledge/energy-utilities/",
            "https://eyeeh.ca/knowledge/telecom-msp/",
            "https://eyeeh.ca/knowledge/education-research/",
            "https://eyeeh.ca/builder/",
            "https://intake.eyeeh.ca/",
            "https://data.eyeeh.ca/v1/status.json",
        ):
            self.assertIn(url, llms)


if __name__ == "__main__":
    unittest.main()

