import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from scripts import verify_live, verify_repo

REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_utf8_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def _populate_valid_site(root: Path, config: dict) -> None:
    site_dir = root / "site"
    for rel in verify_repo.REQUIRED_SITE_FILES:
        target = site_dir / rel
        if rel == "index.html":
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>EyeEh</h1>'
                '<script src="/assets/js/eyeeh.js" defer></script></body></html>\n',
            )
        elif rel == "breaches/index.html":
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Breaches</h1>'
                '<script src="/assets/js/breaches.js?v=5" defer></script></body></html>\n',
            )
        elif rel == "breaches/report/index.html":
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Report Breach</h1>'
                '<script src="/assets/js/breach-report.js?v=1" defer></script></body></html>\n',
            )
        elif rel == "network/index.html":
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Network</h1>'
                '<script src="/assets/js/network.js?v=1" defer></script></body></html>\n',
            )
        elif rel in verify_repo.SECTOR_HTML_REL_PATHS:
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Sector</h1>'
                '<script src="/assets/js/sector.js?v=1" defer></script></body></html>\n',
            )
        elif rel == "builder/index.html":
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Builder</h1>'
                '<script src="/assets/js/builder.js?v=1" defer></script></body></html>\n',
            )
        elif rel in verify_repo.KNOWLEDGE_HTML_REL_PATHS:
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Knowledge</h1>'
                '<script src="/assets/js/knowledge.js?v=1" defer></script></body></html>\n',
            )
        elif rel == "intelligence/index.html":
            _write_utf8_lf(
                target,
                '<!DOCTYPE html><html lang="en"><head></head><body><h1>Intelligence</h1>'
                '<script src="/assets/js/intelligence.js?v=1" defer></script></body></html>\n',
            )
        elif rel in ("404.html", "region-unavailable/index.html"):
            _write_utf8_lf(
                target, "<!DOCTYPE html><html><body>Static Notice</body></html>\n"
            )
        elif rel in (
            "assets/js/eyeeh.js",
            "assets/js/breaches.js",
            "assets/js/breach-report.js",
            "assets/js/network.js",
            "assets/js/sector.js",
            "assets/js/builder.js",
        ):
            _write_utf8_lf(target, '"use strict";\n')
        elif rel == "assets/data/catalog-fallback.json":
            public_services = []
            for svc in config["services"]:
                pub = {
                    k: v
                    for k, v in svc.items()
                    if k not in verify_repo.CATALOG_INTERNAL_FIELDS
                }
                pub["has_vendor_advisory_feed"] = svc.get("advisory_config") is not None
                public_services.append(pub)
            _write_utf8_lf(
                target,
                json.dumps({"schema_version": 4, "services": public_services}, indent=2)
                + "\n",
            )
        else:
            _write_utf8_lf(target, "ok\n")


def _populate_valid_wiki(wiki_root: Path, config: dict) -> None:
    body_lines = [
        f"Line {idx}: reference specification content." for idx in range(1, 105)
    ]
    deep_text = "# Page\n\n" + "\n".join(body_lines) + "\n"
    for name in verify_repo.REQUIRED_WIKI_FILES:
        if name == "Canadian-Service-Catalog.md":
            slug_lines = [f"- `{svc['slug']}`" for svc in config["services"]]
            content = (
                "# Catalog\n\n"
                + "\n".join(slug_lines)
                + "\n"
                + "\n".join(body_lines)
                + "\n"
            )
        elif name in verify_repo.DEEP_WIKI_PAGES:
            content = deep_text
        else:
            content = f"# {name}\n\nNavigation.\n"
        _write_utf8_lf(wiki_root / name, content)


class TestRepoInvariants(unittest.TestCase):
    def test_services_config_and_waf_expression(self) -> None:
        config, expr = verify_repo.verify_services_config(REPO_ROOT)
        self.assertEqual(len(config["services"]), 33)
        self.assertLess(len(expr), 1500)
        self.assertIn("data.eyeeh.ca", expr)
        self.assertIn("/badges/microsoft-365.svg", expr)

    def test_worker_configs_routeless(self) -> None:
        verify_repo.verify_worker_configs(REPO_ROOT)
        verify_repo.verify_breach_intake_worker_configs(REPO_ROOT)

    def test_catalog_adapters_and_shard_budget(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        per_shard = {0: 0, 1: 0, 2: 0}
        for svc in config["services"]:
            self.assertIn(svc["adapter"], verify_repo.ALLOWED_ADAPTERS)
            if svc["adapter"] == "official_link_only":
                self.assertIsNone(svc["probe_config"])
                self.assertIsNone(svc["probe_endpoint"])
            else:
                pc = svc["probe_config"]
                self.assertIsNotNone(pc)
                self.assertEqual(svc["probe_endpoint"], pc["url"])
                per_shard[svc["shard"]] += 1 + (1 if pc.get("secondary_url") else 0)
            if svc.get("advisory_config"):
                per_shard[svc["shard"]] += 2
        for fetches in per_shard.values():
            self.assertLessEqual(fetches, verify_repo.MAX_EXTERNAL_FETCHES_PER_SHARD)

    def test_verify_services_rejects_status_page_and_unchecked_403(self) -> None:
        with self.assertRaises(AssertionError) as ctx:
            verify_repo._validate_probe_url(
                "https://status.example.com/api",
                "https://other.example.com/",
                ["status.example.com"],
                "bad",
            )
        self.assertIn("status-page", str(ctx.exception))
        with self.assertRaises(AssertionError) as ctx2:
            verify_repo._validate_probe_url(
                "https://www.example.com/",
                "https://status.example.com/",
                ["www.example.com"],
                "bad",
            )
        self.assertIn("homepage", str(ctx2.exception))

    def test_d1_migration_tables_and_limits(self) -> None:
        verify_repo.verify_d1_migration(REPO_ROOT)

    def test_pure_static_site(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        verify_repo.verify_site(REPO_ROOT, services_config=config)

    def test_verify_site_script_sink_and_catalog_checks(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _populate_valid_site(root, config)
            # Quoted unsafe sink outside site/ (e.g. tests/ts/frontend-xss.test.ts) is allowed.
            _write_utf8_lf(
                root / "tests" / "ts" / "frontend-xss.test.ts",
                'const s = "inner" + "HTML";\n',
            )
            verify_repo.verify_site(root, services_config=config)

        bad_index_cases = [
            ("<script>alert(1)</script>", "inline or extra"),
            ('<script src="/assets/js/eyeeh.js"></script>', "inline or extra"),
            ('<script src="/assets/js/eyeeh.js" defer></script\t\n bar>', "inline or extra"),
            (
                '<script src="/assets/js/eyeeh.js" defer></script><script src="/other.js" defer></script>',
                "inline or extra",
            ),
            (
                '<div style="color:red"></div><script src="/assets/js/eyeeh.js" defer></script>',
                "Inline style",
            ),
            (
                '<button onclick="x()">Hi</button><script src="/assets/js/eyeeh.js" defer></script>',
                "Inline event",
            ),
        ]
        for body, msg in bad_index_cases:
            with self.subTest(body=body):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _populate_valid_site(root, config)
                    _write_utf8_lf(
                        root / "site" / "index.html",
                        f"<!DOCTYPE html><html><body>{body}</body></html>\n",
                    )
                    with self.assertRaises(AssertionError) as ctx:
                        verify_repo.verify_site(root, services_config=config)
                    self.assertIn(msg, str(ctx.exception))

        for sink_expr in (
            "el." + "inner" + "HTML = '';",
            "el." + "outer" + "HTML = '';",
            "el." + "insertAdjacent" + "HTML('beforeend', '');",
            "docu" + "ment.write('');",
            "ev" + "al('1');",
        ):
            with self.subTest(sink=sink_expr):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _populate_valid_site(root, config)
                    _write_utf8_lf(
                        root / "site" / "assets" / "js" / "eyeeh.js", f"{sink_expr}\n"
                    )
                    with self.assertRaises(AssertionError):
                        verify_repo.verify_site(root, services_config=config)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _populate_valid_site(root, config)
            _write_utf8_lf(
                root / "site" / "404.html",
                '<html><body><script src="/x.js"></script></body></html>\n',
            )
            with self.assertRaises(AssertionError):
                verify_repo.verify_site(root, services_config=config)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _populate_valid_site(root, config)
            fb_path = root / "site" / "assets" / "data" / "catalog-fallback.json"
            fb = json.loads(fb_path.read_text(encoding="utf-8"))
            fb["services"][0]["probe_config"] = {"url": "https://example.com/api"}
            _write_utf8_lf(fb_path, json.dumps(fb) + "\n")
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_site(root, services_config=config)
            self.assertIn("probe_config", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _populate_valid_site(root, config)
            fb_path = root / "site" / "assets" / "data" / "catalog-fallback.json"
            fb = json.loads(fb_path.read_text(encoding="utf-8"))
            fb["services"][0], fb["services"][1] = fb["services"][1], fb["services"][0]
            _write_utf8_lf(fb_path, json.dumps(fb) + "\n")
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_site(root, services_config=config)
            self.assertIn("slugs do not match", str(ctx.exception))

    def test_text_hygiene_repo(self) -> None:
        checked = verify_repo.scan_text_hygiene(REPO_ROOT, skip_wiki_dir=True)
        self.assertGreater(checked, 10)

    def test_wiki_completeness_valid(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            wiki_root = Path(tmp) / "wiki"
            _populate_valid_wiki(wiki_root, config)
            verify_repo.verify_wiki_completeness(wiki_root, config)

    def test_wiki_completeness_missing_file(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            wiki_root = Path(tmp) / "wiki"
            _populate_valid_wiki(wiki_root, config)
            (wiki_root / "UI-and-Data-Contracts.md").unlink()
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_wiki_completeness(wiki_root, config)
            self.assertIn("UI-and-Data-Contracts.md", str(ctx.exception))

    def test_wiki_completeness_short_deep_page(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            wiki_root = Path(tmp) / "wiki"
            _populate_valid_wiki(wiki_root, config)
            short_lines = "\n".join(f"Line {i}" for i in range(1, 100)) + "\n"
            _write_utf8_lf(wiki_root / "Security-and-Edge-Hardening.md", short_lines)
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_wiki_completeness(wiki_root, config)
            self.assertIn("Security-and-Edge-Hardening.md", str(ctx.exception))

    def test_wiki_completeness_missing_slug_boundary(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            wiki_root = Path(tmp) / "wiki"
            _populate_valid_wiki(wiki_root, config)
            catalog = wiki_root / "Canadian-Service-Catalog.md"
            text = catalog.read_text(encoding="utf-8").replace(
                "- `ring`\n", "- monitoring\n"
            )
            _write_utf8_lf(catalog, text)
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_wiki_completeness(wiki_root, config)
            self.assertIn("ring", str(ctx.exception))

    def test_scan_text_hygiene_rejects_stale_terms(self) -> None:
        for stale in (verify_repo.STALE_TERM_1, verify_repo.STALE_TERM_2):
            with self.subTest(stale=stale):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_utf8_lf(root / "notes.md", f"Deprecated term: {stale}\n")
                    with self.assertRaises(AssertionError) as ctx:
                        verify_repo.scan_text_hygiene(root, skip_wiki_dir=False)
                    self.assertIn("Stale reference", str(ctx.exception))

    def test_scan_text_hygiene_unescaped_currency(self) -> None:
        valid_md = (
            "\n".join(
                [
                    "Free tier is \\$0/month with a `\\$1` alert and `$0.36`/M overage.",
                    "Multi-tick code span ``costs $4.50 `` stays ignored.",
                    "Non-currency tokens $HOME, ${VAR}, and $$ remain valid.",
                    "```bash",
                    "BUDGET=$5",
                    "```",
                    "~~~text",
                    "LIMIT=$10",
                    "~~~",
                ]
            )
            + "\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(root / "ok.md", valid_md)
            _write_utf8_lf(root / "code.txt", "Not markdown: $5\n")
            self.assertEqual(
                verify_repo.scan_text_hygiene(root, skip_wiki_dir=False), 2
            )

        invalid_cases = [
            "Bare prose $0/month fails.\n",
            "| Cost | $1 alert |\n",
            "Even backslash before dollar \\\\$5 fails.\n",
            "Escaped backtick \\`$5\\` fails.\n",
            "Line 1 ok\nLine 2 has \\$1 and $20.\n",
        ]
        for sample in invalid_cases:
            with self.subTest(sample=sample.strip()):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_utf8_lf(root / "bad.md", sample)
                    with self.assertRaises(AssertionError) as ctx:
                        verify_repo.scan_text_hygiene(root, skip_wiki_dir=False)
                    self.assertIn("Unescaped currency", str(ctx.exception))

    def test_scan_text_hygiene_skips_root_deploy_overlay_only(self) -> None:
        fake_uuid = "11111111" + "-2222-3333-4444-" + "555555555555"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(root / "wrangler.deploy.jsonc", f'{{"id": "{fake_uuid}"}}\n')
            _write_utf8_lf(root / "ok.txt", "clean\n")
            self.assertEqual(
                verify_repo.scan_text_hygiene(root, skip_wiki_dir=False), 1
            )
            _write_utf8_lf(
                root / "sub" / "wrangler.deploy.jsonc", f'{{"id": "{fake_uuid}"}}\n'
            )
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.scan_text_hygiene(root, skip_wiki_dir=False)
            self.assertIn("Raw UUID", str(ctx.exception))

    def test_verify_worker_configs_rejects_tracked_deploy_overlay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(
                root / "wrangler.jsonc",
                '{"workers_dev": false, "preview_urls": false, "triggers": {"crons": ["*/2 * * * *"]}, '
                '"d1_databases": [{"database_id": "<D1_DATABASE_ID>"}]}\n',
            )
            _write_utf8_lf(
                root / "cloudflare.config.ts",
                "export default { workersDev: false, previewUrls: false };\n",
            )
            _write_utf8_lf(root / ".gitignore", "wrangler.deploy.jsonc\n")
            _write_utf8_lf(root / "wrangler.deploy.jsonc", "{}\n")
            init = subprocess.run(
                ["git", "init", str(root)], capture_output=True, text=True, check=False
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            verify_repo.verify_worker_configs(root)
            add = subprocess.run(
                ["git", "-C", str(root), "add", "-f", "--", "wrangler.deploy.jsonc"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(add.returncode, 0, add.stderr)
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_worker_configs(root)
            self.assertIn("must not be tracked in Git", str(ctx.exception))

    def test_scan_text_hygiene_rejects_hex32_and_allows_longer_hashes(self) -> None:
        fake_hex32 = "a1b2c3d4" + "e5f60718" + "90abcdef" + "12345678"
        fake_sha1 = fake_hex32 + "12345678"
        fake_sha256 = fake_hex32 + fake_hex32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(root / "hashes.txt", f"{fake_sha1}\n{fake_sha256}\n")
            self.assertEqual(
                verify_repo.scan_text_hygiene(root, skip_wiki_dir=False), 1
            )
            _write_utf8_lf(root / "id.txt", f"account={fake_hex32}\n")
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.scan_text_hygiene(root, skip_wiki_dir=False)
            self.assertIn("32-hex", str(ctx.exception))

    def test_scan_text_hygiene_rejects_s_maxage_directive(self) -> None:
        forbidden = "s-maxage" + "=60"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(
                root / "ok.md", "Never emit `s-maxage` with stale-while-revalidate.\n"
            )
            self.assertEqual(
                verify_repo.scan_text_hygiene(
                    root, skip_wiki_dir=False, is_wiki_root=True
                ),
                1,
            )
            cases = [
                (
                    root / "AGENTS.md",
                    f"Cache-Control: public, {forbidden}, max-age=60\n",
                    False,
                ),
                (
                    root / "src" / "worker.ts",
                    f'const cc = "public, {forbidden}";\n',
                    False,
                ),
                (root / "Page.md", f"Example: public, max-age=60, {forbidden}\n", True),
                (
                    root / ".wiki-work" / "Page.md",
                    f"Example: public, {forbidden}, stale-while-revalidate=300\n",
                    False,
                ),
            ]
            for target, content, wiki_flag in cases:
                with self.subTest(target=str(target.relative_to(root))):
                    with tempfile.TemporaryDirectory() as case_tmp:
                        case_root = Path(case_tmp)
                        rel = target.relative_to(root)
                        _write_utf8_lf(case_root / rel, content)
                        with self.assertRaises(AssertionError) as ctx:
                            verify_repo.scan_text_hygiene(
                                case_root,
                                skip_wiki_dir=False,
                                is_wiki_root=wiki_flag,
                            )
                        self.assertIn("s-maxage", str(ctx.exception))

    def test_validate_https_url_rejects_ports_and_credentials(self) -> None:
        verify_repo._validate_https_url(
            "https://status.example.com/api", ["status.example.com"], "ok"
        )
        verify_repo._validate_https_url(
            "https://status.example.com:443/api", ["status.example.com"], "ok443"
        )
        bad_urls = [
            "https://status.example.com:8443/api",
            "https://status.example.com:80/api",
            "https://user:pass@status.example.com/api",
            "https://user@status.example.com/api",
            "https://:pass@status.example.com/api",
            "https://status.example.com:abc/api",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(AssertionError):
                    verify_repo._validate_https_url(url, ["status.example.com"], "bad")

    def test_verify_services_probe_diversity_and_head_contract(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        probe_types = {
            svc["probe_type"] for svc in config["services"] if svc.get("probe_type")
        }
        self.assertGreaterEqual(len(probe_types), 8)
        for required_type in (
            "oidc_discovery",
            "jwks_keys",
            "api_health",
            "api_auth_gateway",
            "cors_preflight",
            "http_head",
            "bgp_as_overview",
        ):
            self.assertIn(required_type, probe_types)

        def write_and_verify(mutated_services: list[dict]) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                mutated = dict(config, services=mutated_services)
                _write_utf8_lf(
                    root / "config" / "services.json",
                    json.dumps(mutated, indent=2) + "\n",
                )
                verify_repo.verify_services_config(root)

        # HEAD probes must not carry body or JSON assertions
        bad_head_cases = [
            {"expect_body_contains": "ok"},
            {"expect_json_keys": ["status"]},
            {"expect_json_nonempty": ["keys"]},
            {"expect_json_equals": {"ok": True}},
        ]
        for extra in bad_head_cases:
            with self.subTest(extra=extra):
                mutated = [dict(s) for s in config["services"]]
                target = dict(mutated[0])
                target["probe_type"] = "http_head"
                target["probe_config"] = {
                    "url": target["probe_endpoint"],
                    "method": "HEAD",
                    "expect_status": [200, 204],
                    "degraded_latency_ms": 2500,
                    **extra,
                }
                mutated[0] = target
                with self.assertRaises(AssertionError):
                    write_and_verify(mutated)

        # 401/403 probe with expect_headers passes while naked 401/403 without any content/header check fails
        mutated_hdr = [dict(s) for s in config["services"]]
        svc_hdr = dict(mutated_hdr[0])
        svc_hdr["probe_type"] = "api_auth_gateway"
        svc_hdr["probe_config"] = {
            "url": svc_hdr["probe_endpoint"],
            "method": "GET",
            "expect_status": [403],
            "expect_headers": {"x-amzn-errortype": "MissingAuthenticationTokenException"},
            "degraded_latency_ms": 2500,
        }
        mutated_hdr[0] = svc_hdr
        write_and_verify(mutated_hdr)

        svc_naked = dict(svc_hdr)
        svc_naked["probe_config"] = {
            "url": svc_hdr["probe_endpoint"],
            "method": "GET",
            "expect_status": [403],
            "degraded_latency_ms": 2500,
        }
        mutated_hdr[0] = svc_naked
        with self.assertRaises(AssertionError):
            write_and_verify(mutated_hdr)

    def test_verify_live_geo_probe_evaluation(self) -> None:
        import importlib.util
        import sys

        verify_live_spec = importlib.util.spec_from_file_location(
            "verify_live", REPO_ROOT / "scripts" / "verify_live.py"
        )
        assert verify_live_spec is not None and verify_live_spec.loader is not None
        verify_live = importlib.util.module_from_spec(verify_live_spec)
        sys.modules["verify_live"] = verify_live
        verify_live_spec.loader.exec_module(verify_live)

        sec_headers = {
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
            "cache-control": "private, no-store",
        }
        notice_html = (
            REPO_ROOT / "site" / "region-unavailable" / "index.html"
        ).read_bytes()
        for page_name, script_name in (
            ("site_home", b"eyeeh.js"),
            ("sectors_hub_page", b"sector.js"),
            ("sector_financial_page", b"sector.js"),
            ("builder_page", b"builder.js"),
        ):
            spec = verify_live.ProbeSpec(
                page_name, "GET", "https://eyeeh.ca/", "ua", page_name
            )
            self.assertEqual(
                verify_live._evaluate_probe(
                    spec, 200, sec_headers, notice_html, "https://eyeeh.ca", "non-ca"
                ),
                [],
            )
            bad_page = verify_live._evaluate_probe(
                spec,
                200,
                sec_headers,
                b'<html><script src="/assets/js/' + script_name + b'"></script></html>',
                "https://eyeeh.ca",
                "non-ca",
            )
            self.assertTrue(bad_page)

        ca_html_headers = {
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
            "referrer-policy": "no-referrer",
            "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        }
        sector_spec = verify_live.ProbeSpec(
            "sector_financial_page",
            "GET",
            "https://eyeeh.ca/sectors/financial-services/",
            "ua",
            "sector",
        )
        self.assertEqual(
            verify_live._evaluate_probe(
                sector_spec,
                200,
                ca_html_headers,
                b'<html><script src="/assets/js/sector.js?v=1" defer></script></html>',
                "https://eyeeh.ca",
                "ca",
            ),
            [],
        )
        builder_spec = verify_live.ProbeSpec(
            "builder_page",
            "GET",
            "https://eyeeh.ca/builder/",
            "ua",
            "builder",
        )
        self.assertEqual(
            verify_live._evaluate_probe(
                builder_spec,
                200,
                ca_html_headers,
                b'<html><script src="/assets/js/builder.js?v=1" defer></script></html>',
                "https://eyeeh.ca",
                "ca",
            ),
            [],
        )

        data_spec = verify_live.ProbeSpec(
            "status_json_get_1", "GET", "https://data.eyeeh.ca/v1/status.json", "ua", "json"
        )
        self.assertEqual(
            verify_live._evaluate_probe(
                data_spec, 403, {}, b"blocked", "https://eyeeh.ca", "non-ca"
            ),
            [],
        )
        self.assertTrue(
            verify_live._evaluate_probe(
                data_spec, 200, {}, b"{}", "https://eyeeh.ca", "non-ca"
            )
        )

    def test_verify_live_dry_run(self) -> None:
        ok, results = verify_live.run_probes(
            site_origin="https://eyeeh.ca",
            data_origin="https://data.eyeeh.ca",
            pages_origin="https://eyeeh.pages.dev",
            timeout=5,
            dry_run=True,
        )
        self.assertTrue(ok)
        names = {r["name"] for r in results}
        self.assertIn("site_home", names)
        self.assertIn("sectors_hub_page", names)
        self.assertIn("sector_financial_page", names)
        self.assertIn("builder_page", names)
        self.assertIn("pages_dev_redirect", names)
        self.assertIn("status_json_get_2_hit", names)
        self.assertIn("status_json_bust_collapse", names)
        self.assertIn("unknown_path_shield", names)
        self.assertIn("method_lock_post", names)
        self.assertIn("badge_security_and_camo_ua", names)
        self.assertIn("feed_xml_python_requests_ua", names)
        self.assertIn("www_redirect", names)
        self.assertEqual(verify_live.main(["--dry-run"]), 0)

    def test_sectors_regions_and_networks_configs(self) -> None:
        services_cfg, _ = verify_repo.verify_services_config(REPO_ROOT)
        networks_cfg = verify_repo.verify_canadian_networks_config(REPO_ROOT)
        self.assertEqual(len(networks_cfg["networks"]), 40)
        self.assertEqual(len(networks_cfg["dns_resolvers"]), 4)
        verify_repo.verify_sectors_and_regions_config(
            REPO_ROOT, services_cfg, networks_cfg
        )

        # Mirror drift, orphan service, and E9 <60s wallboard refresh must fail cleanly
        sectors_raw = json.loads(
            (REPO_ROOT / "config" / "sectors.json").read_text(encoding="utf-8")
        )
        regions_raw = (REPO_ROOT / "config" / "regions-ca.json").read_text(
            encoding="utf-8"
        )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(
                root / "config" / "sectors.json",
                json.dumps(sectors_raw, indent=2) + "\n",
            )
            _write_utf8_lf(root / "config" / "regions-ca.json", regions_raw)
            _write_utf8_lf(
                root / "site" / "assets" / "data" / "sectors.json", '{"drift":true}\n'
            )
            _write_utf8_lf(
                root / "site" / "assets" / "data" / "regions-ca.json", regions_raw
            )
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_sectors_and_regions_config(
                    root, services_cfg, networks_cfg
                )
            self.assertIn("drifted", str(ctx.exception))

        bad_wb = json.loads(json.dumps(sectors_raw))
        bad_wb["sectors"][0]["wallboard_preset"]["refreshSec"] = 15
        bad_wb_text = json.dumps(bad_wb) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _write_utf8_lf(root / "config" / "sectors.json", bad_wb_text)
            _write_utf8_lf(root / "config" / "regions-ca.json", regions_raw)
            _write_utf8_lf(
                root / "site" / "assets" / "data" / "sectors.json", bad_wb_text
            )
            _write_utf8_lf(
                root / "site" / "assets" / "data" / "regions-ca.json", regions_raw
            )
            with self.assertRaises(AssertionError) as ctx2:
                verify_repo.verify_sectors_and_regions_config(
                    root, services_cfg, networks_cfg
                )
            self.assertIn("refreshSec", str(ctx2.exception))

    def test_d1_migration_0009_rejects_non_additive_ddl(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for sql_file in (REPO_ROOT / "migrations" / "d1").glob("*.sql"):
                _write_utf8_lf(
                    root / "migrations" / "d1" / sql_file.name,
                    sql_file.read_text(encoding="utf-8"),
                )
            verify_repo.verify_d1_migration(root)
            mig9 = root / "migrations" / "d1" / "0009_accuracy_engine.sql"
            _write_utf8_lf(
                mig9,
                mig9.read_text(encoding="utf-8")
                + "\nCREATE INDEX idx_forbidden ON service_state (probe_phase);\n",
            )
            with self.assertRaises(AssertionError) as ctx:
                verify_repo.verify_d1_migration(root)
            self.assertIn("ALTER TABLE ADD COLUMN only", str(ctx.exception))

    def test_sector_builder_script_rules_and_french_e12(self) -> None:
        config, _ = verify_repo.verify_services_config(REPO_ROOT)
        bad_page_cases = [
            (
                "sectors/financial-services/index.html",
                '<html><body><script src="/assets/js/eyeeh.js" defer></script></body></html>\n',
                "sector.js",
            ),
            (
                "builder/index.html",
                '<html><body><script src="/assets/js/sector.js" defer></script></body></html>\n',
                "builder.js",
            ),
            (
                "region-unavailable/index.html",
                '<html><body><script src="/assets/js/sector.js" defer></script></body></html>\n',
                "not allowed",
            ),
            (
                "assets/js/sector.js",
                "const fn = new " + "Function('return 1');\n",
                "new Function",
            ),
        ]
        for rel, content, expected_msg in bad_page_cases:
            with self.subTest(rel=rel):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _populate_valid_site(root, config)
                    _write_utf8_lf(root / "site" / rel, content)
                    with self.assertRaises(AssertionError) as ctx:
                        verify_repo.verify_site(root, services_config=config)
                    self.assertIn(expected_msg, str(ctx.exception))

        for fr_title in ("ing" + "enieur", "ing\u00e9" + "nieure", "ing\u00e9" + "nierie"):
            with self.subTest(fr_title=fr_title):
                with tempfile.TemporaryDirectory() as tmp:
                    root = Path(tmp)
                    _write_utf8_lf(root / "copy.txt", f"Cabinet {fr_title} Canada\n")
                    with self.assertRaises(AssertionError) as ctx:
                        verify_repo.scan_text_hygiene(root, skip_wiki_dir=False)
                    self.assertIn("Forbidden title", str(ctx.exception))

    def test_d1_migration_0010_ai_quota_guard(self) -> None:
        import sqlite3

        conn = sqlite3.connect(":memory:")
        try:
            for mig in sorted((REPO_ROOT / "migrations" / "d1").glob("*.sql")):
                conn.executescript(mig.read_text(encoding="utf-8"))
            conn.execute(
                "INSERT INTO quota_ledger (utc_day, d1_reads, d1_writes, r2_class_a, cron_runs, updated_at_ms, ai_calls) "
                "VALUES ('2026-12-23', 0, 0, 0, 0, 0, 25)"
            )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "UPDATE quota_ledger SET ai_calls = 26 WHERE utc_day = '2026-12-23'"
                )
            with self.assertRaises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO quota_ledger (utc_day, d1_reads, d1_writes, r2_class_a, cron_runs, updated_at_ms, ai_calls) "
                    "VALUES ('2026-12-24', 0, 0, 0, 0, 0, 26)"
                )
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
