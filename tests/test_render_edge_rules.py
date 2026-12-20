import json
import tempfile
import unittest
from pathlib import Path

from scripts import render_edge_rules, verify_live

REPO_ROOT = Path(__file__).resolve().parent.parent
SERVICES_PATH = REPO_ROOT / "config" / "services.json"


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(json.dumps(data, indent=2) + "\n")


def _base_backups() -> dict[str, dict]:
    return {
        "http_request_firewall_custom": {
            "result": {
                "rules": [
                    {
                        "id": "stub-fw-1",
                        "version": "1",
                        "ref": "ceh_waf_1",
                        "action": "block",
                        "enabled": True,
                        "description": "Rule 1",
                        "expression": (
                            '((not http.request.method in {"GET" "HEAD"} '
                            'and not (http.request.method eq "POST" and '
                            '(http.request.uri.path eq "/cdn-cgi/rum" '
                            'or (http.host eq "intake.titanhold.ca" and http.request.uri.path eq "/v1/submit")))) '
                            'or (http.host eq "ops.titanhold.ca" and http.request.uri.path eq "/debug"))'
                        ),
                    },
                    {
                        "id": "stub-fw-2",
                        "ref": "ceh_waf_2",
                        "action": "block",
                        "enabled": True,
                        "description": "Rule 2",
                        "expression": '(ip.src.country eq "XX" and http.host ne "mta-sts.titanhold.ca" and not cf.client.bot)',
                    },
                    {
                        "id": "stub-fw-3",
                        "ref": "ceh_waf_3",
                        "action": "block",
                        "enabled": True,
                        "description": "Rule 3",
                        "expression": "(ip.src.asnum in {12345} and not cf.client.bot)",
                    },
                    {
                        "id": "stub-fw-4",
                        "ref": "ceh_waf_4",
                        "action": "managed_challenge",
                        "enabled": True,
                        "description": "Rule 4",
                        "expression": '(lower(http.user_agent) contains "python-requests" and not cf.client.bot)',
                    },
                    {
                        "id": "stub-fw-5",
                        "version": "3",
                        "ref": "ceh_waf_5",
                        "action": "block",
                        "enabled": True,
                        "description": "Protect agy-ssh",
                        "expression": '(http.host eq "agy-ssh.titanhold.ca" and not ip.src in {198.51.100.1})',
                    },
                ]
            }
        },
        "http_response_headers_transform": {
            "rules": [
                {
                    "id": "stub-hdr-1",
                    "ref": "ceh_hdr_1",
                    "action": "rewrite",
                    "enabled": True,
                    "description": "Zone headers",
                    "expression": "true",
                    "action_parameters": {
                        "headers": {
                            "Cross-Origin-Opener-Policy": {
                                "operation": "set",
                                "value": "same-origin",
                            }
                        }
                    },
                }
            ]
        },
        "http_config_settings": {
            "rules": [
                {
                    "id": "stub-cfg-1",
                    "ref": "ceh_cfg_1",
                    "action": "set_config",
                    "enabled": True,
                    "description": "Disable RUM",
                    "expression": "true",
                    "action_parameters": {"disable_rum": True},
                },
                {
                    "id": "stub-cfg-2",
                    "ref": "ceh_cfg_2",
                    "action": "set_config",
                    "enabled": True,
                    "description": "ops BIC off",
                    "expression": '(http.host eq "ops.titanhold.ca")',
                    "action_parameters": {"bic": False},
                },
            ]
        },
        "http_request_transform": {"rules": []},
        "http_request_cache_settings": {"rules": []},
        "http_request_dynamic_redirect": {
            "rules": [
                {
                    "ref": "ceh_redir_existing",
                    "action": "redirect",
                    "enabled": True,
                    "description": "Existing redirect",
                    "expression": '(http.host eq "old.titanhold.ca")',
                    "action_parameters": {
                        "from_value": {
                            "target_url": {"value": "https://titanhold.ca/"},
                            "status_code": 301,
                            "preserve_query_string": False,
                        }
                    },
                }
            ]
        },
    }


def _base_bundle(r1_pad: int = 0, include_zaraz: bool = False) -> dict:
    post_clause = (
        '(starts_with(http.request.uri.path, "/cdn-cgi/zaraz/") or http.request.uri.path eq "/cdn-cgi/rum")'
        if include_zaraz
        else 'http.request.uri.path eq "/cdn-cgi/rum"'
    )
    pad_clause = f' or http.request.uri.path eq "/{"x" * r1_pad}"' if r1_pad else ""
    return {
        "zones": {
            "titanhold.ca": [
                {
                    "description": "Block invalid methods",
                    "action": "block",
                    "enabled": True,
                    "expression": (
                        f'((not http.request.method in {{"GET" "HEAD"}} '
                        f'and not (http.request.method eq "POST" and {post_clause})) '
                        f'or lower(http.request.uri.path) in {{"/.env"}}{pad_clause})'
                    ),
                },
                {
                    "description": "Block threat list",
                    "action": "block",
                    "enabled": True,
                    "expression": '(ip.src.country eq "XX" and not cf.client.bot)',
                },
                {
                    "description": "Block bad ASNs",
                    "action": "block",
                    "enabled": True,
                    "expression": "(ip.src.asnum in {64512} and not cf.client.bot)",
                },
                {
                    "description": "Challenge scrapers",
                    "action": "managed_challenge",
                    "enabled": True,
                    "expression": '(lower(http.user_agent) contains "python-requests" and not cf.client.bot)',
                },
            ]
        }
    }


def _populate_backups(backups_dir: Path, backups: dict[str, dict]) -> None:
    for phase, payload in backups.items():
        _write_json(backups_dir / f"titanhold-{phase}-backup.json", payload)


class TestRenderEdgeRules(unittest.TestCase):
    def test_renders_all_five_phases_inline_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            backups = _base_backups()
            _populate_backups(bdir, backups)
            _write_json(bundle_path, _base_bundle(include_zaraz=True))

            summary = render_edge_rules.render_edge_rules(
                services_path=SERVICES_PATH,
                backups_dir=bdir,
                bundle_path=bundle_path,
                output_dir=odir,
            )

            self.assertEqual(summary["mode"], "inline_39_path")
            self.assertFalse((odir / "titanhold-http_request_dynamic_redirect-entrypoint.json").exists())

            fw = json.loads((odir / "titanhold-http_request_firewall_custom-entrypoint.json").read_text("utf-8"))
            self.assertEqual(len(fw["rules"]), 5)
            self.assertNotIn("/cdn-cgi/zaraz/", fw["rules"][0]["expression"])
            self.assertIn("intake.titanhold.ca", fw["rules"][0]["expression"])
            self.assertIn("ops.titanhold.ca", fw["rules"][0]["expression"])
            self.assertIn("/badges/microsoft-365.svg", fw["rules"][0]["expression"])
            self.assertNotIn("id", fw["rules"][4])
            self.assertEqual(fw["rules"][4]["ref"], "ceh_waf_5")
            self.assertEqual(
                fw["rules"][4]["expression"],
                backups["http_request_firewall_custom"]["result"]["rules"][4]["expression"],
            )
            for idx in (1, 2, 3):
                self.assertIn("eyeeh-data.titanhold.ca", fw["rules"][idx]["expression"])
            self.assertIn("mta-sts.titanhold.ca", fw["rules"][1]["expression"])
            for rule in fw["rules"]:
                self.assertLess(len(rule["expression"]), 4096)

            rw = json.loads((odir / "titanhold-http_request_transform-entrypoint.json").read_text("utf-8"))
            self.assertEqual(rw["rules"][0]["ref"], "ceh_rw_eyeeh_strip_qs")
            self.assertEqual(rw["rules"][0]["action_parameters"]["uri"]["query"]["value"], "")

            cache = json.loads((odir / "titanhold-http_request_cache_settings-entrypoint.json").read_text("utf-8"))
            self.assertEqual(cache["rules"][0]["ref"], "ceh_cache_eyeeh_data")
            self.assertTrue(cache["rules"][0]["action_parameters"]["cache"])
            self.assertEqual(cache["rules"][0]["action_parameters"]["edge_ttl"]["mode"], "respect_origin")
            self.assertEqual(cache["rules"][0]["action_parameters"]["browser_ttl"]["mode"], "respect_origin")
            self.assertTrue(
                cache["rules"][0]["action_parameters"]["cache_key"]["custom_key"]["query_string"]["exclude"]["all"]
            )

            hdr = json.loads((odir / "titanhold-http_response_headers_transform-entrypoint.json").read_text("utf-8"))
            refs = [r["ref"] for r in hdr["rules"]]
            self.assertEqual(refs, ["ceh_hdr_1", "ceh_hdr_2"])
            hdr2_headers = hdr["rules"][1]["action_parameters"]["headers"]
            self.assertEqual(hdr2_headers["Cross-Origin-Resource-Policy"]["value"], "cross-origin")
            self.assertEqual(hdr2_headers["Access-Control-Allow-Origin"]["value"], "*")
            self.assertEqual(hdr2_headers["X-Content-Type-Options"]["value"], "nosniff")
            self.assertEqual(hdr2_headers["Content-Security-Policy"]["value"], "default-src 'none'; sandbox")
            self.assertEqual(hdr2_headers["Referrer-Policy"]["value"], "no-referrer")

            cfg = json.loads((odir / "titanhold-http_config_settings-entrypoint.json").read_text("utf-8"))
            self.assertEqual([r["ref"] for r in cfg["rules"]], ["ceh_cfg_1", "ceh_cfg_2"])
            self.assertTrue(cfg["rules"][0]["action_parameters"]["disable_rum"])
            self.assertEqual(cfg["rules"][0]["expression"], "true")
            self.assertFalse(cfg["rules"][1]["action_parameters"]["bic"])

            pages = json.loads((odir / "pages-dev-redirect-entry.json").read_text("utf-8"))
            self.assertEqual(pages["redirect"]["source_url"], "eyeeh.pages.dev/")
            self.assertEqual(pages["redirect"]["target_url"], "https://eyeeh.titanhold.ca/")
            self.assertEqual(pages["redirect"]["status_code"], 301)

    def test_auto_redirect_fallback_when_waf1_exceeds_4096(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            _populate_backups(bdir, _base_backups())
            _write_json(bundle_path, _base_bundle(r1_pad=2800))

            summary = render_edge_rules.render_edge_rules(
                services_path=SERVICES_PATH,
                backups_dir=bdir,
                bundle_path=bundle_path,
                output_dir=odir,
            )

            self.assertEqual(summary["mode"], "redirect_fallback")
            self.assertGreaterEqual(summary["inline_candidate_length"], 4096)
            self.assertLess(summary["ceh_waf_1_length"], 4096)

            fw = json.loads((odir / "titanhold-http_request_firewall_custom-entrypoint.json").read_text("utf-8"))
            self.assertIn(render_edge_rules.GET_HEAD_ONLY_LOCK, fw["rules"][0]["expression"])
            self.assertNotIn("/badges/microsoft-365.svg", fw["rules"][0]["expression"])

            redir = json.loads((odir / "titanhold-http_request_dynamic_redirect-entrypoint.json").read_text("utf-8"))
            refs = [r["ref"] for r in redir["rules"]]
            self.assertEqual(refs, ["ceh_redir_existing", "ceh_redir_eyeeh_allowlist"])
            allow_rule = redir["rules"][1]
            self.assertEqual(allow_rule["action_parameters"]["from_value"]["status_code"], 302)
            self.assertEqual(
                allow_rule["action_parameters"]["from_value"]["target_url"]["value"],
                "https://eyeeh.titanhold.ca/404",
            )
            self.assertIn("/badges/microsoft-365.svg", allow_rule["expression"])
            self.assertLess(len(allow_rule["expression"]), 4096)

    def test_refuses_deleting_live_ceh_ref_on_any_phase(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            backups = _base_backups()
            backups["http_request_firewall_custom"]["result"]["rules"].append(
                {
                    "ref": "ceh_waf_extra_custom",
                    "action": "block",
                    "enabled": True,
                    "description": "Extra ref",
                    "expression": '(http.host eq "extra.titanhold.ca")',
                }
            )
            _populate_backups(bdir, backups)
            _write_json(bundle_path, _base_bundle())

            with self.assertRaises(ValueError) as ctx:
                render_edge_rules.render_edge_rules(
                    services_path=SERVICES_PATH,
                    backups_dir=bdir,
                    bundle_path=bundle_path,
                    output_dir=odir,
                )
            self.assertIn("ceh_waf_extra_custom", str(ctx.exception))

    def test_omit_cache_key_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            _populate_backups(bdir, _base_backups())
            _write_json(bundle_path, _base_bundle())

            summary = render_edge_rules.render_edge_rules(
                services_path=SERVICES_PATH,
                backups_dir=bdir,
                bundle_path=bundle_path,
                output_dir=odir,
                omit_cache_key=True,
            )
            self.assertTrue(summary["cache_key_omitted"])
            cache = json.loads((odir / "titanhold-http_request_cache_settings-entrypoint.json").read_text("utf-8"))
            self.assertNotIn("cache_key", cache["rules"][0]["action_parameters"])

    def test_hdr2_reordered_after_hdr1_and_missing_hdr1_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            backups = _base_backups()
            backups["http_response_headers_transform"]["rules"].insert(
                0,
                {
                    "ref": "ceh_hdr_2",
                    "action": "rewrite",
                    "enabled": True,
                    "description": "Old ceh_hdr_2 before ceh_hdr_1",
                    "expression": '(http.host eq "eyeeh-data.titanhold.ca")',
                    "action_parameters": {"headers": {}},
                },
            )
            _populate_backups(bdir, backups)
            _write_json(bundle_path, _base_bundle())

            render_edge_rules.render_edge_rules(
                services_path=SERVICES_PATH,
                backups_dir=bdir,
                bundle_path=bundle_path,
                output_dir=odir,
            )
            hdr = json.loads((odir / "titanhold-http_response_headers_transform-entrypoint.json").read_text("utf-8"))
            self.assertEqual([r["ref"] for r in hdr["rules"]], ["ceh_hdr_1", "ceh_hdr_2"])

            backups["http_response_headers_transform"]["rules"] = []
            _populate_backups(bdir, backups)
            with self.assertRaises(ValueError) as ctx:
                render_edge_rules.render_edge_rules(
                    services_path=SERVICES_PATH,
                    backups_dir=bdir,
                    bundle_path=bundle_path,
                    output_dir=odir,
                )
            self.assertIn("ceh_hdr_1", str(ctx.exception))

    def test_force_redirect_fallback_and_assert_refs_preserved_phases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            _populate_backups(bdir, _base_backups())
            _write_json(bundle_path, _base_bundle())

            summary = render_edge_rules.render_edge_rules(
                services_path=SERVICES_PATH,
                backups_dir=bdir,
                bundle_path=bundle_path,
                output_dir=odir,
                force_redirect_fallback=True,
            )
            self.assertEqual(summary["mode"], "redirect_fallback")
            self.assertTrue((odir / "titanhold-http_request_dynamic_redirect-entrypoint.json").is_file())

        for phase in (
            render_edge_rules.PHASE_FIREWALL,
            render_edge_rules.PHASE_TRANSFORM,
            render_edge_rules.PHASE_CACHE,
            render_edge_rules.PHASE_RESP_HEADERS,
            render_edge_rules.PHASE_CONFIG,
            render_edge_rules.PHASE_REDIRECT,
        ):
            with self.subTest(phase=phase):
                with self.assertRaises(ValueError) as ctx:
                    render_edge_rules._assert_refs_preserved(
                        phase,
                        [{"ref": "ceh_keep_me"}],
                        [{"ref": "ceh_other"}],
                    )
                self.assertIn("ceh_keep_me", str(ctx.exception))

    def test_n4_unwrapped_and_not_and_parenthesized_skip_hosts(self) -> None:
        wrapped_waf1 = (
            '((not http.request.method in {"GET" "HEAD"}) '
            'and not (http.host eq "intake.titanhold.ca" and http.request.uri.path eq "/health"))'
        )
        or_clauses, _ = render_edge_rules._extract_host_clauses_from_backup_waf1(wrapped_waf1)
        self.assertTrue(any("intake.titanhold.ca" in c for c in or_clauses))

        paren_skip = (
            '(ip.src.country eq "XX" '
            'and not (http.host in {"mta-sts.titanhold.ca" "ops.titanhold.ca"}) '
            "and not cf.client.bot)"
        )
        extracted = render_edge_rules._extract_skip_hosts(paren_skip)
        self.assertEqual(extracted, ["mta-sts.titanhold.ca", "ops.titanhold.ca"])
        updated = render_edge_rules.ensure_skip_hosts(paren_skip, ["eyeeh-data.titanhold.ca"])
        self.assertEqual(
            updated,
            '(ip.src.country eq "XX" '
            'and not http.host in {"mta-sts.titanhold.ca" "ops.titanhold.ca" "eyeeh-data.titanhold.ca"} '
            "and not cf.client.bot)",
        )
        self.assertEqual(updated.count("("), updated.count(")"))

    def test_wave4_cutover_uses_cf_positional_flags(self) -> None:
        script_text = (REPO_ROOT / "scripts" / "wave4_cutover.sh").read_text(encoding="utf-8")
        self.assertNotIn("--zone-id \"$ZONE_ID\"", script_text)
        self.assertNotIn("--phase ", script_text)
        self.assertNotIn("--file ", script_text)
        self.assertNotIn("--account-id \"$ACCOUNT_ID\"", script_text)
        self.assertIn('cf rulesets entrypoint get "$phase" --zone "$ZONE_ID" -q', script_text)
        self.assertIn('cf rulesets entrypoint replace "$phase"', script_text)
        self.assertIn('--body "$(cat "$out_file")"', script_text)
        self.assertIn('--validate-only', script_text)
        self.assertIn('CLOUDFLARE_ACCOUNT_ID="$ACCOUNT_ID" cf rulesets entrypoint get "http_request_redirect"', script_text)

    def test_verify_live_dry_run(self) -> None:
        ok, results = verify_live.run_probes(
            site_origin="https://eyeeh.titanhold.ca",
            data_origin="https://eyeeh-data.titanhold.ca",
            pages_origin="https://eyeeh.pages.dev",
            timeout=5,
            dry_run=True,
        )
        self.assertTrue(ok)
        names = {r["name"] for r in results}
        self.assertIn("site_home", names)
        self.assertIn("pages_dev_redirect", names)
        self.assertIn("status_json_get_2_hit", names)
        self.assertIn("status_json_bust_collapse", names)
        self.assertIn("unknown_path_shield", names)
        self.assertIn("method_lock_post", names)
        self.assertIn("badge_security_and_camo_ua", names)
        self.assertIn("feed_xml_python_requests_ua", names)
        self.assertIn("coexist_agy_ssh_waf5", names)
        self.assertEqual(verify_live.main(["--dry-run"]), 0)

    def test_v15_preserved_hosts_and_patterns_enforced(self) -> None:
        v15_expr = (
            '((not http.request.method in {"GET" "HEAD"} '
            'and not (http.request.method eq "POST" and http.request.uri.path eq "/cdn-cgi/rum") '
            'and not (http.host eq "intake.titanhold.ca" and http.request.method eq "OPTIONS") '
            'and not (http.host eq "ops.titanhold.ca" and ((http.request.method eq "POST" and http.request.uri.path eq "/oauth/authorize"))) '
            'and not (http.host eq "mcp-gemini.titanhold.ca" and http.request.method eq "POST") '
            'and not (http.host eq "mcp-eng.titanhold.ca" and http.request.method in {"POST" "DELETE" "OPTIONS"})) '
            'or starts_with(lower(http.request.uri.path), "/scripts/") '
            'or (starts_with(http.host, "mta-sts.") and http.request.uri.path ne "/.well-known/mta-sts.txt") '
            'or lower(http.request.uri.path) contains "/.env." '
            'or lower(http.request.uri.path) contains "wlwmanifest.xml")'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bdir = root / "backups"
            odir = root / "out"
            bundle_path = root / "waf_rules_bundle.json"
            backups = _base_backups()
            backups["http_request_firewall_custom"]["result"]["rules"][0]["expression"] = v15_expr
            _populate_backups(bdir, backups)

            # Passes when bundle preserves all v15 hosts and patterns.
            bundle_ok = _base_bundle()
            bundle_ok["zones"]["titanhold.ca"][0]["expression"] = v15_expr
            _write_json(bundle_path, bundle_ok)
            summary = render_edge_rules.render_edge_rules(
                services_path=SERVICES_PATH,
                backups_dir=bdir,
                bundle_path=bundle_path,
                output_dir=odir,
                force_redirect_fallback=True,
            )
            self.assertEqual(summary["mode"], "redirect_fallback")

            # Dropping /.env., wlwmanifest.xml, mcp-gemini.titanhold.ca, or mcp-eng.titanhold.ca fails.
            for dropped in (
                'lower(http.request.uri.path) contains "/.env."',
                'lower(http.request.uri.path) contains "wlwmanifest.xml"',
                'mcp-gemini.titanhold.ca',
                'mcp-eng.titanhold.ca',
            ):
                with self.subTest(dropped=dropped):
                    bad_expr = v15_expr.replace(dropped, "dropped-token.invalid")
                    if "invalid" not in bad_expr:
                        self.fail(f"Failed to mutate {dropped}")
                    bundle_bad = _base_bundle()
                    bundle_bad["zones"]["titanhold.ca"][0]["expression"] = bad_expr
                    _write_json(bundle_path, bundle_bad)
                    if dropped.startswith("lower("):
                        # Pattern tokens absent from the bundle must raise ValueError.
                        with self.assertRaises(ValueError) as ctx:
                            render_edge_rules.render_edge_rules(
                                services_path=SERVICES_PATH,
                                backups_dir=bdir,
                                bundle_path=bundle_path,
                                output_dir=odir,
                                force_redirect_fallback=True,
                            )
                        self.assertIn("was not preserved", str(ctx.exception))
                    else:
                        # Preserved hosts dropped from the bundle are re-injected from the live backup.
                        render_edge_rules.render_edge_rules(
                            services_path=SERVICES_PATH,
                            backups_dir=bdir,
                            bundle_path=bundle_path,
                            output_dir=odir,
                            force_redirect_fallback=True,
                        )
                        fw = json.loads(
                            (odir / "titanhold-http_request_firewall_custom-entrypoint.json").read_text("utf-8")
                        )
                        self.assertIn(dropped, fw["rules"][0]["expression"])


if __name__ == "__main__":
    unittest.main()
