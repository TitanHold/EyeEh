import unittest
from pathlib import Path

from scripts import verify_repo

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestRepoInvariants(unittest.TestCase):
    def test_services_config_and_waf_expression(self) -> None:
        config, expr = verify_repo.verify_services_config(REPO_ROOT)
        self.assertEqual(len(config["services"]), 33)
        self.assertLess(len(expr), 1500)
        self.assertIn("eyeeh-data.titanhold.ca", expr)
        self.assertIn("/badges/microsoft-365.svg", expr)

    def test_worker_configs_routeless(self) -> None:
        verify_repo.verify_worker_configs(REPO_ROOT)

    def test_d1_migration_tables_and_limits(self) -> None:
        verify_repo.verify_d1_migration(REPO_ROOT)

    def test_pure_static_site(self) -> None:
        verify_repo.verify_site(REPO_ROOT)

    def test_text_hygiene_repo(self) -> None:
        checked = verify_repo.scan_text_hygiene(REPO_ROOT, skip_wiki_dir=True)
        self.assertGreater(checked, 10)


if __name__ == "__main__":
    unittest.main()
