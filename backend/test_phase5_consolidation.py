"""Phase 5 engine consolidation & feature trimming regression suite."""
import sys
import threading
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import ai_case_service  # noqa: E402
import ai_correlation  # noqa: E402
import ai_provider_normalizers  # noqa: E402
import ai_service  # noqa: E402
import breach_watcher  # noqa: E402
import c2_hunting_catalog  # noqa: E402
import credential_stealer  # noqa: E402
import exposure_monitor  # noqa: E402
import feed_intel  # noqa: E402
import infra_hunt_service  # noqa: E402
import ioc_utils  # noqa: E402
import native_query_converter  # noqa: E402
import sigma_converter  # noqa: E402
import tg_intel  # noqa: E402
import todays_intelligence  # noqa: E402
import tempfile  # noqa: E402


class Phase5ConsolidationTests(unittest.TestCase):
    def test_infra_hunt_and_c2_catalog_unified(self):
        # infra_hunt_service delegates URL generation to c2_hunting_catalog
        q = 'http.title:"Cobalt Strike"'
        self.assertEqual(
            infra_hunt_service._engine_search_url("shodan", q),
            c2_hunting_catalog._get_external_url("shodan", q),
        )
        self.assertEqual(
            infra_hunt_service._engine_search_url("silentpush", "ip:1.2.3.4"),
            c2_hunting_catalog._get_external_url("silentpush", "ip:1.2.3.4"),
        )
        # Exposure Monitor loads AI Red Team profiles via shared c2_hunting_catalog loader
        self.assertGreater(len(c2_hunting_catalog.load_ai_red_team_rules()), 0)
        self.assertIn("artex", exposure_monitor.TOOLS)

    def test_ai_aead_retired_while_reports_preserved(self):
        res = ai_case_service.run_case_aead({"indicator": "1.2.3.4"})
        self.assertFalse(res.get("ok"))
        self.assertTrue(res.get("deprecated"))
        # Historical report listing remains functional
        self.assertIsInstance(ai_case_service.list_saved_reports(), list)

    def test_shared_ioc_utils_used_across_ai_modules(self):
        self.assertIs(ai_correlation.DOMAIN_RE, ioc_utils.DOMAIN_RE)
        self.assertIs(ai_case_service.HASH_RE, ioc_utils.HASH_RE)
        self.assertEqual(ioc_utils.defang_ioc("https://evil.example.org/p"), "hxxps://evil[.]example[.]org/p")
        self.assertEqual(ioc_utils.refang_ioc("hxxps://evil[.]example[.]org/p"), "https://evil.example.org/p")

    def test_sigma_and_native_converter_unified(self):
        self.assertEqual(native_query_converter.resolve_platform_id("elasticsearch_dsl"), "elastic_dsl")
        self.assertEqual(native_query_converter.resolve_platform_id("mde"), "defender")
        parsed = native_query_converter._extract_json_object('```json\n{"query": "index=main"}\n```')
        self.assertEqual(parsed, {"query": "index=main"})

    def test_feeds_deduplicated_and_brittle_github_scraper_removed(self):
        self.assertEqual(breach_watcher._fetch_infostealers_github(), [])
        ti_sources = {f["source"] for f in todays_intelligence.SECURITY_NEWS_FEEDS}
        self.assertNotIn("BleepingComputer", ti_sources)
        self.assertNotIn("The Hacker News", ti_sources)
        self.assertNotIn("Securenza", ti_sources)

    def test_credential_stealer_external_scrapers_disabled(self):
        res = credential_stealer._download_external_link("https://gofile.io/d/abc123", ".", 1024)
        self.assertEqual(res, [])

    def test_telegram_active_c2_interference_disabled(self):
        # Legacy destructive webhook deletion / blind bootstrap is removed;
        # Mode A now uses safe MTProto-assisted bot initiation (_mtproto_assist_start)
        # without calling deleteWebhook.
        self.assertFalse(hasattr(tg_intel, "_native_controller_bootstrap"))
        self.assertFalse(hasattr(tg_intel, "_dump_mtproto_channel"))
        self.assertTrue(callable(getattr(tg_intel, "_mtproto_assist_start", None)))

    def test_studios_offline_first_and_no_unsplash(self):
        md_js = (FRONTEND_DIR / "markdown-draw.js").read_text(encoding="utf-8")
        self.assertIn("vendor/marked.min.js", md_js)
        self.assertIn("vendor/mermaid.min.js", md_js)
        self.assertNotIn("images.unsplash.com", md_js)

        mm_js = (FRONTEND_DIR / "mermaid-draw.js").read_text(encoding="utf-8")
        self.assertIn("vendor/mermaid.min.js", mm_js)

        # Verified offline bundles + license attribution exist locally
        self.assertTrue((FRONTEND_DIR / "vendor" / "mermaid.min.js").is_file())
        self.assertTrue((FRONTEND_DIR / "vendor" / "marked.min.js").is_file())
        self.assertTrue((FRONTEND_DIR / "vendor" / "THIRD_PARTY_LICENSES.md").is_file())
        self.assertGreater((FRONTEND_DIR / "vendor" / "mermaid.min.js").stat().st_size, 100000)
        self.assertGreater((FRONTEND_DIR / "vendor" / "marked.min.js").stat().st_size, 10000)

    def test_phase5b_sigma_target_normalization_and_ioc_utils_unification(self):
        self.assertEqual(sigma_converter.normalize_sigma_target("elastic_dsl"), "elasticsearch_dsl")
        self.assertEqual(sigma_converter.normalize_sigma_target("mde"), "defender")
        self.assertEqual(sigma_converter.normalize_sigma_target("spl"), "splunk")
        self.assertIs(ai_service.DOMAIN_RE, ioc_utils.DOMAIN_RE)
        self.assertIs(ai_provider_normalizers.HASH_RE, ioc_utils.HASH_RE)
        self.assertTrue(hasattr(feed_intel, "refresh_openphish"))

    def test_phase5b_credential_encryption_at_rest_and_legacy_compat(self):
        orig_db = credential_stealer.CS_DB_PATH
        with tempfile.TemporaryDirectory(prefix="mantis-p5b-cs-", ignore_cleanup_errors=True) as td:
            try:
                credential_stealer.CS_DB_PATH = str(Path(td) / "cs.db")
                credential_stealer.ensure_db()
                # 1. Encryption round-trip
                enc = credential_stealer._encrypt_password_for_storage("MySecretPass42!")
                self.assertTrue(enc.startswith("enc:v2:"))
                self.assertNotIn("MySecretPass42!", enc)
                self.assertEqual(credential_stealer._decrypt_password_from_storage(enc), "MySecretPass42!")

                # 2. Legacy plaintext row coexists with encrypted row without data loss
                conn = credential_stealer.connect_db()
                conn.execute(
                    "INSERT INTO cs_credentials (domain, url, username, email, password_plain, password_hash, stealer_family, source_type, source_name, file_name, parser_name, first_seen, last_seen) "
                    "VALUES ('legacy.example', 'https://legacy.example', 'u1', 'u1@legacy.example', 'LegacyPlain1!', 'h1', 'RedLine', 'local', 's', 'f', 'p', '2026-01-01', '2026-01-01')"
                )
                conn.execute(
                    "INSERT INTO cs_credentials (domain, url, username, email, password_plain, password_hash, stealer_family, source_type, source_name, file_name, parser_name, first_seen, last_seen) "
                    "VALUES ('new.example', 'https://new.example', 'u2', 'u2@new.example', ?, 'h2', 'Lumma', 'local', 's', 'f', 'p', '2026-01-01', '2026-01-01')",
                    (enc,),
                )
                conn.commit()
                conn.close()

                # Masked by default
                masked = credential_stealer.search_credentials(include_plaintext=False)["items"]
                self.assertEqual(len(masked), 2)
                for row in masked:
                    self.assertTrue(row["password_masked"])
                    self.assertNotIn("LegacyPlain1!", row["password_plain"])
                    self.assertNotIn("MySecretPass42!", row["password_plain"])

                # Both readable when authorized
                plain = {r["username"]: r["password_plain"] for r in credential_stealer.search_credentials(include_plaintext=True)["items"]}
                self.assertEqual(plain["u1"], "LegacyPlain1!")
                self.assertEqual(plain["u2"], "MySecretPass42!")

                # On-demand non-destructive legacy migration encrypts u1 in place
                migrated = credential_stealer.encrypt_legacy_plaintext_credentials()
                self.assertEqual(migrated, 1)
                plain_after = {r["username"]: r["password_plain"] for r in credential_stealer.search_credentials(include_plaintext=True)["items"]}
                self.assertEqual(plain_after["u1"], "LegacyPlain1!")
                self.assertEqual(plain_after["u2"], "MySecretPass42!")
            finally:
                credential_stealer.CS_DB_PATH = orig_db

    def test_phase5b_tg_mode_a_uses_passive_mtproto_without_c2_interference(self):
        html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn("Mode A &mdash; Automatic (MTProto-assisted)", html)
        tg_py = (BACKEND_DIR / "tg_intel.py").read_text(encoding="utf-8")
        self.assertNotIn("deleteWebhook", tg_py)


if __name__ == "__main__":
    unittest.main(verbosity=2)
