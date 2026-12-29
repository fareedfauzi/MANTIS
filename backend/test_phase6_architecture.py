"""Phase 6 architecture, router modularization, credential key rotation, and vendor asset tests."""
import os
import sys
import tempfile
import unittest
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
FRONTEND_DIR = ROOT_DIR / "frontend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402
import auth_service  # noqa: E402
import credential_stealer  # noqa: E402
import main as mantis_main  # noqa: E402
from routers.api_catalog_routes import every_route


class Phase6ArchitectureTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mantis-p6-test-", ignore_cleanup_errors=True)
        self._tmp_path = Path(self._tmp.name)
        self._orig_mode = os.environ.get("MANTIS_MODE")
        self._orig_cs_key_env = os.environ.get("MANTIS_CS_DATA_KEY")
        self._orig_users_db = auth_service.USERS_DB_PATH
        self._orig_secret = auth_service.SECRET_KEY
        self._orig_cs_db = credential_stealer.CS_DB_PATH
        self._orig_cs_key_path = credential_stealer.CS_KEY_PATH

        auth_service.USERS_DB_PATH = str(self._tmp_path / "users.db")
        auth_service.init_users_db(rotate_admin=False)
        self.admin = auth_service.create_user("p6_admin", "AdminPass123!", "admin")
        self.analyst = auth_service.create_user("p6_analyst", "AnalystPass1!", "analyst")
        self.admin_token = auth_service.create_session_token(self.admin)
        self.analyst_token = auth_service.create_session_token(self.analyst)
        self.client = TestClient(mantis_main.app)

    def tearDown(self):
        if self._orig_mode is None:
            os.environ.pop("MANTIS_MODE", None)
        else:
            os.environ["MANTIS_MODE"] = self._orig_mode
        if self._orig_cs_key_env is None:
            os.environ.pop("MANTIS_CS_DATA_KEY", None)
        else:
            os.environ["MANTIS_CS_DATA_KEY"] = self._orig_cs_key_env
        auth_service.USERS_DB_PATH = self._orig_users_db
        auth_service.SECRET_KEY = self._orig_secret
        credential_stealer.CS_DB_PATH = self._orig_cs_db
        credential_stealer.CS_KEY_PATH = self._orig_cs_key_path
        self._tmp.cleanup()

    def test_domain_routers_mounted_and_lifespan_active(self):
        paths = {getattr(r, "path", "") for r in list(every_route(mantis_main.app))}
        self.assertIn("/api/malware-db/samples", paths)
        self.assertIn("/api/credential-stealer/credentials", paths)
        self.assertIn("/api/credential-stealer/credentials/migrate-encryption", paths)
        main_src = (BACKEND_DIR / "main.py").read_text(encoding="utf-8")
        self.assertNotIn('@app.on_event("startup")', main_src)
        self.assertNotIn('@app.on_event("shutdown")', main_src)
        self.assertIn("lifespan=_app_lifespan", main_src)

    def test_credential_encryption_survives_auth_secret_rotation_and_admin_migration(self):
        credential_stealer.CS_DB_PATH = str(self._tmp_path / "cs.db")
        credential_stealer.CS_KEY_PATH = str(self._tmp_path / "cs.key")
        os.environ.pop("MANTIS_CS_DATA_KEY", None)
        credential_stealer.ensure_db()

        # Encrypt a password with dedicated v2 key
        enc_v2 = credential_stealer._encrypt_password_for_storage("SurvivesRotation99!")
        self.assertTrue(enc_v2.startswith("enc:v2:"))

        # Rotate auth_service.SECRET_KEY (session secret) -> v2 credential must STILL decrypt!
        auth_service.SECRET_KEY = os.urandom(32)
        self.assertEqual(credential_stealer._decrypt_password_from_storage(enc_v2), "SurvivesRotation99!")

        # Restore auth_service.SECRET_KEY so session tokens created in setUp remain valid for HTTP RBAC check
        auth_service.SECRET_KEY = self._orig_secret

        # Insert legacy plaintext row and test admin-only migration endpoint
        conn = credential_stealer.connect_db()
        conn.execute(
            "INSERT INTO cs_credentials (domain, url, username, email, password_plain, password_hash, stealer_family, source_type, source_name, file_name, parser_name, first_seen, last_seen) "
            "VALUES ('old.example', 'https://old.example', 'u_old', 'u_old@old.example', 'OldPlain99!', 'h_old', 'RedLine', 'local', 's', 'f', 'p', '2026-01-01', '2026-01-01')"
        )
        conn.commit()
        conn.close()

        os.environ["MANTIS_MODE"] = "server"
        # Analyst gets 403
        r_forbid = self.client.post(
            "/api/credential-stealer/credentials/migrate-encryption",
            headers={"Authorization": f"Bearer {self.analyst_token}"},
        )
        self.assertEqual(r_forbid.status_code, 403)
        # Admin gets 200 and migrates legacy row cleanly to enc:v2
        r_ok = self.client.post(
            "/api/credential-stealer/credentials/migrate-encryption",
            headers={"Authorization": f"Bearer {self.admin_token}"},
        )
        self.assertEqual(r_ok.status_code, 200, r_ok.text)
        body = r_ok.json()
        self.assertTrue(body["ok"])
        self.assertEqual(body["migrated"], 1)
        self.assertEqual(body["remaining"], 0)
        # Decrypted value preserved
        rows = credential_stealer.search_credentials(include_plaintext=True)["items"]
        self.assertEqual(rows[0]["password_plain"], "OldPlain99!")

    def test_mermaid_strict_security_and_frontend_cleanups(self):
        mm_js = (FRONTEND_DIR / "mermaid-draw.js").read_text(encoding="utf-8")
        md_js = (FRONTEND_DIR / "markdown-draw.js").read_text(encoding="utf-8")
        self.assertNotIn("securityLevel: 'loose'", mm_js)
        self.assertNotIn("securityLevel: 'loose'", md_js)
        self.assertIn("securityLevel: 'strict'", mm_js)
        self.assertIn("securityLevel: 'strict'", md_js)

        app_js = (FRONTEND_DIR / "app.js").read_text(encoding="utf-8")
        self.assertNotIn("function renderRansomPager(", app_js)  # Ransomware Intelligence uses the shared pager
        html = (FRONTEND_DIR / "index.html").read_text(encoding="utf-8")
        self.assertIn("app-utils.js", html)
        self.assertTrue((FRONTEND_DIR / "app-utils.js").is_file())


if __name__ == "__main__":
    unittest.main(verbosity=2)
