"""Phase 2 security & authentication regression suite (SEC-01..SEC-11, BUG-01, BUG-02).

Uses isolated temporary databases/files and restores environment state cleanly.
"""
import os
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest import mock

BACKEND_DIR = Path(__file__).resolve().parent
FRONTEND_DIR = BACKEND_DIR.parent / "frontend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient  # noqa: E402
import auth_service  # noqa: E402
import deployment_config  # noqa: E402
import main as mantis_main  # noqa: E402
import ai_service  # noqa: E402
import tool_installer  # noqa: E402
import credential_stealer  # noqa: E402
import mantis_mcp_server  # noqa: E402
from ai_providers import adapters, cli_exec, registry  # noqa: E402


class Phase2SecurityTests(unittest.TestCase):
    def setUp(self):
        self._orig_mode = os.environ.get("MANTIS_MODE")
        self._orig_agent_token = os.environ.get("MANTIS_AGENT_TOKEN")
        self._orig_admin_pw = os.environ.get("MANTIS_ADMIN_PASSWORD")
        self._orig_users_db = auth_service.USERS_DB_PATH
        self._tmp = tempfile.TemporaryDirectory(prefix="mantis-sec-test-", ignore_cleanup_errors=True)
        self._tmp_path = Path(self._tmp.name)

        auth_service.USERS_DB_PATH = str(self._tmp_path / "users.db")
        auth_service.init_users_db(rotate_admin=False)
        self.admin_user = auth_service.create_user("sec_admin", "AdminPass123!", "admin")
        self.analyst1 = auth_service.create_user("sec_analyst1", "AnalystPass1!", "analyst")
        self.analyst2 = auth_service.create_user("sec_analyst2", "AnalystPass2!", "analyst")
        self.admin_token = auth_service.create_session_token(self.admin_user)
        self.analyst1_token = auth_service.create_session_token(self.analyst1)
        self.analyst2_token = auth_service.create_session_token(self.analyst2)
        self.client = TestClient(mantis_main.app)

    def tearDown(self):
        for env_key, orig_val in (
            ("MANTIS_MODE", self._orig_mode),
            ("MANTIS_AGENT_TOKEN", self._orig_agent_token),
            ("MANTIS_ADMIN_PASSWORD", self._orig_admin_pw),
        ):
            if orig_val is None:
                os.environ.pop(env_key, None)
            else:
                os.environ[env_key] = orig_val
        auth_service.USERS_DB_PATH = self._orig_users_db
        self._tmp.cleanup()

    def _hdr(self, token: str):
        return {"Authorization": f"Bearer {token}"}

    def test_sec01_deployment_mode_bypass_blocked(self):
        os.environ["MANTIS_MODE"] = "server"
        r = self.client.post("/api/config/deployment/mode", json={"mode": "foo"}, headers=self._hdr(self.analyst1_token))
        self.assertEqual(r.status_code, 403)
        self.assertTrue(deployment_config.is_server_mode())

        r = self.client.post("/api/config/deployment/mode", json={"mode": "foo"}, headers=self._hdr(self.admin_token))
        self.assertEqual(r.status_code, 400)
        self.assertTrue(deployment_config.is_server_mode())

        r = self.client.post("/api/config/deployment/mode", json={"mode": "workstation "}, headers=self._hdr(self.admin_token))
        self.assertEqual(r.status_code, 400)
        self.assertTrue(deployment_config.is_server_mode())

        with self.assertRaises(ValueError):
            deployment_config.set_deployment_mode("invalid_mode")

    def test_sec02_sec09_sec10_password_change_repeated_same_second_revocation_and_env_cleanup(self):
        os.environ["MANTIS_MODE"] = "server"
        with self.assertRaises(ValueError):
            auth_service.create_user("shortpw", "1234567", "analyst")

        # Seed a mock .env containing an obsolete plaintext MANTIS_ADMIN_PASSWORD
        env_file = self._tmp_path / ".env"
        env_file.write_text("MANTIS_MODE=server\nMANTIS_ADMIN_PASSWORD=OldPlaintext1!\nOTHER_KEY=keepme\n", encoding="utf-8")
        os.environ["MANTIS_ADMIN_PASSWORD"] = "OldPlaintext1!"

        token0 = auth_service.create_session_token(self.admin_user)
        self.assertIsNotNone(auth_service.verify_session_token(token0))

        with mock.patch.object(auth_service, "ENV_PATH", str(env_file)):
            # First password change in the same second
            r1 = self.client.post(
                "/api/auth/password",
                json={"current_password": "AdminPass123!", "new_password": "NewAdminPass1!"},
                headers=self._hdr(token0),
            )
            self.assertEqual(r1.status_code, 200, r1.text)
            token1 = r1.json()["token"]
            self.assertIsNone(auth_service.verify_session_token(token0))
            self.assertIsNotNone(auth_service.verify_session_token(token1))

            # Obsolete plaintext admin password must be removed from .env while preserving other vars
            env_after = env_file.read_text(encoding="utf-8")
            self.assertNotIn("MANTIS_ADMIN_PASSWORD=", env_after)
            self.assertIn("OTHER_KEY=keepme", env_after)
            self.assertNotIn("MANTIS_ADMIN_PASSWORD", os.environ)

            # Second back-to-back password change in the SAME second must also revoke token1!
            r2 = self.client.post(
                "/api/auth/password",
                json={"current_password": "NewAdminPass1!", "new_password": "NewAdminPass2!"},
                headers=self._hdr(token1),
            )
            self.assertEqual(r2.status_code, 200, r2.text)
            token2 = r2.json()["token"]
            self.assertIsNone(auth_service.verify_session_token(token1))
            self.assertIsNotNone(auth_service.verify_session_token(token2))

    def test_sec03_rbac_and_ownership(self):
        os.environ["MANTIS_MODE"] = "server"
        self.assertEqual(self.client.post("/api/meta/auto-update-now", headers=self._hdr(self.analyst1_token)).status_code, 403)
        self.assertEqual(self.client.delete("/api/staging/item?category=samples&filename=x", headers=self._hdr(self.analyst1_token)).status_code, 403)
        self.assertEqual(self.client.delete("/api/ai/reports/nonexistent.html", headers=self._hdr(self.analyst1_token)).status_code, 403)
        self.assertEqual(self.client.delete("/api/binary-lab/jobs/nonexistent", headers=self._hdr(self.analyst1_token)).status_code, 403)
        self.assertEqual(self.client.delete("/api/cti/sources/nonexistent", headers=self._hdr(self.analyst1_token)).status_code, 403)
        self.assertEqual(self.client.get("/api/binary-lab/tools/ida-browse", headers=self._hdr(self.admin_token)).status_code, 400)

        fake_sample = {"sha256": "a" * 64, "uploaded_by": "sec_analyst1"}
        with mock.patch.object(mantis_main.mwdb_mod, "get_sample", return_value=fake_sample), \
             mock.patch.object(mantis_main.mwdb_mod, "delete_sample", return_value=True):
            self.assertEqual(self.client.delete(f"/api/malware-db/sample/{'a'*64}", headers=self._hdr(self.analyst2_token)).status_code, 403)
            self.assertEqual(self.client.delete(f"/api/malware-db/sample/{'a'*64}", headers=self._hdr(self.analyst1_token)).status_code, 200)

    def test_sec04_ai_agent_isolation_and_aead_restriction(self):
        os.environ["MANTIS_MODE"] = "server"
        scope1, _ = mantis_main._ai_user_ctx(self.analyst1)
        run_id = "test_run_sec04"
        ai_service.AGENT_RUNS[run_id] = {
            "agent_run_id": run_id,
            "scope_id": scope1,
            "is_admin": False,
            "status": "stopped",
            "started_at": "2026-01-01T00:00:00+00:00",
            "started_monotonic": 0.0,
            "depth": 0,
            "lookups_used": 0,
            "steps": [],
            "root_artifact": {"type": "ip", "value": "1.2.3.4"},
            "limits": {"max_steps": 3, "max_depth": 2},
            "known_artifacts": [],
            "queued_candidates": [],
            "evidence": [],
        }
        try:
            self.assertEqual(self.client.get(f"/api/ai/agent/{run_id}", headers=self._hdr(self.analyst1_token)).status_code, 200)
            self.assertEqual(self.client.get(f"/api/ai/agent/{run_id}", headers=self._hdr(self.analyst2_token)).status_code, 403)
            self.assertEqual(self.client.post("/api/ai/agent/next", json={"agent_run_id": run_id}, headers=self._hdr(self.analyst2_token)).status_code, 403)
            self.assertEqual(self.client.post("/api/ai/agent/stop", json={"agent_run_id": run_id}, headers=self._hdr(self.analyst2_token)).status_code, 403)
            self.assertEqual(self.client.get("/api/ai/case/list", headers=self._hdr(self.analyst1_token)).status_code, 403)
            self.assertEqual(self.client.post("/api/ai/case/aead-run", json={}, headers=self._hdr(self.analyst1_token)).status_code, 403)
        finally:
            ai_service.AGENT_RUNS.pop(run_id, None)

    def test_sec05_ssrf_redirects_and_local_ollama(self):
        os.environ["MANTIS_MODE"] = "server"
        self.assertFalse(adapters._allow_redirects_for_caller(is_admin=False))
        self.assertTrue(adapters._allow_redirects_for_caller(is_admin=True))
        adapters.validate_endpoint_security("http://127.0.0.1:11434/api/chat", is_admin=True, is_server_mode=True)
        with self.assertRaises(adapters.AISecurityError):
            adapters.validate_endpoint_security("http://127.0.0.1:11434/api/chat", is_admin=False, is_server_mode=True)
        with self.assertRaises(adapters.AISecurityError):
            adapters._reject_disallowed_redirect(mock.Mock(status_code=302), allow_redirects=False)

        os.environ["MANTIS_MODE"] = "workstation"
        self.assertTrue(adapters._allow_redirects_for_caller(is_admin=False))
        adapters.validate_endpoint_security("http://127.0.0.1:11434/api/chat", is_admin=False, is_server_mode=False)

    def test_sec06_malware_db_xss_escaping(self):
        js = (FRONTEND_DIR / "malware-db.js").read_text(encoding="utf-8")
        self.assertIn("function esc(val)", js)
        for raw_expr in ("${s.original_filename}", "${s.threat_actor}", "${s.malware_family}", "${s.description || ''}", "${msg}"):
            self.assertNotIn(raw_expr, js)

    def test_sec07_ai_report_sandbox_headers(self):
        os.environ["MANTIS_MODE"] = "workstation"
        reports_dir = self._tmp_path / "reports"
        reports_dir.mkdir(parents=True, exist_ok=True)
        (reports_dir / "sample.html").write_text("<html><script>alert(1)</script></html>", encoding="utf-8")
        with mock.patch.object(mantis_main.ai_case_mod, "DATA_DIR", str(self._tmp_path)):
            r = self.client.get("/api/ai/reports/sample.html")
            self.assertEqual(r.status_code, 200)
            self.assertEqual(r.headers.get("x-content-type-options"), "nosniff")
            self.assertIn("sandbox;", r.headers.get("content-security-policy", ""))

    def test_sec08_tool_installer_zip_slip_and_ssrf(self):
        for bad_url in (
            "https://[::1]/ida.zip",
            "https://172.16.0.5/ida.zip",
            "https://metadata.google.internal/ida.zip",
            "http://example.com/ida.zip",
        ):
            with self.assertRaises(ValueError, msg=bad_url):
                tool_installer.validate_ida_url(bad_url)

        bad_zip = self._tmp_path / "evil.zip"
        with zipfile.ZipFile(bad_zip, "w") as zf:
            zf.writestr("../../escaped.txt", "pwned")
        with self.assertRaises(ValueError):
            tool_installer._extract_into("zip", bad_zip, self._tmp_path / "extract_dest")
        self.assertFalse((self._tmp_path / "escaped.txt").exists())

    def test_sec09_credential_stealer_default_masking(self):
        orig_db = credential_stealer.CS_DB_PATH
        try:
            credential_stealer.CS_DB_PATH = str(self._tmp_path / "cs.db")
            credential_stealer.ensure_db()
            conn = credential_stealer.connect_db()
            conn.execute(
                "INSERT INTO cs_credentials (domain, url, username, email, password_plain, password_hash, stealer_family, source_type, source_name, file_name, parser_name, first_seen, last_seen) "
                "VALUES ('example.com', 'https://example.com', 'alice', 'alice@example.com', 'SuperSecret99!', 'hash1', 'RedLine', 'local', 'src', 'p.txt', 'p', '2026-01-01', '2026-01-01')"
            )
            conn.commit()
            conn.close()

            res_masked = credential_stealer.search_credentials()
            self.assertEqual(len(res_masked["items"]), 1)
            self.assertNotIn("SuperSecret99!", res_masked["items"][0]["password_plain"])
            self.assertTrue(res_masked["items"][0]["password_masked"])
            self.assertNotIn("SuperSecret99!", credential_stealer.export_credentials_csv())
            self.assertEqual(credential_stealer.search_credentials(include_plaintext=True)["items"][0]["password_plain"], "SuperSecret99!")

            os.environ["MANTIS_MODE"] = "server"
            self.assertEqual(self.client.get("/api/credential-stealer/credentials?include_plaintext=true", headers=self._hdr(self.analyst1_token)).status_code, 403)
            r_adm = self.client.get("/api/credential-stealer/credentials?include_plaintext=true", headers=self._hdr(self.admin_token))
            self.assertEqual(r_adm.status_code, 200)
            self.assertEqual(r_adm.json()["items"][0]["password_plain"], "SuperSecret99!")
        finally:
            credential_stealer.CS_DB_PATH = orig_db

    def test_sec11_cli_exec_safety(self):
        self.assertNotIn(".ps1", cli_exec._WINDOWS_EXEC_EXTS)
        claude_spec = registry.get_provider_spec("claude_code", strict=True)
        _, stdin_data = cli_exec.build_cli_command(claude_spec, r"C:\tools\claude.cmd", "hello")
        self.assertEqual(stdin_data, "hello")

        copilot_spec = registry.get_provider_spec("copilot_cli", strict=True)
        with self.assertRaises(cli_exec.AIProviderError):
            cli_exec.build_cli_command(copilot_spec, r"C:\tools\gh.exe", "hello")

        opencode_spec = registry.get_provider_spec("opencode", strict=True)
        with mock.patch.object(cli_exec, "_is_windows", return_value=True):
            with self.assertRaises(cli_exec.AIProviderError):
                cli_exec.build_cli_command(opencode_spec, r"C:\tools\opencode.cmd", "hello")
            cmd2, stdin2 = cli_exec.build_cli_command(opencode_spec, r"C:\tools\opencode.exe", "hello")
            self.assertIsNone(stdin2)
            self.assertEqual(cmd2[-1], "hello")

    def test_bug01_bug02_hermes_agent_and_mcp(self):
        os.environ["MANTIS_MODE"] = "server"
        os.environ["MANTIS_AGENT_TOKEN"] = "test-hermes-secret-token-123"
        self.assertEqual(self.client.get("/api/agent/tools").status_code, 401)
        self.assertEqual(self.client.get("/api/agent/tools", headers={"Authorization": "Bearer wrong"}).status_code, 401)
        self.assertEqual(self.client.get("/api/agent/tools", headers={"Authorization": "Bearer test-hermes-secret-token-123"}).status_code, 200)

        init_resp = mantis_mcp_server._handle({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        caps = init_resp["result"]["capabilities"]
        self.assertIn("tools", caps)
        self.assertIn("prompts", caps)
        self.assertIn("resources", caps)


if __name__ == "__main__":
    unittest.main(verbosity=2)
