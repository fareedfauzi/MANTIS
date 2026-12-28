"""Phase 7 — Final integration and release-readiness smoke tests."""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

BACKEND_DIR = Path(__file__).resolve().parent
ROOT_DIR = BACKEND_DIR.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from fastapi.testclient import TestClient

import auth_service
import credential_stealer
import deployment_config
import main
import mantis_agent_cli
import mantis_mcp_server
import tool_installer
from ai_providers import adapters


class Phase7IntegrationTests(unittest.TestCase):
    def test_01_workstation_lifespan_startup_core_routes_and_offline_assets(self):
        with patch.object(deployment_config, "is_server_mode", return_value=False), \
             patch.object(main, "start_background_update_loops") as mock_start, \
             patch.object(main, "stop_background_update_loops") as mock_stop:
            with TestClient(main.app) as client:
                mock_start.assert_called_once()
                # Frontend shell & offline vendor assets
                r_index = client.get("/")
                self.assertEqual(r_index.status_code, 200)
                self.assertIn("MANTIS", r_index.text)

                for asset in ("/app-utils.js", "/vendor/mermaid.min.js", "/vendor/marked.min.js", "/mermaid-draw.js", "/markdown-draw.js", "/mapchart-draw.js"):
                    r_asset = client.get(asset)
                    self.assertEqual(r_asset.status_code, 200, f"Offline asset failed: {asset}")
                    self.assertGreater(len(r_asset.content), 100)

                # Core domain routes across all subsystems
                core_gets = [
                    "/api/auth/me",
                    "/api/ai/settings",
                    "/api/yara/repos",
                    "/api/binary-lab/settings",
                    "/api/binary-lab/jobs",
                    "/api/similarity/dashboard",
                    "/api/credential-stealer/credentials",
                    "/api/malware-db/samples",
                    "/api/infra-hunts",
                    "/api/tg/auth/status",
                ]
                for path in core_gets:
                    resp = client.get(path)
                    self.assertIn(resp.status_code, (200, 204), f"Workstation route {path} returned {resp.status_code}: {resp.text[:200]}")

                r_xmon = client.post("/api/x-monitor/dashboard", json={})
                self.assertEqual(r_xmon.status_code, 200, f"X Monitor dashboard failed: {r_xmon.text[:200]}")

                with patch.object(main.daily_briefing, "ensure", return_value=False):  # no real collection
                    r_ti = client.post("/api/todays-intelligence", json={"range": "24h"})
                self.assertEqual(r_ti.status_code, 200, f"Today's Intelligence failed: {r_ti.text[:200]}")

                # Inline Sigma conversion endpoint smoke test
                sample_sigma = (
                    "title: Phase7 Test Rule\n"
                    "id: 11111111-2222-3333-4444-555555555555\n"
                    "logsource:\n  category: process_creation\n  product: windows\n"
                    "detection:\n  selection:\n    Image|endswith: '\\cmd.exe'\n  condition: selection\n"
                )
                r_sigma = client.post("/api/sigma/convert", json={"content": sample_sigma, "target": "splunk"})
                self.assertEqual(r_sigma.status_code, 200, f"Sigma convert failed: {r_sigma.text[:200]}")
            mock_stop.assert_called_once()

    def test_02_team_server_auth_rbac_and_hermes_agent_integration(self):
        with patch.object(deployment_config, "is_server_mode", return_value=True), \
             patch.dict(os.environ, {"MANTIS_AGENT_TOKEN": "phase7-test-agent-token", "MANTIS_AGENT_ENABLED": "1"}):
            client = TestClient(main.app)

            # Unauthenticated user requests are rejected in Team Server mode
            for protected in ("/api/ai/settings", "/api/binary-lab/jobs", "/api/malware-db/samples", "/api/credential-stealer/credentials"):
                self.assertEqual(client.get(protected).status_code, 401, f"Expected 401 for {protected}")

            # Non-admin user blocked from admin-only credential migration
            analyst_user = {"id": "u-analyst", "username": "analyst", "role": "analyst", "is_admin": False}
            with patch.object(auth_service, "verify_session_token", return_value=analyst_user):
                r_forbid = client.post(
                    "/api/credential-stealer/credentials/migrate-encryption",
                    headers={"Authorization": "Bearer fake-analyst-token"},
                )
                self.assertEqual(r_forbid.status_code, 403)

            # Hermes Agent API works via X-MANTIS-Agent-Token without bypassing user auth
            r_agent_unauth = client.get("/api/agent/tools")
            self.assertEqual(r_agent_unauth.status_code, 401)
            r_agent_ok = client.get("/api/agent/tools", headers={"X-MANTIS-Agent-Token": "phase7-test-agent-token"})
            self.assertEqual(r_agent_ok.status_code, 200)
            body = r_agent_ok.json()
            self.assertIn("tools", body)
            self.assertGreater(len(body["tools"]), 0)

        # CLI & MCP modules expose expected entry points cleanly
        self.assertTrue(callable(getattr(mantis_agent_cli, "main", None)))
        self.assertTrue(hasattr(mantis_mcp_server, "main") or hasattr(mantis_mcp_server, "run_stdio_server"))

    def test_03_dns_rebinding_pinned_ip_protection_adapters_and_tool_installer(self):
        # 1. adapters.validate_endpoint_security returns validated public IP and blocks private/loopback
        with patch.object(deployment_config, "is_server_mode", return_value=True):
            with patch.object(adapters.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
                pinned = adapters.validate_endpoint_security("https://api.example.com/v1/chat/completions", is_admin=False)
                self.assertEqual(pinned, "93.184.216.34")

            with patch.object(adapters.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("169.254.169.254", 443))]):
                with self.assertRaises(adapters.AISecurityError):
                    adapters.validate_endpoint_security("https://rebind.attacker.example/v1/chat/completions", is_admin=False)

            # 2. _safe_http_request connects to pinned IP, preserves Host header, and mounts SNI adapter
            fake_resp = MagicMock()
            fake_resp.status_code = 200
            captured = {}

            def _fake_sess_request(self_sess, method, target_url, headers=None, **kwargs):
                captured["method"] = method
                captured["target_url"] = target_url
                captured["headers"] = dict(headers or {})
                captured["allow_redirects"] = kwargs.get("allow_redirects")
                adapter = self_sess.get_adapter("https://")
                captured["sni_host"] = getattr(adapter, "_server_hostname", None)
                return fake_resp

            with patch.object(adapters.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]), \
                 patch.object(adapters.requests.Session, "request", _fake_sess_request):
                resp = adapters._safe_http_request(
                    "POST",
                    "https://api.example.com/v1/chat/completions",
                    is_admin=False,
                    headers={"Authorization": "Bearer test"},
                )
                self.assertIs(resp, fake_resp)
                self.assertTrue(captured["target_url"].startswith("https://93.184.216.34/"))
                self.assertEqual(captured["headers"].get("Host"), "api.example.com")
                self.assertEqual(captured["sni_host"], "api.example.com")
                self.assertFalse(captured["allow_redirects"])

        # 3. tool_installer pins validated public IP and rejects private redirect targets
        with patch.object(tool_installer.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("93.184.216.34", 443))]):
            url, pinned_ip, host = tool_installer._resolve_validated_ida_target("https://downloads.example.com/ida.zip")
            self.assertEqual(pinned_ip, "93.184.216.34")
            self.assertEqual(host, "downloads.example.com")

        with patch.object(tool_installer.socket, "getaddrinfo", return_value=[(2, 1, 6, "", ("127.0.0.1", 443))]):
            with self.assertRaises(ValueError):
                tool_installer.validate_ida_url("https://rebind.example.com/ida.zip")

    def test_04_credential_encryption_backup_restore_and_secret_rotation(self):
        orig_db = credential_stealer.CS_DB_PATH
        orig_key = credential_stealer.CS_KEY_PATH
        with tempfile.TemporaryDirectory(prefix="mantis-p7-src-", ignore_cleanup_errors=True) as src_dir, \
             tempfile.TemporaryDirectory(prefix="mantis-p7-dst-", ignore_cleanup_errors=True) as dst_dir:
            try:
                src_db = str(Path(src_dir) / "cs.db")
                src_key = str(Path(src_dir) / "credential_stealer.key")
                credential_stealer.CS_DB_PATH = src_db
                credential_stealer.CS_KEY_PATH = src_key
                with patch.dict(os.environ, {"MANTIS_CS_DATA_KEY": ""}):
                    credential_stealer.init_db()
                    enc_val = credential_stealer._encrypt_password_for_storage("BackupRestorePass!99")
                    self.assertTrue(enc_val.startswith("enc:v2:"))
                    self.assertTrue(os.path.isfile(src_key))

                    conn = credential_stealer.connect_db()
                    conn.execute(
                        "INSERT INTO cs_credentials (domain, url, username, email, password_plain, password_hash, stealer_family, source_type, source_name, file_name, parser_name, first_seen, last_seen) "
                        "VALUES ('backup.example', 'https://backup.example', 'u1', 'u1@backup.example', ?, 'h1', 'Lumma', 'local', 's', 'f', 'p', '2026-01-01', '2026-01-01')",
                        (enc_val,),
                    )
                    conn.commit()
                    conn.close()

                    # Simulate backup/restore to a brand-new host directory + MANTIS_SECRET_KEY rotation
                    dst_db = str(Path(dst_dir) / "cs.db")
                    dst_key = str(Path(dst_dir) / "credential_stealer.key")
                    shutil.copy2(src_db, dst_db)
                    shutil.copy2(src_key, dst_key)
                    credential_stealer.CS_DB_PATH = dst_db
                    credential_stealer.CS_KEY_PATH = dst_key

                    with patch.object(auth_service, "SECRET_KEY", "completely-rotated-new-host-secret"):
                        rows = credential_stealer.search_credentials(include_plaintext=True)["items"]
                        self.assertEqual(len(rows), 1)
                        self.assertEqual(rows[0]["password_plain"], "BackupRestorePass!99")
            finally:
                credential_stealer.CS_DB_PATH = orig_db
                credential_stealer.CS_KEY_PATH = orig_key


if __name__ == "__main__":
    unittest.main(verbosity=2)
