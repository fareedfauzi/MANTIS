"""End-to-end Playwright browser automation regression test for MANTIS AI & Binary Lab UI.

Validates the actual rendered MANTIS frontend against a live backend and a local
deterministic mock AI provider HTTP server (OpenAI + Ollama endpoints).

Run via:
  MANTIS_UI_TEST_URL=http://127.0.0.1:8791 python3 test_ai_provider_ui_playwright.py
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List

from playwright.sync_api import sync_playwright

BASE_URL = os.environ.get("MANTIS_UI_TEST_URL", "http://127.0.0.1:8791").rstrip("/")
CHROME_EXE = os.environ.get("MANTIS_CHROME_EXE", "/opt/chrome-for-testing/chrome")
SCREENSHOT_DIR = os.environ.get("MANTIS_UI_SCREENSHOT_DIR", "")


class MockProviderHandler(BaseHTTPRequestHandler):
    recorded: List[Dict[str, Any]] = []

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, code: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self.__class__.recorded.append({
            "method": "GET",
            "path": self.path,
            "auth": self.headers.get("Authorization", ""),
        })
        if self.path == "/v1/models":
            if self.headers.get("Authorization") not in (
                "Bearer sk-playwright-openai-key",
                "Bearer sk-bl-independent-key",
            ):
                return self._send(401, {"error": {"message": "Unauthorized mock key"}})
            return self._send(200, {
                "data": [
                    {"id": "gpt-4o-mock"},
                    {"id": "o3-mini-mock"},
                    {"id": "gpt-bl-mock"},
                ]
            })
        if self.path == "/api/tags":
            return self._send(200, {
                "models": [
                    {"name": "llama3.2-mock"},
                    {"name": "qwen2.5-coder-mock"},
                ]
            })
        return self._send(404, {"error": "not found"})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="replace") if length else "{}"
        try:
            body = json.loads(raw)
        except Exception:
            body = {}
        self.__class__.recorded.append({
            "method": "POST",
            "path": self.path,
            "auth": self.headers.get("Authorization", ""),
            "body": body,
        })
        if self.path == "/v1/chat/completions":
            if self.headers.get("Authorization") not in (
                "Bearer sk-playwright-openai-key",
                "Bearer sk-bl-independent-key",
            ):
                return self._send(401, {"error": {"message": "Invalid mock OpenAI API key"}})
            return self._send(200, {
                "id": "chatcmpl-playwright",
                "model": body.get("model", "gpt-4o-mock"),
                "choices": [{"message": {"role": "assistant", "content": "OK"}}],
            })
        if self.path == "/api/chat":
            return self._send(200, {
                "model": body.get("model", "llama3.2-mock"),
                "message": {"role": "assistant", "content": "OK"},
                "done": True,
            })
        return self._send(404, {"error": "not found"})


class TestMantisAIProviderUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        MockProviderHandler.recorded = []
        cls.mock_server = ThreadingHTTPServer(("127.0.0.1", 0), MockProviderHandler)
        cls.mock_port = cls.mock_server.server_address[1]
        cls.mock_thread = threading.Thread(target=cls.mock_server.serve_forever, daemon=True)
        cls.mock_thread.start()
        cls.mock_base = f"http://127.0.0.1:{cls.mock_port}"
        if SCREENSHOT_DIR:
            Path(SCREENSHOT_DIR).mkdir(parents=True, exist_ok=True)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.mock_server.shutdown()
        cls.mock_server.server_close()

    def _shot(self, page, name: str) -> None:
        if SCREENSHOT_DIR:
            page.screenshot(path=str(Path(SCREENSHOT_DIR) / f"{name}.png"), full_page=False)

    def _wait_ready(self, page) -> None:
        page.wait_for_function(
            "() => Boolean(window.MantisAIProviderUI && window.mantisAI && document.querySelector('.top-menu-settings'))",
            timeout=20000,
        )
        page.locator("#btn-settings").wait_for(state="visible", timeout=20000)
        page.wait_for_timeout(300)

    def _open_settings_section(self, page, section: str) -> None:
        self._wait_ready(page)
        # Hover the left nav rail so MANTIS expands it (.top-nav:hover)
        page.locator("#btn-settings").hover()
        page.wait_for_timeout(150)
        item = page.locator(f'[data-settings-section="{section}"]')
        if not item.is_visible():
            page.locator("#btn-settings").click()
            item.wait_for(state="visible", timeout=10000)
        item.click()

    def _open_ai_settings(self, page) -> None:
        self._open_settings_section(page, "ai")
        page.locator("#ai-provider").wait_for(state="visible", timeout=15000)

    def _open_binary_lab_settings(self, page) -> None:
        self._wait_ready(page)
        # Hover left rail and expand the parent top-nav dropdown holding binary-lab
        page.locator("#top-nav").hover(position={"x": 20, "y": 200})
        page.wait_for_timeout(150)
        bl_nav = page.locator('.nav-item[data-tab="binary-lab"]')
        if not bl_nav.is_visible():
            page.evaluate("""() => {
                const item = document.querySelector('.nav-item[data-tab="binary-lab"]');
                const wrap = item && item.closest('.top-menu, .top-menu-wrap');
                const trigger = wrap && wrap.querySelector('.top-menu-trigger');
                if (trigger) trigger.click();
            }""")
            bl_nav.wait_for(state="visible", timeout=10000)
        bl_nav.click()
        page.locator('[data-bl-view="settings"]').wait_for(state="visible", timeout=15000)
        page.locator('[data-bl-view="settings"]').click()
        page.locator("#bl-set-use-mantis-ai").wait_for(state="attached", timeout=15000)

    def test_full_ai_provider_and_binary_lab_ui_flow(self) -> None:
        console_errors: List[str] = []
        page_errors: List[str] = []

        with sync_playwright() as p:
            launch_kwargs: Dict[str, Any] = {
                "headless": True,
                "args": ["--disable-namespace-sandbox", "--disable-gpu"],
            }
            if Path(CHROME_EXE).exists():
                launch_kwargs["executable_path"] = CHROME_EXE

            browser = p.chromium.launch(**launch_kwargs)
            context = browser.new_context(viewport={"width": 1440, "height": 900})
            page = context.new_page()

            page.on("pageerror", lambda exc: page_errors.append(str(exc)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text)
                if msg.type == "error" and "fonts.googleapis" not in msg.text and "cdnjs.cloudflare" not in msg.text
                else None,
            )

            # 1. Seed legacy insecure localStorage keys BEFORE app loads, then load app
            page.goto(BASE_URL, wait_until="domcontentloaded", timeout=20000)
            self._wait_ready(page)
            page.evaluate("""() => {
                localStorage.setItem('mantis_ai_key', 'sk-legacy-should-be-purged');
                localStorage.setItem('mantis_ai_provider', 'openai');
                localStorage.setItem('mantis_ai_endpoint', 'https://evil.example/v1');
            }""")
            page.reload(wait_until="domcontentloaded", timeout=20000)
            self._wait_ready(page)

            # Verify legacy localStorage keys were purged on load
            purged = page.evaluate("""() => ({
                key: localStorage.getItem('mantis_ai_key'),
                provider: localStorage.getItem('mantis_ai_provider'),
                endpoint: localStorage.getItem('mantis_ai_endpoint'),
            })""")
            self.assertIsNone(purged["key"])
            self.assertIsNone(purged["provider"])
            self.assertIsNone(purged["endpoint"])

            # 2. Open Settings -> MANTIS AI and verify 4 categories & relevant fields
            self._open_ai_settings(page)
            pills = page.locator("#settings-ai-mount .ai-category-pill").all_inner_texts()
            self.assertEqual(
                [t.strip() for t in pills],
                ["API Key Based", "Local-Hosted LLM", "CLI Tools", "Account / OAuth"],
            )

            # In API Key Based (OpenAI default): endpoint, key, model, discover, models_url exist; CLI/OAuth do NOT
            self.assertEqual(page.locator("#ai-endpoint").count(), 1)
            self.assertEqual(page.locator("#ai-key").count(), 1)
            self.assertEqual(page.locator("#ai-btn-discover-models").count(), 1)
            self.assertEqual(page.locator("#ai-exe-path").count(), 0)
            self.assertEqual(page.locator("#ai-oauth-row").count(), 0)
            models_link = page.locator("#settings-ai-mount .ai-model-list-hint a").get_attribute("href")
            self.assertIn("openai.com", models_link or "")

            # 3. Configure OpenAI against mock server: Discover Models -> Test (no save!) -> Save -> Reload
            openai_ep = f"{self.mock_base}/v1/chat/completions"
            page.fill("#ai-endpoint", openai_ep)
            page.fill("#ai-key", "sk-playwright-openai-key")

            # Live model discovery
            page.click("#ai-btn-discover-models")
            page.locator("#ai-discovered-select").wait_for(state="visible", timeout=10000)
            discovered_opts = page.locator("#ai-discovered-select option").all_inner_texts()
            self.assertIn("gpt-4o-mock", discovered_opts)
            self.assertIn("o3-mini-mock", discovered_opts)
            page.select_option("#ai-discovered-select", "gpt-4o-mock")
            self.assertEqual(page.input_value("#ai-model"), "gpt-4o-mock")

            # Test Connection MUST NOT silently save settings
            page.click("#ai-btn-test")
            page.locator("#ai-action-status.success").wait_for(state="visible", timeout=10000)
            status_txt = page.locator("#ai-action-status").inner_text()
            self.assertIn("Connection verified", status_txt)
            self.assertIn("not modified", status_txt.lower())

            server_before_save = page.evaluate("async () => (await fetch('/api/ai/settings')).json()")
            self.assertFalse(server_before_save.get("api_key_set"))
            self.assertNotEqual(server_before_save.get("model"), "gpt-4o-mock")

            # Now click Save Settings
            page.click("#ai-btn-save")
            page.locator("#ai-action-status.success").wait_for(state="visible", timeout=10000)
            self.assertIn("Settings saved", page.locator("#ai-action-status").inner_text())
            self.assertEqual(page.locator("#ai-btn-clear-key").count(), 1)

            # Verify zero localStorage leak after Save
            self.assertIsNone(page.evaluate("() => localStorage.getItem('mantis_ai_key')"))

            # Test saved connection to persist verified inference status
            page.click("#ai-btn-test")
            page.locator('#settings-ai-mount [data-status="verified"]').wait_for(state="visible", timeout=10000)
            self._shot(page, "01_mantis_ai_openai_verified")

            # Reload page and verify saved OpenAI config + verification chip persisted
            page.reload(wait_until="domcontentloaded", timeout=20000)
            self._open_ai_settings(page)
            self.assertEqual(page.input_value("#ai-provider"), "openai")
            self.assertEqual(page.input_value("#ai-endpoint"), openai_ep)
            self.assertEqual(page.input_value("#ai-model"), "gpt-4o-mock")
            self.assertEqual(page.input_value("#ai-key"), "********")
            self.assertEqual(page.locator("#ai-btn-clear-key").count(), 1)
            self.assertEqual(page.locator('#settings-ai-mount [data-status="verified"]').count(), 1)

            # 4. Switch to Local-Hosted LLM -> Ollama: verify isolation (no OpenAI key/endpoint bleed)
            page.locator('#settings-ai-mount .ai-category-pill[data-category="local"]').click()
            self.assertEqual(page.input_value("#ai-provider"), "ollama")
            self.assertNotEqual(page.input_value("#ai-endpoint"), openai_ep)
            self.assertEqual(page.input_value("#ai-key"), "")
            self.assertEqual(page.locator("#ai-btn-clear-key").count(), 0)
            ollama_link = page.locator("#settings-ai-mount .ai-model-list-hint a").get_attribute("href")
            self.assertIn("ollama.com", ollama_link or "")

            ollama_ep = f"{self.mock_base}/api/chat"
            page.fill("#ai-endpoint", ollama_ep)
            page.click("#ai-btn-discover-models")
            page.locator("#ai-discovered-select").wait_for(state="visible", timeout=10000)
            page.select_option("#ai-discovered-select", "llama3.2-mock")
            page.click("#ai-btn-save")
            page.locator("#ai-action-status.success").wait_for(state="visible", timeout=10000)

            # Switch back to API Key Based -> OpenAI: saved OpenAI config MUST restore independently
            page.locator('#settings-ai-mount .ai-category-pill[data-category="api_key"]').click()
            self.assertEqual(page.input_value("#ai-provider"), "openai")
            self.assertEqual(page.input_value("#ai-endpoint"), openai_ep)
            self.assertEqual(page.input_value("#ai-model"), "gpt-4o-mock")
            self.assertEqual(page.input_value("#ai-key"), "********")

            # Switch back to Local -> Ollama
            page.locator('#settings-ai-mount .ai-category-pill[data-category="local"]').click()
            self.assertEqual(page.input_value("#ai-model"), "llama3.2-mock")

            # 5. Draft preservation across Settings tabs + saving TI API keys must NOT save MANTIS AI
            page.fill("#ai-model", "unsaved-draft-model")
            self._open_settings_section(page, "api")
            save_ti_btn = page.locator("#btn-save-keys")
            if save_ti_btn.count() and save_ti_btn.is_visible():
                save_ti_btn.click()
                page.wait_for_timeout(300)
            self._open_ai_settings(page)
            self.assertEqual(page.input_value("#ai-model"), "unsaved-draft-model")
            server_after_ti_save = page.evaluate("async () => (await fetch('/api/ai/settings')).json()")
            self.assertEqual(server_after_ti_save.get("provider"), "ollama")
            self.assertEqual(server_after_ti_save.get("model"), "llama3.2-mock")

            # 6. Clear Key on OpenAI clears ONLY OpenAI (two-step inline confirmation)
            page.locator('#settings-ai-mount .ai-category-pill[data-category="api_key"]').click()
            page.click("#ai-btn-clear-key")
            page.locator("#ai-btn-clear-key-confirm").wait_for(state="visible", timeout=5000)
            page.click("#ai-btn-clear-key-confirm")
            page.locator("#ai-action-status.success").wait_for(state="visible", timeout=10000)
            self.assertEqual(page.locator("#ai-btn-clear-key").count(), 0)
            self.assertEqual(page.input_value("#ai-key"), "")
            server_after_clear = page.evaluate("async () => (await fetch('/api/ai/settings')).json()")
            self.assertEqual(server_after_clear.get("provider"), "ollama")
            self.assertEqual(server_after_clear.get("model"), "llama3.2-mock")

            # 7. CLI Tools category: only CLI fields, accurate executable detection
            page.locator('#settings-ai-mount .ai-category-pill[data-category="cli"]').click()
            self.assertEqual(page.locator("#ai-endpoint").count(), 0)
            self.assertEqual(page.locator("#ai-key").count(), 0)
            self.assertEqual(page.locator("#ai-oauth-row").count(), 0)
            self.assertEqual(page.locator("#ai-exe-path").count(), 1)

            # Antigravity CLI (/workspace/.local/bin/agy) should detect as valid on this VM
            page.select_option("#ai-provider", "antigravity")
            exe_badge = page.locator("#ai-exe-status")
            if Path("/workspace/.local/bin/agy").exists():
                self.assertEqual(exe_badge.get_attribute("data-exe-valid"), "true")
            self._shot(page, "02_mantis_ai_cli_antigravity")

            # Entering a nonexistent path MUST flip badge to invalid (no false green badge!)
            page.fill("#ai-exe-path", "/nonexistent/fake-cli-binary")
            page.wait_for_function(
                """() => {
                    const el = document.querySelector('#ai-exe-status');
                    return el && el.getAttribute('data-exe-valid') === 'false';
                }""",
                timeout=6000,
            )
            self.assertEqual(page.locator("#ai-exe-status").get_attribute("data-exe-valid"), "false")

            # Copilot CLI must NOT falsely detect bare `gh` without `gh-copilot`
            page.select_option("#ai-provider", "copilot_cli")
            self.assertEqual(page.locator("#ai-exe-status").get_attribute("data-exe-valid"), "false")

            # 8. Account / OAuth category: separated from CLI, shows Connect/Disconnect + unavailable providers
            page.locator('#settings-ai-mount .ai-category-pill[data-category="account"]').click()
            self.assertEqual(page.input_value("#ai-provider"), "chatgpt_oauth")
            self.assertEqual(page.locator("#ai-endpoint").count(), 0)
            self.assertEqual(page.locator("#ai-key").count(), 0)
            self.assertEqual(page.locator("#ai-exe-path").count(), 0)
            self.assertEqual(page.locator("#ai-oauth-row").count(), 1)
            self.assertEqual(page.locator("#ai-oauth-badge").get_attribute("data-connected"), "false")
            self.assertTrue(page.locator("#ai-btn-oauth-disconnect").is_disabled())
            page.locator("#ai-account-unavailable summary").click()
            unavail_txt = page.locator("#ai-account-unavailable").inner_text()
            self.assertIn("Claude", unavail_txt)
            self.assertIn("Qwen", unavail_txt)
            self.assertIn("MiniMax", unavail_txt)
            self.assertIn("Grok", unavail_txt)
            self._shot(page, "03_mantis_ai_account_oauth")

            # 9. Binary Analysis Lab: Inheritance & Independent Profile Isolation
            self._open_binary_lab_settings(page)
            page.click('[data-bl-ai-change="bl-set"]')  # the form is closed while the MANTIS AI settings are used
            page.locator("#bl-set-use-mantis-ai").scroll_into_view_if_needed()
            self.assertTrue(page.locator("#bl-set-use-mantis-ai").is_checked())
            banner_txt = page.locator("#bl-set-mantis-banner").inner_text()
            self.assertIn("Inheriting MANTIS AI Profile", banner_txt)
            self.assertIn("Ollama", banner_txt)
            self.assertIn("llama3.2-mock", banner_txt)
            self.assertFalse(page.locator("#bl-set-independent-panel").is_visible())
            self._shot(page, "04_binary_lab_inherited")

            # Toggle OFF Use MANTIS AI Settings -> independent unified 4-category UI appears
            page.locator("#bl-set-use-mantis-ai").locator("xpath=..").click()
            page.locator("#bl-set-independent-panel").wait_for(state="visible", timeout=5000)
            bl_pills = page.locator("#bl-set-independent-panel .ai-category-pill").all_inner_texts()
            self.assertEqual(
                [t.strip() for t in bl_pills],
                ["API Key Based", "Local-Hosted LLM", "CLI Tools", "Account / OAuth"],
            )

            # Configure independent OpenAI in Binary Lab with a distinct key & model
            page.locator('#bl-set-independent-panel .ai-category-pill[data-category="api_key"]').click()
            page.select_option("#bl-set-provider", "openai")
            page.fill("#bl-set-endpoint", openai_ep)
            page.fill("#bl-set-key", "sk-bl-independent-key")
            page.fill("#bl-set-model", "gpt-bl-mock")

            # Test Binary Lab connection (must succeed without saving)
            page.click("#bl-set-btn-test")
            page.locator("#bl-set-action-status.success").wait_for(state="visible", timeout=10000)
            self.assertIn("Connection verified", page.locator("#bl-set-action-status").inner_text())

            # Save independent Binary Lab Engine Settings via form submit
            page.locator('#bl-settings button[type="submit"]').click()
            page.wait_for_function(
                """async () => {
                    const r = await fetch('/api/binary-lab/settings');
                    const d = await r.json();
                    return d && d.use_mantis_ai === false && d.model === 'gpt-bl-mock';
                }""",
                timeout=10000,
            )
            page.locator("#bl-set-independent-panel").scroll_into_view_if_needed()
            self._shot(page, "05_binary_lab_independent")

            # Reload and verify BOTH profiles persisted independently!
            page.reload(wait_until="domcontentloaded", timeout=20000)
            self._open_binary_lab_settings(page)
            self.assertFalse(page.locator("#bl-set-use-mantis-ai").is_checked())
            self.assertEqual(page.input_value("#bl-set-provider"), "openai")
            self.assertEqual(page.input_value("#bl-set-model"), "gpt-bl-mock")
            self.assertEqual(page.input_value("#bl-set-key"), "********")

            # Check Binary Lab New Analysis panel also mounts unified AI controller cleanly
            page.locator('[data-bl-view="new"]').click()
            page.locator("#bl-run-use-mantis-ai").wait_for(state="attached", timeout=10000)
            self.assertFalse(page.locator("#bl-run-use-mantis-ai").is_checked())
            self.assertEqual(page.input_value("#bl-run-provider"), "openai")
            self.assertEqual(page.input_value("#bl-run-model"), "gpt-bl-mock")

            # Confirm MANTIS AI profile was NEVER modified by Binary Lab saves
            self._open_ai_settings(page)
            self.assertEqual(page.input_value("#ai-provider"), "ollama")
            self.assertEqual(page.input_value("#ai-model"), "llama3.2-mock")

            browser.close()

        self.assertEqual(page_errors, [], f"Uncaught page errors: {page_errors}")
        self.assertEqual(console_errors, [], f"Console errors: {console_errors}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
