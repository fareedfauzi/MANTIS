"""Regression tests for the four AI provider categories (api_key, local, cli, account)
and single-source-of-truth registry invariants.
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ai_providers as ap  # noqa: E402
import ai_service as ai  # noqa: E402

CATEGORIES = {"api_key", "local", "cli", "account"}


class ProviderCategoryTests(unittest.TestCase):
    def test_category_assignments(self):
        self.assertEqual(ai.provider_category("chatgpt_oauth"), "account")
        self.assertEqual(ai.provider_category("chatgpt_desktop"), "account")
        for pid in ("claude_code", "codex_cli", "antigravity", "copilot_cli", "opencode"):
            self.assertEqual(ai.provider_category(pid), "cli", pid)
        for pid in ("ollama", "lmstudio", "litellm"):
            self.assertEqual(ai.provider_category(pid), "local", pid)
        for pid in ("openai", "anthropic", "gemini", "deepseek", "openrouter", "groq", "together", "mistral", "xai", "azure_openai", "openai_compatible"):
            self.assertEqual(ai.provider_category(pid), "api_key", pid)

    def test_oauth_is_strictly_separated_from_cli(self):
        # Direct OAuth (chatgpt_oauth) must NOT be treated as CLI execution;
        # Codex CLI (codex_cli) is the distinct CLI tool in the cli category.
        oauth_spec = ap.get_provider_spec("chatgpt_oauth")
        codex_spec = ap.get_provider_spec("codex_cli")
        self.assertEqual(oauth_spec.category, "account")
        self.assertEqual(oauth_spec.auth_method, ap.AUTH_OAUTH_PKCE)
        self.assertEqual(oauth_spec.transport, "chatgpt_oauth")
        self.assertFalse(oauth_spec.requires_executable)

        self.assertEqual(codex_spec.category, "cli")
        self.assertEqual(codex_spec.auth_method, ap.AUTH_CLI_SESSION)
        self.assertEqual(codex_spec.transport, "cli_subprocess")
        self.assertTrue(codex_spec.requires_executable)

    def test_settings_payload_uses_four_categories(self):
        payload = ai.get_settings()
        providers = payload["providers"]
        self.assertEqual(len(providers), 20)
        for entry in providers:
            self.assertIn(entry["category"], CATEGORIES, entry["id"])
            self.assertEqual(entry["category"], ai.provider_category(entry["id"]))
        self.assertEqual({p["category"] for p in providers}, CATEGORIES)
        self.assertEqual([c["id"] for c in payload["categories"]], ["api_key", "local", "cli", "account"])

    def test_api_key_tab_defaults_to_a_provider_with_models_link(self):
        first = next(p for p in ai.get_settings()["providers"] if p["category"] == "api_key")
        self.assertEqual(first["id"], "openai")
        self.assertTrue(first["models_url"])

    def test_all_named_providers_have_official_models_links(self):
        for entry in ai.get_settings()["providers"]:
            if entry["id"] != "openai_compatible":
                self.assertTrue(entry["models_url"].startswith("https://"), entry["id"])

    def test_no_unsupported_account_oauth_providers(self):
        account_ids = {p["id"] for p in ai.get_settings()["providers"] if p["category"] == "account"}
        self.assertEqual(account_ids, {"chatgpt_oauth"})

    def test_unconfigured_defaults_are_blank(self):
        self.assertEqual(ai.DEFAULT_SETTINGS["provider"], "openai")
        self.assertEqual(ai.DEFAULT_SETTINGS["endpoint"], "")
        self.assertEqual(ai.DEFAULT_SETTINGS["model"], "")
        self.assertEqual(ai.DEFAULT_SETTINGS["api_key"], "")

    def test_frontend_uses_unified_provider_component_and_no_localstorage_ai_keys(self):
        with open(os.path.join(HERE, "..", "frontend", "ai-provider-ui.js"), encoding="utf-8") as fh:
            ui_src = fh.read()
        for cat in CATEGORIES:
            self.assertIn(f"id: '{cat}'", ui_src)
        self.assertIsNone(re.search(r"\b(localStorage|sessionStorage)\s*\.\s*(get|set|remove)Item", ui_src))

        with open(os.path.join(HERE, "..", "frontend", "ai.js"), encoding="utf-8") as fh:
            ai_js = fh.read()
        self.assertIn("MantisAIProviderUI.createController", ai_js)
        self.assertNotIn("localStorage.setItem('mantis_ai_key'", ai_js)
        self.assertNotIn("localStorage.getItem('mantis_ai_key'", ai_js)

        with open(os.path.join(HERE, "..", "frontend", "binary-lab.js"), encoding="utf-8") as fh:
            bl_js = fh.read()
        self.assertIn("MantisAIProviderUI.createController", bl_js)
        self.assertNotIn("GPT-5.1 / GPT-4o", bl_js)
        self.assertNotIn("cli_sso", bl_js)

    def test_account_oauth_lists_unavailable_providers_with_reasons(self):
        payload = ai.get_settings()
        ids = {item["id"] for item in payload["account_unavailable"]}
        self.assertEqual(ids, {"anthropic_oauth", "qwen_oauth", "minimax_oauth", "xai_oauth"})
        for item in payload["account_unavailable"]:
            self.assertTrue(item["reason"] and item["alternative"], item["id"])


if __name__ == "__main__":
    unittest.main()
