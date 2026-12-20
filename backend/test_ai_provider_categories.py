"""Regression tests for the four AI provider categories (api_key, local, cli, account).

Run from backend/: python3 -m pytest test_ai_provider_categories.py  (or python3 test_ai_provider_categories.py)
"""
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import ai_service as ai  # noqa: E402

CATEGORIES = {"api_key", "local", "cli", "account"}


class ProviderCategoryTests(unittest.TestCase):
    def test_category_assignments(self):
        self.assertEqual(ai.provider_category("chatgpt_desktop"), "account")
        for pid in ("antigravity", "claude_desktop", "copilot", "opencode"):
            self.assertEqual(ai.provider_category(pid), "cli", pid)
        for pid in ("ollama", "lmstudio", "litellm"):
            self.assertEqual(ai.provider_category(pid), "local", pid)
        for pid in ("openai", "anthropic", "gemini", "openai_compatible"):
            self.assertEqual(ai.provider_category(pid), "api_key", pid)

    def test_settings_payload_uses_four_categories(self):
        providers = ai.get_settings()["providers"]
        self.assertTrue(providers)
        for entry in providers:
            self.assertIn(entry["category"], CATEGORIES, entry["id"])
            self.assertEqual(entry["category"], ai.provider_category(entry["id"]))
        self.assertEqual({p["category"] for p in providers}, CATEGORIES)

    def test_api_key_tab_defaults_to_a_provider_with_models_link(self):
        # The frontend selects the first provider of the active tab; it must
        # have a models-list link so the link is visible by default.
        first = next(p for p in ai.get_settings()["providers"] if p["category"] == "api_key")
        self.assertEqual(first["id"], "openai")
        self.assertTrue(first["models_url"])

    def test_cli_and_account_providers_have_models_links(self):
        for entry in ai.get_settings()["providers"]:
            if entry["category"] in {"cli", "account"}:
                self.assertTrue(entry["models_url"], entry["id"])

    def test_no_unsupported_account_oauth_providers(self):
        # Anthropic consumer OAuth, Qwen, MiniMax and xAI have no permitted
        # direct account-OAuth integration; they must not appear as account providers.
        account_ids = {p["id"] for p in ai.get_settings()["providers"] if p["category"] == "account"}
        self.assertEqual(account_ids, {"chatgpt_desktop"})

    def test_unconfigured_default_opens_api_key_tab_with_models_link(self):
        # Unconfigured installs must open on a provider with a models-list link
        # (the Custom OpenAI-compatible entry has none).
        self.assertEqual(ai.DEFAULT_SETTINGS["provider"], "openai")
        self.assertEqual(ai.provider_category(ai.DEFAULT_SETTINGS["provider"]), "api_key")
        self.assertTrue(ai.AI_PROVIDER_PRESETS["openai"].get("models_url"))

    def test_default_endpoint_and_key_are_blank(self):
        self.assertEqual(ai.DEFAULT_SETTINGS["endpoint"], "")
        self.assertEqual(ai.DEFAULT_SETTINGS["api_key"], "")

    def test_frontend_pills_match_backend_categories(self):
        with open(os.path.join(HERE, "..", "frontend", "ai.js"), encoding="utf-8") as fh:
            pills = set(re.findall(r'data-category="([a-z_]+)"', fh.read()))
        self.assertEqual(pills, CATEGORIES)
        with open(os.path.join(HERE, "..", "frontend", "binary-lab.js"), encoding="utf-8") as fh:
            bl = fh.read()
        self.assertNotIn("cli_sso", bl)
        self.assertIn("{ id: 'account', label: 'Account / OAuth'", bl)


    def test_account_oauth_lists_unavailable_providers_with_reasons(self):
        payload = ai.get_settings()
        ids = {item["id"] for item in payload["account_unavailable"]}
        self.assertEqual(ids, {"minimax", "xai_oauth", "qwen_oauth", "anthropic_oauth"})
        for item in payload["account_unavailable"]:
            self.assertTrue(item["reason"] and item["alternative"], item["id"])
        # Only ChatGPT / Codex is a direct Account / OAuth connection.
        self.assertEqual(
            {pid for pid in ai.AI_PROVIDER_PRESETS if ai.provider_category(pid) == "account"},
            {"chatgpt_desktop"},
        )
        self.assertEqual(ai.AI_PROVIDER_PRESETS["chatgpt_desktop"]["label"], "ChatGPT / Codex (Sign-in)")


    def test_chatgpt_desktop_is_in_cli_and_account_tabs(self):
        self.assertEqual(ai.provider_categories("chatgpt_desktop"), ["account", "cli"])
        self.assertEqual(ai.provider_categories("antigravity"), ["cli"])
        payload = ai.get_settings()
        row = next(p for p in payload["providers"] if p["id"] == "chatgpt_desktop")
        self.assertEqual(row["category"], "account")
        self.assertEqual(row["categories"], ["account", "cli"])


if __name__ == "__main__":
    unittest.main()
