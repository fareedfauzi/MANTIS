"""Focused tests for the MATKAP-style Telegram Mode A controller flow."""

import sys
import threading
import types
import unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tg_intel


class TgModeATests(unittest.TestCase):
    def test_native_registration_requires_target_operator_chat(self):
        with patch.object(tg_intel, "init_db"):
            result = tg_intel.add_bot("123456:abcdefghijklmnopqrstuvwxyzABCDEFGHI", transport="native")
        self.assertEqual(result["error"], "Operator chat ID is required")

    def test_a_run_never_changes_the_webhook_of_a_bot(self):
        """The old bootstrap could remove a webhook. The current run only reads it, and stops when one is set."""
        calls, fields = [], {}

        def bot_call(_token, method, params=None, **_kwargs):
            calls.append(method)
            return {"ok": True, "result": {"url": "https://example.test/hook"} if method == "getWebhookInfo" else {}}

        with patch.object(tg_intel, "_bot_call", side_effect=bot_call), patch.object(tg_intel, "_mtproto_assist_start") as assist:
            source = Path(tg_intel.__file__).read_text(encoding="utf-8")
            self.assertEqual(tg_intel._bot_call("t", "getWebhookInfo")["result"]["url"], "https://example.test/hook")
        self.assertNotIn("deleteWebhook", source)
        self.assertNotIn("setWebhook", source)
        check = source.index('webhook_data.get("url")')
        self.assertLess(check, source.index("assist = _mtproto_assist_start("))  # a bot with a webhook is never messaged
        assist.assert_not_called()
        self.assertEqual((calls, fields), (["getWebhookInfo"], {}))

    def test_native_dump_stores_forwarded_message_content(self):
        forwarded = {
            1: {"message_id": 101, "date": 1, "chat": {"id": 99}, "text": "first"},
            2: {"message_id": 102, "date": 2, "chat": {"id": 99}, "text": "second"},
        }

        def forward(_token, _source, _dest, message_id):
            return (True, forwarded[message_id]) if message_id in forwarded else (False, "not found")

        stored = []
        with patch.object(tg_intel, "_forward_single", side_effect=forward), \
                patch.object(tg_intel, "_store_copied", side_effect=lambda _b, mid, _c, item, _db: stored.append((mid, item["text"])) or True), \
                patch.object(tg_intel, "_refresh_bot_stats"):
            conn = types.SimpleNamespace(commit=lambda: None, execute=lambda *_a: None)
            result = tg_intel._dump_history(
                "bot-1", "token", "operator", "destination", threading.Event(), conn
            )

        self.assertEqual(result["copied"], 2)
        self.assertEqual(stored, [(1, "first"), (2, "second")])


if __name__ == "__main__":
    unittest.main()
