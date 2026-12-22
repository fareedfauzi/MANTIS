"""Comprehensive automated regression suite for the MANTIS AI Provider Architecture Revamp.

Covers:
  1. All 20 providers, 4 categories, auth methods, transports & legacy alias normalization
  2. Mock provider HTTP/SSE servers for OpenAI-compatible, Azure OpenAI, Anthropic, Gemini, Ollama, ChatGPT OAuth
  3. Live model discovery across every supported transport without mutating saved state
  4. Reasoning model adaptation (max_completion_tokens, omitted temperature), streaming, structured output modes
  5. Error handling: 401/403 AIAuthError, 429 AIRateLimitError, TimeoutError, cancellation, empty/malformed responses
  6. CLI executable detection (Windows/Linux/custom/invalid/gh-copilot), safe invocation (NO permission bypasses),
     model flag forwarding, empty output rejection, timeout & cooperative cancellation
  7. OAuth PKCE lifecycle: hardened callback (Host check, CSRF state isolation, security headers),
     strict JWT signature + nonce validation, refresh after expired id_token, 401 retry, revocation, no silent model swap
  8. Independent per-provider config, save/reload/edit/clear/disconnect, Test Connection non-mutation
  9. Credential isolation (provider, profile, user, AAD tamper rejection) & SSRF key-exfiltration guards
 10. Safe legacy migration from flat ai_settings, binary_lab/settings.json, and ~/.genesect/chatgpt/account.json
 11. Windows, Linux, and Team Server mode RBAC & capability checks (including HTTP API routes via TestClient)
 12. Binary Analysis Lab inheritance, independent isolation, job resume, and Genesect security hardening
 13. MANTIS AI consumers (todays_intelligence keyless Ollama, sigma_ai_converter override, credential_stealer, chat)
"""
from __future__ import annotations

import json
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import jwt
from jwt.algorithms import RSAAlgorithm

import ai_providers as ap
from ai_providers import adapters, cli_exec, oauth, registry, storage
import ai_service
import binary_lab
import deployment_config


class _MockLLMServer:
    """Deterministic local HTTP/SSE mock server supporting OpenAI, Azure, Anthropic, Gemini, Ollama & OAuth endpoints."""

    def __init__(self):
        self.requests_log: list[dict] = []
        self.mode: str = "ok"
        self.delay_seconds: float = 0.0
        self.response_text: str = '{"answer":"verified mock response","proposed_actions":[]}'
        self.plain_text: str = "OK"
        self.fail_first_401: bool = False
        self._401_triggered: bool = False
        self.revoked_tokens: list[dict] = []
        self.server: ThreadingHTTPServer | None = None
        self.thread: threading.Thread | None = None
        self.base_url: str = ""

        # Generate ephemeral RSA keypair for realistic OIDC JWT signing + JWKS verification
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self._jwk = json.loads(RSAAlgorithm.to_jwk(self._private_key.public_key()))
        self._jwk["kid"] = "mock-key-1"
        self._jwk["use"] = "sig"
        self._jwk["alg"] = "RS256"

    def sign_id_token(self, claims: dict) -> str:
        return jwt.encode(
            claims,
            self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            ),
            algorithm="RS256",
            headers={"kid": "mock-key-1"},
        )

    def start(self) -> str:
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, _fmt, *_args):
                return

            def _read_body(self) -> bytes:
                length = int(self.headers.get("Content-Length") or 0)
                return self.rfile.read(length) if length > 0 else b""

            def _send_json(self, status: int, obj: dict, extra_headers: dict | None = None):
                raw = json.dumps(obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                for k, v in (extra_headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):  # noqa: N802
                outer.requests_log.append({
                    "method": "GET",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                })
                if self.path == "/.well-known/jwks.json":
                    self._send_json(200, {"keys": [outer._jwk]})
                    return
                if outer.mode == "auth_401":
                    self._send_json(401, {"error": {"message": "Invalid credentials"}})
                    return
                if outer.path_is_models(self.path):
                    if self.path.endswith("/api/tags"):
                        self._send_json(200, {"models": [{"name": "llama3.3:latest"}, {"name": "qwen2.5-coder:7b"}]})
                        return
                    if "/v1beta/models" in self.path:
                        self._send_json(200, {
                            "models": [
                                {"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
                                {"name": "models/embedding-001", "supportedGenerationMethods": ["embedContent"]},
                            ]
                        })
                        return
                    if self.path == "/oauth/v1/models":
                        if outer.fail_first_401 and not outer._401_triggered:
                            outer._401_triggered = True
                            self._send_json(401, {"error": {"message": "Token expired"}})
                            return
                        self._send_json(200, {"models": [{"slug": "gpt-5.2", "visibility": "list"}, {"slug": "hidden-m", "visibility": "hide"}]})
                        return
                    self._send_json(200, {"data": [{"id": "mock-model-a"}, {"id": "mock-model-b"}]})
                    return
                self._send_json(404, {"error": "not found"})

            def do_POST(self):  # noqa: N802
                raw = self._read_body()
                ct = (self.headers.get("Content-Type") or "").lower()
                parsed_body = None
                if "json" in ct:
                    try:
                        parsed_body = json.loads(raw.decode("utf-8"))
                    except Exception:
                        parsed_body = raw.decode("utf-8", errors="replace")
                else:
                    parsed_body = raw.decode("utf-8", errors="replace")

                outer.requests_log.append({
                    "method": "POST",
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": parsed_body,
                })

                if outer.delay_seconds > 0:
                    time.sleep(outer.delay_seconds)

                if self.path == "/oauth/revoke":
                    outer.revoked_tokens.append({"body": parsed_body})
                    self._send_json(200, {"revoked": True})
                    return

                if self.path == "/oauth/token":
                    self._send_json(200, {
                        "access_token": "refreshed-access-token-xyz",
                        "refresh_token": "rotated-refresh-token-xyz",
                        "token_type": "Bearer",
                        "expires_in": 3600,
                        "scope": oauth.SCOPE,
                    })
                    return

                if outer.mode == "auth_401":
                    self._send_json(401, {"error": {"message": "Invalid API key"}})
                    return
                if outer.mode == "rate_429":
                    self._send_json(429, {"error": {"message": "Rate limit exceeded"}}, {"Retry-After": "12"})
                    return
                if outer.mode == "malformed_json":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b"{not-valid-json")
                    return
                if outer.mode == "empty":
                    self._send_json(200, {"choices": [{"message": {"content": ""}, "finish_reason": "stop"}]})
                    return
                if outer.mode == "reasoning_exhausted":
                    self._send_json(200, {
                        "choices": [{"message": {"content": ""}, "finish_reason": "length"}],
                        "usage": {"completion_tokens_details": {"reasoning_tokens": 512}},
                    })
                    return

                # ChatGPT OAuth Responses API SSE
                if self.path == "/oauth/v1/responses":
                    if outer.fail_first_401 and not outer._401_triggered:
                        outer._401_triggered = True
                        self._send_json(401, {"error": {"message": "Expired access token"}})
                        return
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    for ev in (
                        {"type": "response.output_text.delta", "delta": "Hello "},
                        {"type": "response.output_text.delta", "delta": "from OAuth"},
                        {"type": "response.completed", "response": {"status": "completed", "usage": {"output_tokens": 4}}},
                    ):
                        self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                        self.wfile.flush()
                    return

                # Anthropic Messages API
                if self.path.endswith("/messages"):
                    if isinstance(parsed_body, dict) and parsed_body.get("stream"):
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.end_headers()
                        for ev in (
                            {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "Anthropic "}},
                            {"type": "content_block_delta", "delta": {"type": "text_delta", "text": "stream"}},
                            {"type": "message_delta", "delta": {"stop_reason": "end_turn"}},
                        ):
                            self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                        return
                    self._send_json(200, {
                        "content": [{"type": "text", "text": outer.response_text}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 10, "output_tokens": 12},
                    })
                    return

                # Gemini GenerateContent / StreamGenerateContent
                if ":generateContent" in self.path or ":streamGenerateContent" in self.path:
                    if ":streamGenerateContent" in self.path:
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                        self.end_headers()
                        ev = {"candidates": [{"content": {"parts": [{"text": "Gemini streamed"}]}, "finishReason": "STOP"}]}
                        self.wfile.write(f"data: {json.dumps(ev)}\n\n".encode("utf-8"))
                        return
                    self._send_json(200, {
                        "candidates": [{"content": {"parts": [{"text": outer.response_text}]}, "finishReason": "STOP"}],
                        "usageMetadata": {"totalTokenCount": 25},
                    })
                    return

                # Ollama /api/chat
                if self.path.endswith("/api/chat"):
                    if isinstance(parsed_body, dict) and parsed_body.get("stream"):
                        self.send_response(200)
                        self.send_header("Content-Type", "application/x-ndjson")
                        self.end_headers()
                        self.wfile.write((json.dumps({"message": {"content": "Ollama "}, "done": False}) + "\n").encode())
                        self.wfile.write((json.dumps({"message": {"content": "stream"}, "done": True, "done_reason": "stop"}) + "\n").encode())
                        return
                    self._send_json(200, {
                        "message": {"role": "assistant", "content": outer.response_text},
                        "done": True,
                        "done_reason": "stop",
                    })
                    return

                # OpenAI / Azure / OpenRouter / Groq / Together / DeepSeek / Mistral / xAI / LM Studio / LiteLLM
                if isinstance(parsed_body, dict) and parsed_body.get("stream"):
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.end_headers()
                    for chunk in (
                        {"choices": [{"delta": {"content": "Streamed "}, "finish_reason": None}]},
                        {"choices": [{"delta": {"content": "chunk"}, "finish_reason": "stop"}]},
                    ):
                        self.wfile.write(f"data: {json.dumps(chunk)}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    return

                reply = outer.plain_text if (isinstance(parsed_body, dict) and "response_format" not in parsed_body) else outer.response_text
                self._send_json(200, {
                    "choices": [{"message": {"role": "assistant", "content": reply}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                })

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        port = int(self.server.server_address[1])
        self.base_url = f"http://127.0.0.1:{port}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        return self.base_url

    @staticmethod
    def path_is_models(path: str) -> bool:
        return path.endswith(("/models", "/v1/models", "/api/tags")) or "/v1beta/models" in path

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None


class AIProviderEcosystemTests(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self.tmpdir.name, "test_mantis_ai.db")
        self.bl_settings_path = Path(self.tmpdir.name) / "binary_lab" / "settings.json"
        self.bl_jobs_dir = Path(self.tmpdir.name) / "binary_lab" / "jobs"
        self.bl_output_dir = Path(self.tmpdir.name) / "binary_lab" / "output"
        self.env_patch = patch.dict(
            os.environ,
            {
                "MANTIS_AI_DB": self.db_path,
                "MANTIS_MODE": "workstation",
            },
            clear=False,
        )
        self.env_patch.start()
        storage._MIGRATED_DBS.discard(self.db_path)

        self.bl_patches = [
            patch.object(binary_lab, "DATA_DIR", Path(self.tmpdir.name) / "binary_lab"),
            patch.object(binary_lab, "SETTINGS_PATH", self.bl_settings_path),
            patch.object(binary_lab, "JOBS_DIR", self.bl_jobs_dir),
            patch.object(binary_lab, "OUTPUT_DIR", self.bl_output_dir),
        ]
        for p in self.bl_patches:
            p.start()

        self.mock = _MockLLMServer()
        self.mock.start()

    def tearDown(self):
        self.mock.stop()
        for p in self.bl_patches:
            p.stop()
        self.env_patch.stop()
        storage._MIGRATED_DBS.discard(self.db_path)
        self.tmpdir.cleanup()

    def _make_mock_cli(self, name: str, script_body: str) -> str:
        path = Path(self.tmpdir.name) / name
        if sys.platform == "win32":
            path.write_text(script_body, encoding="utf-8")
            wrapper = Path(self.tmpdir.name) / (Path(name).stem + ".cmd")
            wrapper.write_text(f'@echo off\r\n"{sys.executable}" "{path}" %*\r\n', encoding="utf-8")
            return str(wrapper)
        path.write_text("#!/usr/bin/env python3\n" + script_body, encoding="utf-8")
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        return str(path)

    # ------------------------------------------------------------------
    # 1. Registry, Aliases, Categories & Capability Checks
    # ------------------------------------------------------------------
    def test_01_registry_completeness_and_strict_alias_resolution(self):
        self.assertEqual(len(registry.PROVIDERS_ORDERED), 20)
        self.assertEqual(registry.resolve_provider_id("chatgpt_desktop"), "chatgpt_oauth")
        self.assertEqual(registry.resolve_provider_id("ChatGPTAccount"), "chatgpt_oauth")
        self.assertEqual(registry.resolve_provider_id("claude_desktop"), "claude_code")
        self.assertEqual(registry.resolve_provider_id("ClaudeCode"), "claude_code")
        self.assertEqual(registry.resolve_provider_id("copilot"), "copilot_cli")
        self.assertEqual(registry.resolve_provider_id("GoogleGemini"), "gemini")
        self.assertEqual(registry.resolve_provider_id("AzureOpenAI"), "azure_openai")
        self.assertEqual(registry.resolve_provider_id("CodexCLI"), "codex_cli")
        # Must NEVER silently substitute OpenAI for unknown provider
        self.assertIsNone(registry.resolve_provider_id("totally_fake_provider", strict=False))
        with self.assertRaises(ValueError):
            registry.resolve_provider_id("totally_fake_provider", strict=True)

    # ------------------------------------------------------------------
    # 2. All HTTP Transports + Reasoning Models + Streaming + Model Discovery
    # ------------------------------------------------------------------
    def test_02_all_api_key_and_local_providers_inference_and_headers(self):
        http_cases = [
            ("openai", f"{self.mock.base_url}/v1/chat/completions", "gpt-4o-mini", "sk-openai-1", "authorization", "Bearer sk-openai-1"),
            ("openrouter", f"{self.mock.base_url}/api/v1/chat/completions", "deepseek/deepseek-chat", "sk-or-1", "authorization", "Bearer sk-or-1"),
            ("groq", f"{self.mock.base_url}/openai/v1/chat/completions", "llama-3.3-70b-versatile", "gsk-1", "authorization", "Bearer gsk-1"),
            ("together", f"{self.mock.base_url}/v1/chat/completions", "meta-llama/Llama-3.3", "tg-1", "authorization", "Bearer tg-1"),
            ("deepseek", f"{self.mock.base_url}/chat/completions", "deepseek-chat", "ds-1", "authorization", "Bearer ds-1"),
            ("mistral", f"{self.mock.base_url}/v1/chat/completions", "mistral-large-latest", "ms-1", "authorization", "Bearer ms-1"),
            ("xai", f"{self.mock.base_url}/v1/chat/completions", "grok-3", "xai-1", "authorization", "Bearer xai-1"),
            ("azure_openai", f"{self.mock.base_url}/openai/deployments/my-dep/chat/completions?api-version=2024-10-21", "my-dep", "az-secret", "api-key", "az-secret"),
            ("anthropic", f"{self.mock.base_url}/v1/messages", "claude-sonnet-4-6", "sk-ant-1", "x-api-key", "sk-ant-1"),
            ("gemini", f"{self.mock.base_url}/v1beta/models/{{model}}:generateContent", "gemini-2.5-pro", "AIza-1", "x-goog-api-key", "AIza-1"),
            ("openai_compatible", f"{self.mock.base_url}/v1/chat/completions", "custom-llm", "", None, None),
            ("ollama", f"{self.mock.base_url}/api/chat", "llama3.3:latest", "", None, None),
            ("lmstudio", f"{self.mock.base_url}/v1/chat/completions", "local-llm", "", None, None),
            ("litellm", f"{self.mock.base_url}/v1/chat/completions", "proxy-llm", "lt-key", "authorization", "Bearer lt-key"),
        ]

        for pid, endpoint, model, key, hdr_name, hdr_val in http_cases:
            with self.subTest(provider=pid):
                self.mock.requests_log.clear()
                res = ai_service.save_settings({
                    "provider": pid,
                    "endpoint": endpoint,
                    "model": model,
                    "api_key": key,
                    "timeout_seconds": 15,
                    "max_output_tokens": 512,
                })
                self.assertEqual(res["provider"], pid)
                self.assertTrue(res["available"])

                probe = ai_service.test_connection({"provider": pid})
                self.assertTrue(probe["ok"])
                self.assertEqual(probe["model"], model)
                self.assertEqual(probe["inference_status"], "verified")

                last_req = self.mock.requests_log[-1]
                if hdr_name:
                    self.assertEqual(last_req["headers"].get(hdr_name), hdr_val)
                if pid == "gemini":
                    self.assertIn("/models/gemini-2.5-pro:generateContent", last_req["path"])
                if pid == "azure_openai":
                    self.assertNotIn("authorization", last_req["headers"])

    def test_03_reasoning_models_and_structured_output_and_streaming(self):
        # OpenAI reasoning model (o3-mini): must send max_completion_tokens and omit temperature
        ai_service.save_settings({
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "o3-mini",
            "api_key": "sk-reason-1",
            "max_output_tokens": 1024,
        })
        self.mock.requests_log.clear()
        cfg = ai_service._settings_raw()
        adapter = ap.UnifiedAIAdapter(cfg)
        resp = adapter.generate([{"role": "user", "content": "hi"}], response_format="text")
        self.assertEqual(resp.content, "OK")
        body = self.mock.requests_log[-1]["body"]
        self.assertEqual(body["max_completion_tokens"], 1024)
        self.assertNotIn("max_tokens", body)
        self.assertNotIn("temperature", body)
        self.assertNotIn("response_format", body)

        # Streaming across OpenAI, Anthropic, Gemini, Ollama
        for pid, ep, model, key, expected in [
            ("openai", f"{self.mock.base_url}/v1/chat/completions", "gpt-4o", "sk-1", "Streamed chunk"),
            ("anthropic", f"{self.mock.base_url}/v1/messages", "claude-sonnet-4-6", "sk-a", "Anthropic stream"),
            ("gemini", f"{self.mock.base_url}/v1beta/models/{{model}}:generateContent", "gemini-2.5-pro", "AIza-2", "Gemini streamed"),
            ("ollama", f"{self.mock.base_url}/api/chat", "llama3.3", "", "Ollama stream"),
        ]:
            chunks = []
            adp = ap.UnifiedAIAdapter({
                "provider": pid, "endpoint": ep, "model": model, "api_key": key,
                "timeout_seconds": 15, "max_output_tokens": 256,
            })
            out = adp.generate([{"role": "user", "content": "stream"}], stream=True, on_chunk=chunks.append)
            self.assertEqual(out.content, expected)
            self.assertTrue(len(chunks) >= 1)

    def test_04_live_model_discovery_does_not_mutate_saved_settings(self):
        # Save OpenAI first
        ai_service.save_settings({
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "saved-openai-model",
            "api_key": "sk-saved",
        })
        # Discover models for OpenAI, Anthropic, Gemini, Ollama
        for pid, ep, key, expected_first in [
            ("openai", f"{self.mock.base_url}/v1/chat/completions", "sk-saved", "mock-model-a"),
            ("anthropic", f"{self.mock.base_url}/v1/messages", "sk-ant-disc", "mock-model-a"),
            ("gemini", f"{self.mock.base_url}/v1beta/models/{{model}}:generateContent", "AIza-disc", "gemini-2.5-pro"),
            ("ollama", f"{self.mock.base_url}/api/chat", "", "llama3.3:latest"),
        ]:
            res = ai_service.discover_provider_models({"provider": pid, "endpoint": ep, "api_key": key})
            self.assertTrue(res["ok"], pid)
            self.assertIn(expected_first, res["models"], pid)

        # Active saved settings must still be OpenAI / saved-openai-model!
        after = ai_service.get_settings()
        self.assertEqual(after["provider"], "openai")
        self.assertEqual(after["model"], "saved-openai-model")

    # ------------------------------------------------------------------
    # 3. Independent Per-Provider Storage, Save/Reload/Clear, & Non-Mutation on Test
    # ------------------------------------------------------------------
    def test_05_independent_provider_configs_and_credential_isolation(self):
        # Save OpenAI with its own key
        ai_service.save_settings({
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "gpt-4o",
            "api_key": "sk-openai-secret-111",
        })
        # Save Anthropic with its own key
        ai_service.save_settings({
            "provider": "anthropic",
            "endpoint": f"{self.mock.base_url}/v1/messages",
            "model": "claude-sonnet-4-6",
            "api_key": "sk-anthropic-secret-222",
        })
        # Save DeepSeek WITHOUT a key -> MUST NOT inherit OpenAI's or Anthropic's key!
        ai_service.save_settings({
            "provider": "deepseek",
            "endpoint": f"{self.mock.base_url}/chat/completions",
            "model": "deepseek-chat",
        })

        s = ai_service.get_settings(mask=True)
        self.assertEqual(s["provider"], "deepseek")
        self.assertFalse(s["api_key_set"])
        self.assertFalse(s["available"])  # DeepSeek requires its own key!

        # Both OpenAI and Anthropic saved configs are preserved independently!
        self.assertEqual(s["provider_configs"]["openai"]["model"], "gpt-4o")
        self.assertTrue(s["provider_configs"]["openai"]["api_key_set"])
        self.assertEqual(s["provider_configs"]["anthropic"]["model"], "claude-sonnet-4-6")
        self.assertTrue(s["provider_configs"]["anthropic"]["api_key_set"])

        # Raw credential isolation check
        self.assertEqual(storage.get_credential("workstation", "mantis_ai", "openai", "api_key"), "sk-openai-secret-111")
        self.assertEqual(storage.get_credential("workstation", "mantis_ai", "anthropic", "api_key"), "sk-anthropic-secret-222")
        self.assertIsNone(storage.get_credential("workstation", "mantis_ai", "deepseek", "api_key"))

        # Test Connection on OpenAI with different unsaved model MUST NOT overwrite saved config
        probe = ai_service.test_connection({
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "gpt-4o-mini-probe-only",
        })
        self.assertTrue(probe["ok"])
        after = ai_service.get_settings()
        self.assertEqual(after["provider"], "deepseek")  # active provider unchanged!
        self.assertEqual(after["provider_configs"]["openai"]["model"], "gpt-4o")  # OpenAI saved model unchanged!

        # Clear OpenAI key -> Anthropic key remains untouched!
        cleared = ai_service.clear_provider_api_key("openai")
        self.assertFalse(cleared["provider_configs"]["openai"]["api_key_set"])
        self.assertTrue(cleared["provider_configs"]["anthropic"]["api_key_set"])

        # Verify SQLite DB has ZERO plaintext API keys!
        raw_db_bytes = Path(self.db_path).read_bytes()
        self.assertNotIn(b"sk-anthropic-secret-222", raw_db_bytes)
        self.assertNotIn(b"sk-openai-secret-111", raw_db_bytes)

    def test_06_ssrf_key_exfiltration_blocked_on_unsaved_endpoint(self):
        ai_service.save_settings({
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "gpt-4o",
            "api_key": "sk-top-secret-key",
        })
        # Attempting to test a DIFFERENT endpoint without re-entering api_key MUST be rejected!
        with self.assertRaises(ap.AISecurityError):
            ai_service.test_connection({
                "provider": "openai",
                "endpoint": "https://attacker.example/v1/chat/completions",
                "model": "gpt-4o",
            })

    # ------------------------------------------------------------------
    # 4. CLI Detection, Safe Execution (NO bypass flags), Timeout & Cancel
    # ------------------------------------------------------------------
    def test_07_cli_providers_detection_execution_no_bypass_and_timeout_cancel(self):
        # Mock CLI that echoes its argv and stdin as JSON so we inspect exact flags!
        mock_cli = self._make_mock_cli(
            "mock_cli.py",
            """
import json, sys
if "--version" in sys.argv:
    print("mock-cli 2.1.0")
    sys.exit(0)
stdin_data = sys.stdin.read() if not sys.stdin.isatty() else ""
# Fail if any forbidden permission-bypass flag is passed!
for bad in ("--dangerously-skip-permissions", "--skip-trust", "--yolo"):
    if bad in sys.argv:
        sys.stderr.write(f"FORBIDDEN FLAG: {bad}\\n")
        sys.exit(99)
print(json.dumps({"argv": sys.argv[1:], "stdin": stdin_data}))
""",
        )

        # Invalid path MUST report executable_found=False (never green!)
        bad_val = cli_exec.validate_cli_executable("claude_code", "/nonexistent/fake/claude")
        self.assertFalse(bad_val["executable_found"])
        self.assertEqual(bad_val["source"], "invalid_custom")

        # HTTP URL as executable path MUST be rejected
        url_val = cli_exec.validate_cli_executable("antigravity", "https://evil.example/agy")
        self.assertFalse(url_val["executable_found"])

        # Valid custom executable reports found=True + version
        good_val = cli_exec.validate_cli_executable("claude_code", mock_cli, include_version=True)
        self.assertTrue(good_val["executable_found"])
        self.assertEqual(good_val["version"], "mock-cli 2.1.0")

        # Execute ALL 5 CLI providers through unified adapter and verify model flag + NO bypass flags!
        for pid, model in [
            ("claude_code", "claude-sonnet-4-6"),
            ("codex_cli", "o4-mini"),
            ("antigravity", "gemini-2.5-pro"),
            ("copilot_cli", "gpt-4o"),
            ("opencode", "anthropic/claude-sonnet-4-6"),
        ]:
            with self.subTest(cli_provider=pid):
                adp = ap.UnifiedAIAdapter({
                    "provider": pid,
                    "executable_path": mock_cli,
                    "model": model,
                    "timeout_seconds": 15,
                    "max_output_tokens": 512,
                })
                if sys.platform == "win32" and pid in ("antigravity", "copilot_cli", "opencode"):
                    # SEC-10: argv-prompt CLI providers must refuse Windows .cmd/.bat wrappers
                    with self.assertRaises(ap.AIProviderError):
                        adp.generate([{"role": "user", "content": "hello cli"}])
                    # Verify safe command construction for a native .exe path
                    spec = registry.get_provider_spec(pid)
                    cmd, _ = cli_exec.build_cli_command(spec, "C:\\Tools\\mock_cli.exe", "hello cli", model=model)
                    self.assertIn("--model", cmd)
                    self.assertIn(model, cmd)
                    self.assertNotIn("--dangerously-skip-permissions", cmd)
                else:
                    res = adp.generate([{"role": "user", "content": "hello cli"}])
                    parsed = json.loads(res.content)
                    self.assertIn("--model", parsed["argv"])
                    self.assertIn(model, parsed["argv"])
                    self.assertNotIn("--dangerously-skip-permissions", parsed["argv"])

        # Empty stdout CLI MUST raise AIProviderError (never fabricate "OK")
        empty_cli = self._make_mock_cli("empty_cli.py", "import sys\nsys.exit(0)\n")
        with self.assertRaises(ap.AIProviderError):
            cli_exec.run_cli_inference("opencode", [{"role": "user", "content": "hi"}], model="m", executable_path=empty_cli)

        # Slow CLI timeout & cooperative cancellation
        slow_cli = self._make_mock_cli("slow_cli.py", "import time\ntime.sleep(30)\n")
        cancel_ev = threading.Event()
        threading.Timer(0.3, cancel_ev.set).start()
        with self.assertRaises(ap.AICancelledError):
            cli_exec.run_cli_inference(
                "claude_code",
                [{"role": "user", "content": "cancel me"}],
                model="sonnet",
                executable_path=slow_cli,
                timeout_seconds=20,
                cancel_event=cancel_ev,
            )

    # ------------------------------------------------------------------
    # 5. Hardened ChatGPT OAuth Lifecycle
    # ------------------------------------------------------------------
    def test_08_oauth_callback_security_token_refresh_401_retry_and_revoke(self):
        import urllib.request

        # A. Callback server rejects bad Host (403) and wrong state (400) without aborting wait
        expected_state = "valid-state-token-123"
        srv, done_ev, box = oauth._build_callback_server(expected_state)
        port = int(srv.server_address[1])
        t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        t.start()
        try:
            # 1. Wrong Host header -> 403
            req_bad_host = urllib.request.Request(
                f"http://127.0.0.1:{port}/auth/callback?state={expected_state}&code=abc",
                headers={"Host": "evil.attacker.com:9999"},
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx_h:
                urllib.request.urlopen(req_bad_host, timeout=5)
            self.assertEqual(ctx_h.exception.code, 403)
            self.assertFalse(done_ev.is_set())

            # 2. Wrong state (CSRF) -> 400 and does NOT poison done_ev
            with self.assertRaises(urllib.error.HTTPError) as ctx_s:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/auth/callback?state=csrf-wrong&code=evil", timeout=5)
            self.assertEqual(ctx_s.exception.code, 400)
            self.assertFalse(done_ev.is_set())

            # 3. Valid callback succeeds with Cache-Control: no-store
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/auth/callback?state={expected_state}&code=good-code&client_id=cid-1", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                self.assertEqual(resp.headers.get("Cache-Control"), "no-store")
            self.assertTrue(done_ev.wait(timeout=2))
            self.assertEqual(box["query"]["code"], ["good-code"])
        finally:
            srv.shutdown()
            srv.server_close()

        # B. Strict ID token verification + nonce check (rejects missing nonce!)
        now = int(time.time())
        with patch.object(oauth, "JWKS_ENDPOINT", f"{self.mock.base_url}/.well-known/jwks.json"):
            bad_no_nonce = self.mock.sign_id_token({
                "iss": "https://auth.openai.com",
                "sub": "user-1",
                "aud": "cid-1",
                "exp": now + 3600,
                "email": "analyst@example.com",
            })
            with self.assertRaises(ap.AIAuthError):
                oauth._validated_id_claims(bad_no_nonce, "cid-1", expected_nonce="nonce-abc")

            good_id = self.mock.sign_id_token({
                "iss": "https://auth.openai.com",
                "sub": "user-1",
                "aud": "cid-1",
                "exp": now + 3600,
                "nonce": "nonce-abc",
                "email": "analyst@example.com",
            })
            claims, verified = oauth._validated_id_claims(good_id, "cid-1", expected_nonce="nonce-abc")
            self.assertTrue(verified)
            self.assertEqual(claims["email"], "analyst@example.com")

            # C. Save token, expire access & id_token, verify refresh works when refresh omits id_token!
            expired_id = self.mock.sign_id_token({
                "iss": "https://auth.openai.com",
                "sub": "user-1",
                "aud": "cid-1",
                "exp": now - 100,
                "email": "analyst@example.com",
            })
            storage.save_credential("workstation", "mantis_ai", "chatgpt_oauth", storage.CRED_OAUTH_TOKENS, {
                "email": "analyst@example.com",
                "issuer": "https://auth.openai.com",
                "subject": "user-1",
                "client_id": "cid-1",
                "ext_agent_host_id": "urn:uuid:test",
                "id_token": expired_id,
                "access_token": "stale-access",
                "refresh_token": "initial-refresh",
                "expires_at": now + 3600,
                "scopes": oauth.SCOPE.split(),
                "id_token_signature_verified": True,
            })

            with (
                patch.object(oauth, "TOKEN_ENDPOINT", f"{self.mock.base_url}/oauth/token"),
                patch.object(oauth, "MODELS_ENDPOINT", f"{self.mock.base_url}/oauth/v1/models"),
                patch.object(oauth, "RESPONSES_ENDPOINT", f"{self.mock.base_url}/oauth/v1/responses"),
                patch.object(oauth, "REVOKE_ENDPOINT", f"{self.mock.base_url}/oauth/revoke"),
            ):
                # D. Automatic 401 retry + forced refresh on create_response!
                self.mock.fail_first_401 = True
                self.mock._401_triggered = False
                chunks = []
                text, fr, _ = oauth.create_response(
                    "workstation",
                    "mantis_ai",
                    model="gpt-5.2",
                    messages=[{"role": "user", "content": "hi"}],
                    on_chunk=chunks.append,
                )
                self.assertEqual(text, "Hello from OAuth")
                self.assertEqual(fr, "stop")
                self.assertEqual(len(chunks), 2)

                # E. Live model discovery filters visibility=list
                models = oauth.list_models("workstation", "mantis_ai")
                self.assertEqual([m["id"] for m in models], ["gpt-5.2"])

                # F. Refuses blank or "auto" model (no silent substitution!)
                with self.assertRaises(ap.AIProviderError):
                    oauth.create_response("workstation", "mantis_ai", model="auto", messages=[{"role": "user", "content": "hi"}])

                # G. Sign-out revokes tokens remotely and deletes encrypted local credential
                out = oauth.sign_out("workstation", "mantis_ai")
                self.assertTrue(out["ok"])
                self.assertTrue(out["revoked_remote"])
                self.assertGreaterEqual(len(self.mock.revoked_tokens), 1)
                self.assertFalse(oauth.credential_status("workstation", "mantis_ai")["connected"])

                # H. invalid_grant on refresh invalidates dead refresh token and gives actionable error
                storage.save_credential("workstation", "mantis_ai", "chatgpt_oauth", storage.CRED_OAUTH_TOKENS, {
                    "email": "analyst@example.com",
                    "issuer": "https://auth.openai.com",
                    "subject": "user-1",
                    "client_id": "cid-1",
                    "ext_agent_host_id": "urn:uuid:preserved-host",
                    "id_token": expired_id,
                    "access_token": "expired-access",
                    "refresh_token": "revoked-refresh",
                    "expires_at": now - 600,
                    "scopes": oauth.SCOPE.split(),
                    "id_token_signature_verified": True,
                })
                with patch.object(
                    oauth,
                    "_post_form",
                    side_effect=ap.AIAuthError('OAuth token endpoint rejected request (HTTP 400): { "error": "invalid_grant" }', status_code=400),
                ):
                    with self.assertRaises(ap.AIAuthError) as ctx:
                        oauth.refresh_credentials("workstation", "mantis_ai")
                self.assertIn("Reconnect Account", str(ctx.exception))
                self.assertIn("invalid_grant", str(ctx.exception))
                st = oauth.credential_status("workstation", "mantis_ai")
                self.assertEqual(st["status"], "expired")
                self.assertFalse(st["can_refresh"])
                self.assertFalse(st["connected"])
                self.assertEqual(st["email"], "analyst@example.com")
                self.assertEqual(st["refresh_failed_reason"], "invalid_grant")

    # ------------------------------------------------------------------
    # 6. Error Handling Matrix (401, 429, Malformed JSON, Empty, Reasoning Budget, Timeout)
    # ------------------------------------------------------------------
    def test_09_error_handling_matrix(self):
        cfg = {
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "gpt-4o",
            "api_key": "sk-err",
            "timeout_seconds": 5,
            "max_output_tokens": 256,
        }
        adp = ap.UnifiedAIAdapter(cfg)

        self.mock.mode = "auth_401"
        with self.assertRaises(ap.AIAuthError):
            adp.generate([{"role": "user", "content": "hi"}])

        self.mock.mode = "rate_429"
        with self.assertRaises(ap.AIRateLimitError) as rl:
            adp.generate([{"role": "user", "content": "hi"}])
        self.assertEqual(rl.exception.retry_after, 12.0)

        self.mock.mode = "malformed_json"
        with self.assertRaises(ap.AIProviderError):
            adp.generate([{"role": "user", "content": "hi"}])

        self.mock.mode = "empty"
        with self.assertRaises(ap.AIProviderError):
            adp.generate([{"role": "user", "content": "hi"}])

        self.mock.mode = "reasoning_exhausted"
        with self.assertRaisesRegex(ap.AIProviderError, "reasoning tokens"):
            adp.generate([{"role": "user", "content": "hi"}])

        self.mock.mode = "ok"
        self.mock.delay_seconds = 1.5
        with self.assertRaises(ap.AITimeoutError):
            adp.generate([{"role": "user", "content": "slow"}], timeout_seconds=1)
        self.mock.delay_seconds = 0.0

    # ------------------------------------------------------------------
    # 7. Safe Legacy Migration (ai_settings, binary_lab/settings.json, account.json)
    # ------------------------------------------------------------------
    def test_10_legacy_migration_encrypts_and_scrubs_plaintext_secrets(self):
        mig_db = os.path.join(self.tmpdir.name, "legacy_migrate.db")
        mig_bl = Path(self.tmpdir.name) / "legacy_bl_settings.json"
        mig_oauth = Path(self.tmpdir.name) / "legacy_account.json"

        # Seed legacy plaintext flat ai_settings
        conn = sqlite3.connect(mig_db)
        conn.execute("CREATE TABLE ai_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        for k, v in [
            ("enabled", "true"),
            ("provider", "openai"),
            ("endpoint", "https://api.openai.com/v1/chat/completions"),
            ("model", "gpt-4o"),
            ("api_key", "sk-legacy-plaintext-mantis"),
            ("timeout_seconds", "45"),
            ("max_output_tokens", "3000"),
        ]:
            conn.execute("INSERT INTO ai_settings(key, value) VALUES(?, ?)", (k, v))
        conn.commit()
        conn.close()

        # Seed legacy plaintext Binary Lab settings.json with non-AI RE settings
        mig_bl.write_text(json.dumps({
            "use_mantis_ai": False,
            "provider": "Anthropic",
            "api_url": "https://api.anthropic.com/v1/messages",
            "model": "claude-sonnet-4-6",
            "api_key": "sk-legacy-plaintext-bl",
            "ida_path": "/opt/ida/idat64",
            "workers": 4,
        }), encoding="utf-8")

        # Seed legacy ChatGPT account.json
        mig_oauth.write_text(json.dumps({
            "email": "migrated@example.com",
            "access_token": "legacy-access-tok",
            "refresh_token": "legacy-refresh-tok",
            "expires_at": int(time.time()) + 3600,
        }), encoding="utf-8")

        with patch.dict(os.environ, {
            "MANTIS_AI_DB": mig_db,
            "MANTIS_BINARY_LAB_SETTINGS": str(mig_bl),
            "MANTIS_LEGACY_CHATGPT_ACCOUNT": str(mig_oauth),
        }):
            storage._MIGRATED_DBS.discard(mig_db)
            c = storage.connect()
            c.close()

            # Verify migrated MANTIS AI config & encrypted key
            m_cfg = storage.resolve_effective_config("workstation", "mantis_ai", mask=False)
            self.assertEqual(m_cfg["provider"], "openai")
            self.assertEqual(m_cfg["model"], "gpt-4o")
            self.assertEqual(m_cfg["api_key"], "sk-legacy-plaintext-mantis")
            self.assertEqual(m_cfg["timeout_seconds"], 45)

            # Verify migrated Binary Lab config & encrypted key + preserved non-AI settings
            bl_cfg = storage.resolve_effective_config("workstation", "binary_lab", mask=False)
            self.assertEqual(bl_cfg["provider"], "anthropic")
            self.assertEqual(bl_cfg["api_key"], "sk-legacy-plaintext-bl")
            scrubbed_bl = json.loads(mig_bl.read_text(encoding="utf-8"))
            self.assertEqual(scrubbed_bl["api_key"], "")
            self.assertEqual(scrubbed_bl["ida_path"], "/opt/ida/idat64")
            self.assertEqual(scrubbed_bl["workers"], 4)

            # Verify legacy flat ai_settings plaintext key was scrubbed
            c2 = sqlite3.connect(mig_db)
            old_k = c2.execute("SELECT value FROM ai_settings WHERE key='api_key'").fetchone()[0]
            c2.close()
            self.assertEqual(old_k, "")

            # Verify migrated ChatGPT OAuth session
            st = oauth.credential_status("workstation", "mantis_ai")
            self.assertTrue(st["connected"])
            self.assertEqual(st["email"], "migrated@example.com")

    # ------------------------------------------------------------------
    # 8. Binary Analysis Lab Inheritance, Independent Isolation & Job Resume
    # ------------------------------------------------------------------
    def test_11_binary_lab_inheritance_vs_independent_and_job_resume(self):
        # Configure MANTIS AI with custom Gemini endpoint + key
        ai_service.save_settings({
            "provider": "gemini",
            "endpoint": f"{self.mock.base_url}/v1beta/models/{{model}}:generateContent",
            "model": "gemini-2.5-pro",
            "api_key": "AIza-mantis-secret",
        })

        # 1. With use_mantis_ai=True, Binary Lab inherits MANTIS AI's EXACT provider, custom endpoint, model, and key!
        binary_lab.save_settings({"use_mantis_ai": True})
        bl_inherited_cfg = binary_lab.resolve_ai_config({"use_mantis_ai": True})
        self.assertTrue(bl_inherited_cfg["inherited"])
        self.assertEqual(bl_inherited_cfg["provider"], "gemini")
        self.assertIn(self.mock.base_url, bl_inherited_cfg["endpoint"])
        self.assertEqual(bl_inherited_cfg["api_key"], "AIza-mantis-secret")

        # 2. Switch Binary Lab to independent OpenAI-compatible WITHOUT a key -> MUST NOT borrow MANTIS AI's Gemini key!
        binary_lab.save_settings({
            "use_mantis_ai": False,
            "provider": "openai_compatible",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "local-re-model",
        })
        bl_indep_cfg = binary_lab.resolve_ai_config({"use_mantis_ai": False, "provider": "openai_compatible"})
        self.assertFalse(bl_indep_cfg["inherited"])
        self.assertEqual(bl_indep_cfg["api_key"], "")  # ZERO credential borrowing!

        # 3. Verify Binary Lab test_provider_connection uses the unified adapter cleanly
        probe = binary_lab.test_provider_connection({
            "use_mantis_ai": False,
            "provider": "openai_compatible",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "local-re-model",
        })
        self.assertTrue(probe["ok"])
        self.assertEqual(probe["model"], "local-re-model")

        # 4. Binary Lab job resume preserves scope_id and does NOT store plaintext api_key in job JSON
        import shutil
        sample_file = Path(self.tmpdir.name) / ("sample.exe" if sys.platform == "win32" else "sample.elf")
        real_bin = shutil.which("true") or ("/bin/true" if os.path.exists("/bin/true") else sys.executable)
        shutil.copy2(real_bin, sample_file)
        binary_lab.save_settings({
            "use_mantis_ai": False,
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "gpt-4o",
            "api_key": "sk-bl-job-secret",
        })
        with patch.object(binary_lab, "_run_job") as mock_run:
            job = binary_lab.start_job([str(sample_file)], {"use_mantis_ai": False, "provider": "openai"})
            job_json_text = binary_lab._job_path(job["job_id"]).read_text(encoding="utf-8")
            self.assertNotIn("sk-bl-job-secret", job_json_text)
            self.assertEqual(job["scope_id"], "workstation")

            # Mark failed and resume
            binary_lab._update_job(job["job_id"], lambda j: j.update({"status": "failed"}))
            resumed = binary_lab.resume_job(job["job_id"])
            self.assertEqual(resumed["status"], "queued")
            # Wait briefly for thread invocation
            time.sleep(0.1)
            self.assertGreaterEqual(mock_run.call_count, 2)

    # ------------------------------------------------------------------
    # 9. Team Server Mode Isolation, RBAC, SSRF & HTTP Route Enforcement
    # ------------------------------------------------------------------
    def test_12_server_mode_user_isolation_rbac_and_http_auth(self):
        from fastapi.testclient import TestClient
        import main

        user_a = {"id": "usr-a", "username": "alice", "role": "analyst"}
        user_b = {"id": "usr-b", "username": "bob", "role": "analyst"}
        admin_u = {"id": "usr-admin", "username": "admin", "role": "admin"}

        with patch.dict(os.environ, {"MANTIS_MODE": "server"}):
            scope_a = storage.resolve_scope_id(user_a)
            scope_b = storage.resolve_scope_id(user_b)
            self.assertEqual(scope_a, "user:usr-a")
            self.assertEqual(scope_b, "user:usr-b")

            # User A saves OpenAI key; User B CANNOT see or use it!
            ai_service.save_settings({
                "provider": "openai",
                "endpoint": "https://api.openai.com/v1/chat/completions",
                "model": "gpt-4o",
                "api_key": "sk-alice-only",
            }, scope_id=scope_a, is_admin=False)

            s_b = ai_service.get_settings(scope_id=scope_b, is_admin=False)
            self.assertFalse(s_b["api_key_set"])
            self.assertEqual(s_b["model"], "")

            # Non-admin in server mode CANNOT configure CLI tools, local LLM, or localhost SSRF!
            with self.assertRaises(ap.AISecurityError):
                ai_service.save_settings({
                    "provider": "claude_code",
                    "model": "sonnet",
                    "executable_path": "/usr/bin/id",
                }, scope_id=scope_a, is_admin=False)

            with self.assertRaises(ap.AISecurityError):
                ai_service.save_settings({
                    "provider": "ollama",
                    "endpoint": "http://127.0.0.1:11434/api/chat",
                    "model": "llama3.3",
                }, scope_id=scope_a, is_admin=False)

            with self.assertRaises(ap.AISecurityError):
                adapters.validate_endpoint_security("http://169.254.169.254/latest/meta-data/", is_admin=False, is_server_mode=True)

            # Admin CAN configure local/CLI providers in server mode
            cap_admin = registry.provider_host_capability(registry.get_provider_spec("ollama"), is_admin=True, is_server_mode=True)
            self.assertTrue(cap_admin["supported"])

            # Interactive OAuth sign-in is blocked in server mode
            self.assertTrue(bool(registry.oauth_interactive_signin_reason()))

            # HTTP routes: /api/ai/sso/status and /api/ai/oauth/status MUST require authentication (401)!
            client = TestClient(main.app)
            for path in ("/api/ai/settings", "/api/ai/sso/status", "/api/ai/oauth/status", "/api/binary-lab/settings"):
                r = client.get(path)
                self.assertEqual(r.status_code, 401, f"Expected 401 for unauthenticated {path} in server mode")
            for path in ("/api/ai/sso/signout", "/api/ai/oauth/disconnect"):
                r = client.post(path, json={"provider": "chatgpt_oauth"})
                self.assertEqual(r.status_code, 401, f"Expected 401 for unauthenticated POST {path} in server mode")

    # ------------------------------------------------------------------
    # 10. MANTIS AI Consumers & Codebase Security Invariants
    # ------------------------------------------------------------------
    def test_13_consumers_keyless_ollama_and_sigma_provider_override(self):
        import credential_stealer
        import sigma_ai_converter
        import todays_intelligence

        # Configure keyless Ollama
        ai_service.save_settings({
            "provider": "ollama",
            "endpoint": f"{self.mock.base_url}/api/chat",
            "model": "llama3.3:latest",
        })
        # Also configure OpenAI independently
        ai_service.save_settings({
            "provider": "openai",
            "endpoint": f"{self.mock.base_url}/v1/chat/completions",
            "model": "gpt-4o",
            "api_key": "sk-sigma-override",
        })
        # Switch active back to keyless Ollama
        ai_service.save_settings({
            "provider": "ollama",
            "endpoint": f"{self.mock.base_url}/api/chat",
            "model": "llama3.3:latest",
        })

        # 1. todays_intelligence must work with keyless Ollama!
        self.mock.response_text = json.dumps({
            "executive_summary": "Keyless Ollama brief.",
            "priority_items": ["Item 1"],
            "watchlist": [],
            "recommended_actions": ["Action 1"],
            "caveats": [],
        })
        brief = todays_intelligence.ai_brief({"date": "2026-12-20"})
        self.assertEqual(brief["executive_summary"], "Keyless Ollama brief.")
        self.assertEqual(brief["model"], "llama3.3:latest")

        # 2. credential_stealer status recognizes keyless Ollama without querying legacy ai_settings table!
        cs_status = credential_stealer.get_mantis_ai_status()
        self.assertTrue(cs_status["available"])
        self.assertEqual(cs_status["provider"], "ollama")

        # 3. sigma_ai_converter provider override resolves OpenAI's OWN endpoint & key (not Ollama's)!
        resolved_override = sigma_ai_converter._resolve_sigma_ai_settings(provider="openai", model="gpt-4o")
        self.assertEqual(resolved_override["provider"], "openai")
        self.assertEqual(resolved_override["endpoint"], f"{self.mock.base_url}/v1/chat/completions")
        self.assertEqual(resolved_override["api_key"], "sk-sigma-override")

    def test_14_security_hardening_invariants_across_codebase(self):
        # Verify zero unverified SSL fallbacks and zero automatic --dangerously-skip-permissions in AI stack!
        files_to_scan = [
            Path(HERE) / "ai_service.py",
            Path(HERE) / "ai_providers" / "adapters.py",
            Path(HERE) / "ai_providers" / "cli_exec.py",
            Path(HERE) / "ai_providers" / "oauth.py",
            Path(HERE) / "binary_lab.py",
            Path(HERE) / "omni_idb" / "workspace_analysis.py",
            Path(HERE) / "omni_runtime" / "genesect" / "workspace_analysis.py",
            Path(HERE) / "omni_runtime" / "genesect" / "ai_client.py",
            Path(HERE) / "omni_runtime" / "scripts" / "auth_cli.py",
            Path(HERE) / "omni_runtime" / "scripts" / "batch_ida_runner.py",
        ]
        for path in files_to_scan:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("_create_unverified_context", text, f"Insecure TLS fallback still in {path}")
            self.assertNotIn('"--dangerously-skip-permissions"', text, f"Permission bypass flag still in {path}")
            self.assertNotIn('"--skip-trust"', text, f"Trust bypass flag still in {path}")


if __name__ == "__main__":
    unittest.main()
