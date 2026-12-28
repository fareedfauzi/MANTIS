"""Unified AI provider adapters for production inference, connection testing, and live model discovery.

Guarantees:
  - Production inference and Test Connection execute the EXACT SAME adapter path.
  - Strict TLS verification (`verify=True`); never falls back to unverified SSL.
  - Respects configured provider, endpoint, model, executable_path, auth_method, timeout_seconds,
    and max_output_tokens without silent substitution.
  - Adapts request payloads cleanly for reasoning models (o1/o3/o4/gpt-5 `max_completion_tokens`,
    no `temperature`; deepseek-reasoner no `temperature`).
  - Only sends structured JSON-mode flags when the caller explicitly requests JSON output.
  - Supports streaming (`on_chunk`) and cooperative cancellation (`cancel_event`).
  - Handles 401/403 (`AIAuthError`), 429 (`AIRateLimitError`), timeout (`AITimeoutError`),
    empty responses, reasoning-budget exhaustion, and malformed JSON cleanly.
  - Enforces SSRF protection for non-admin users in shared Team Server mode.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import socket
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import requests

import deployment_config
from ai_providers import cli_exec, oauth, storage
from ai_providers.errors import (
    AIAuthError,
    AICancelledError,
    AIConnectionError,
    AIProviderError,
    AIRateLimitError,
    AISecurityError,
    AITimeoutError,
    AIUnavailable,
)
from ai_providers.registry import (
    CATEGORY_ACCOUNT,
    CATEGORY_CLI,
    TRANSPORT_ANTHROPIC,
    TRANSPORT_AZURE_OPENAI,
    TRANSPORT_CHATGPT_OAUTH,
    TRANSPORT_CLI,
    TRANSPORT_GEMINI,
    TRANSPORT_OLLAMA,
    TRANSPORT_OPENAI,
    ProviderSpec,
    get_provider_spec,
    omits_temperature,
    provider_host_capability,
    resolve_provider_id,
    uses_max_completion_tokens,
)

logger = logging.getLogger("mantis.ai.adapters")

_SPECIAL_TOKEN_RE = re.compile(r"<\|(?:begin_of_sentence|end_of_sentence|im_start|im_end|eot_id|start_header_id|end_header_id|tool_call|endoftext)[^|]*\|>")
_SECRET_REDACT_RE = re.compile(r"(sk-[A-Za-z0-9_\-]{12,}|Bearer\s+[A-Za-z0-9._\-]{12,})", re.I)


def strip_special_tokens(text: str) -> str:
    return _SPECIAL_TOKEN_RE.sub("", str(text or ""))


def sanitize_error_text(text: str, *, secrets_to_mask: Optional[List[str]] = None) -> str:
    out = str(text or "")
    for secret in secrets_to_mask or []:
        if secret and len(secret) >= 6:
            out = out.replace(secret, "********")
    out = _SECRET_REDACT_RE.sub("********", out)
    # Strip internal urllib3/requests object memory addresses while preserving useful diagnostics
    out = re.sub(r"<urllib3\.[^>]+object at 0x[0-9a-fA-F]+>:\s*", "", out)
    out = re.sub(r"\(Caused by (?:NewConnectionError|SSLError|ConnectTimeoutError)\(['\"]?", "(", out)
    return out[:600]


_CONNECTION_FAILURES = (
    (r"timed? ?out", "the connection timed out"),
    (r"ssl|certificate|tls", "a secure (TLS) connection could not be established"),
    (r"name ?resolution|getaddrinfo|nodename|not known|resolve", "the host name could not be resolved"),
    (r"refused|10061", "the connection was refused"),
    (r"proxy", "the proxy rejected the connection"),
    (r"reset|aborted|disconnected|10054", "the connection was closed by the remote host"),
    (r"unreachable|10051|10065", "the network or host is unreachable"),
)
_RAW_EXCEPTION_RE = re.compile(
    r"ConnectionPool|Max retries|object at 0x|\[(?:Errno|WinError)|Traceback|Error\(|RemoteDisconnected|Connection aborted", re.I
)


def describe_connection_error(error: Any) -> str:
    """Plain reason for a failed connection, without the raw library exception."""
    text = str(error or "")
    for pattern, reason in _CONNECTION_FAILURES:
        if re.search(pattern, text, re.I):
            return reason
    return "the connection failed"


def public_error_text(text: str) -> str:
    """Stored error text that is safe to show: raw library exceptions become a plain reason."""
    out = sanitize_error_text(text)
    match = _RAW_EXCEPTION_RE.search(out)
    if not match:
        return out
    prefix = re.match(r"([\w ()./-]{1,60}? request failed): ", out)
    reason = describe_connection_error(out)
    return f"{prefix.group(1)}: {reason}." if prefix else f"{reason[0].upper()}{reason[1:]}."


def parse_structured_json(content: str, *, expect_array: bool = False) -> Any:
    """Parse structured JSON from raw text, handling markdown fences and leading/trailing prose."""
    raw = strip_special_tokens(content or "").strip().lstrip("\ufeff")
    if not raw:
        raise ValueError("AI response is empty.")

    # Strip ```json ... ``` fences if present
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", raw, re.I)
    candidates = [raw]
    if fence_match:
        candidates.insert(0, fence_match.group(1).strip())

    expected_type = list if expect_array else dict
    open_char = "[" if expect_array else "{"

    for cand in candidates:
        try:
            parsed = json.loads(cand)
            if isinstance(parsed, expected_type):
                return parsed
        except ValueError:
            pass

    decoder = json.JSONDecoder()
    for match in re.finditer(re.escape(open_char), raw):
        try:
            parsed, _ = decoder.raw_decode(raw[match.start():])
            if isinstance(parsed, expected_type):
                return parsed
        except ValueError:
            continue

    raise ValueError(f"AI response does not contain a valid JSON {'array' if expect_array else 'object'}.")


_ALWAYS_BLOCKED_HOSTNAMES = frozenset({
    "metadata.google.internal",
    "metadata.goog",
    "instance-data",
    "instance-data.ec2.internal",
})


def _is_always_prohibited_ip(ip_str: str) -> bool:
    """Link-local (cloud metadata 169.254.0.0/16, fe80::/10), unspecified, and multicast are always blocked."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(ip.is_link_local or ip.is_unspecified or ip.is_multicast)


def _is_restricted_internal_ip(ip_str: str) -> bool:
    """Full internal/private/loopback/metadata blocklist for non-admin Team Server callers."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_endpoint_security(endpoint: str, *, is_admin: bool = True, is_server_mode: Optional[bool] = None) -> Optional[str]:
    """Validate URL scheme and enforce SSRF protection across Workstation and Team Server modes.

    - All modes & roles: blocks link-local/cloud metadata (169.254.0.0/16, fe80::/10),
      unspecified (0.0.0.0, ::), multicast, and cloud metadata hostnames. Preserves
      localhost/127.0.0.1/::1 (Ollama, LM Studio, local OpenAI-compatible) and authorized
      private LAN inference endpoints for Workstation users and Team Server admins.
    - Non-admin Team Server users: additionally blocks all private, loopback, reserved,
      .local/.internal destinations and returns the first validated public IP for TCP pinning.
    """
    url = str(endpoint or "").strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Endpoint must be a valid http:// or https:// URL.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise AISecurityError("Endpoint hostname is invalid.")

    if hostname in _ALWAYS_BLOCKED_HOSTNAMES:
        raise AISecurityError("Endpoint cannot target cloud metadata hostnames.")

    server_mode = deployment_config.is_server_mode() if is_server_mode is None else bool(is_server_mode)
    strict_public_only = bool(server_mode and not is_admin)

    if strict_public_only:
        if hostname in ("localhost", "localhost.localdomain") or hostname.endswith(".local") or hostname.endswith(".internal"):
            raise AISecurityError(
                "Non-administrator users in Team Server mode cannot target localhost or internal hostnames."
            )

    try:
        ipaddress.ip_address(hostname)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        if _is_always_prohibited_ip(hostname):
            raise AISecurityError(
                "Endpoint cannot target link-local, cloud metadata, unspecified, or multicast IP addresses."
            )
        if strict_public_only and _is_restricted_internal_ip(hostname):
            raise AISecurityError(
                "Non-administrator users in Team Server mode cannot target private, loopback, or metadata IP addresses."
            )
        return hostname if strict_public_only else None

    first_public_ip: Optional[str] = None
    try:
        infos = socket.getaddrinfo(hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            if _is_always_prohibited_ip(addr):
                raise AISecurityError(
                    f"Endpoint hostname '{hostname}' resolves to a prohibited link-local or metadata IP address."
                )
            if strict_public_only:
                if _is_restricted_internal_ip(addr):
                    raise AISecurityError(
                        f"Endpoint hostname '{hostname}' resolves to a restricted internal IP address."
                    )
                if first_public_ip is None:
                    first_public_ip = addr
    except AISecurityError:
        raise
    except OSError:
        # Unresolvable hostnames will fail naturally during HTTP connection
        pass
    return first_public_ip


class _PinnedIPHTTPSAdapter(requests.adapters.HTTPAdapter):
    """HTTPAdapter that preserves TLS SNI and hostname verification when connecting to a pinned IP."""

    def __init__(self, server_hostname: str, **kwargs: Any):
        self._server_hostname = server_hostname
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        pool_kwargs["assert_hostname"] = self._server_hostname
        pool_kwargs["server_hostname"] = self._server_hostname
        return super().init_poolmanager(connections, maxsize, block=block, **pool_kwargs)


def _rewrite_url_with_pinned_ip(url: str, pinned_ip: str) -> Tuple[str, str]:
    parsed = urllib.parse.urlparse(url)
    host_literal = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
    netloc = f"{host_literal}:{parsed.port}" if parsed.port else host_literal
    pinned_url = urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, parsed.query, parsed.fragment))
    return pinned_url, parsed.netloc


def _safe_http_request(
    method: str,
    url: str,
    *,
    is_admin: bool,
    headers: Optional[Dict[str, str]] = None,
    **kwargs: Any,
) -> requests.Response:
    """Execute an HTTP(S) request with universal metadata/link-local SSRF protection and pinned-IP DNS-rebinding guard."""
    allow_redirects = _allow_redirects_for_caller(is_admin)
    if allow_redirects:
        current_url = url
        for _ in range(6):
            validate_endpoint_security(current_url, is_admin=is_admin)
            resp = requests.request(
                method,
                current_url,
                headers=headers,
                verify=True,
                allow_redirects=False,
                **kwargs,
            )
            if 300 <= resp.status_code < 400 and resp.headers.get("Location"):
                next_url = urllib.parse.urljoin(current_url, resp.headers["Location"])
                resp.close()
                current_url = next_url
                continue
            return resp
        raise AIProviderError("Too many HTTP redirects while contacting AI provider endpoint.")

    pinned_ip = validate_endpoint_security(url, is_admin=False)
    req_headers = dict(headers or {})
    target_url = url
    sess = requests.Session()
    if pinned_ip:
        parsed = urllib.parse.urlparse(url)
        orig_hostname = (parsed.hostname or "").strip()
        target_url, orig_netloc = _rewrite_url_with_pinned_ip(url, pinned_ip)
        req_headers.setdefault("Host", orig_netloc)
        if parsed.scheme == "https" and orig_hostname:
            sess.mount("https://", _PinnedIPHTTPSAdapter(orig_hostname))

    resp = sess.request(
        method,
        target_url,
        headers=req_headers,
        verify=True,
        allow_redirects=False,
        **kwargs,
    )
    _reject_disallowed_redirect(resp, False)
    return resp


def _allow_redirects_for_caller(is_admin: bool) -> bool:
    """Block HTTP redirects for non-admin Team Server users to prevent SSRF bypass."""
    if deployment_config.is_server_mode() and not is_admin:
        return False
    return True


def _reject_disallowed_redirect(resp: requests.Response, allow_redirects: bool) -> None:
    if not allow_redirects and 300 <= resp.status_code < 400:
        raise AISecurityError(
            "HTTP redirects are disabled for non-administrator AI endpoints in Team Server mode."
        )


def _extract_http_error_detail(resp: requests.Response, api_key: str = "") -> str:
    try:
        body = resp.json()
        if isinstance(body, dict):
            err = body.get("error")
            if isinstance(err, dict):
                msg = err.get("message") or err.get("detail") or err.get("type") or json.dumps(err)
                return sanitize_error_text(str(msg), secrets_to_mask=[api_key])
            if isinstance(err, str) and err.strip():
                return sanitize_error_text(err, secrets_to_mask=[api_key])
            for key in ("message", "detail", "error_description"):
                if body.get(key):
                    return sanitize_error_text(str(body[key]), secrets_to_mask=[api_key])
    except Exception:
        pass
    return sanitize_error_text(resp.text or f"HTTP {resp.status_code}", secrets_to_mask=[api_key])


def _raise_for_http_status(resp: requests.Response, provider_label: str, api_key: str = "") -> None:
    if resp.status_code < 400:
        return
    detail = _extract_http_error_detail(resp, api_key=api_key)
    if resp.status_code in (401, 403):
        raise AIAuthError(
            f"{provider_label} authentication failed (HTTP {resp.status_code}): {detail}",
            status_code=resp.status_code,
        )
    if resp.status_code == 429:
        retry_after = 0.0
        try:
            retry_after = float(resp.headers.get("Retry-After") or 0)
        except ValueError:
            pass
        raise AIRateLimitError(
            f"{provider_label} rate limit exceeded (HTTP 429): {detail}",
            status_code=429,
            retry_after=retry_after,
        )
    raise AIProviderError(
        f"{provider_label} request failed (HTTP {resp.status_code}): {detail}",
        status_code=resp.status_code,
    )


def _derive_openai_models_url(endpoint: str) -> str:
    parsed = urllib.parse.urlparse(endpoint.strip())
    path = parsed.path or ""
    if path.endswith("/chat/completions"):
        new_path = path[: -len("/chat/completions")] + "/models"
    elif path.endswith("/completions"):
        new_path = path[: -len("/completions")] + "/models"
    elif path.endswith("/responses"):
        new_path = path[: -len("/responses")] + "/models"
    elif path.endswith("/models"):
        new_path = path
    elif path.endswith("/v1") or path.endswith("/v1/"):
        new_path = path.rstrip("/") + "/models"
    else:
        new_path = (path.rstrip("/") + "/models") if path else "/v1/models"
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))


def _derive_ollama_tags_url(endpoint: str) -> str:
    parsed = urllib.parse.urlparse(endpoint.strip())
    path = parsed.path or ""
    for suffix in ("/api/chat", "/api/generate", "/v1/chat/completions", "/api/tags"):
        if path.endswith(suffix):
            base = path[: -len(suffix)]
            return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, base + "/api/tags", "", "", ""))
    base = path.rstrip("/")
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, base + "/api/tags", "", "", ""))


def _derive_gemini_models_url(endpoint: str) -> str:
    parsed = urllib.parse.urlparse(endpoint.strip())
    path = parsed.path or ""
    idx = path.find("/models")
    if idx != -1:
        new_path = path[:idx] + "/models"
    else:
        new_path = path.rstrip("/") + "/v1beta/models"
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))


def _derive_anthropic_models_url(endpoint: str) -> str:
    parsed = urllib.parse.urlparse(endpoint.strip())
    path = parsed.path or ""
    if path.endswith("/messages"):
        new_path = path[: -len("/messages")] + "/models"
    else:
        new_path = path.rstrip("/") + "/models"
    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, new_path, "", "", ""))


@dataclass
class InferenceRequest:
    messages: List[Dict[str, str]]
    response_format: str = "text"  # "text" | "json_object" | "json_array"
    temperature: Optional[float] = 0.2
    max_output_tokens: Optional[int] = None
    timeout_seconds: Optional[int] = None
    stream: bool = False
    on_chunk: Optional[Callable[[str], None]] = None
    cancel_event: Optional[threading.Event] = None
    cwd: Optional[str] = None


@dataclass
class InferenceResponse:
    content: str
    provider: str
    model: str
    finish_reason: str = ""
    usage: Dict[str, Any] = field(default_factory=dict)
    latency_ms: int = 0


def check_config_ready(
    config: Dict[str, Any],
    *,
    is_admin: bool = True,
) -> Tuple[bool, str]:
    """Check whether a resolved config has all required configuration & capability to execute.

    Distinct from verified inference status (which requires an actual probe/call).
    """
    if not config.get("enabled", True):
        return False, "MANTIS AI is disabled."

    provider_id = resolve_provider_id(config.get("provider"), strict=False)
    if not provider_id:
        return False, "No AI provider is selected."

    spec = get_provider_spec(provider_id, strict=True)
    cap = provider_host_capability(spec, is_admin=is_admin)
    if not cap.get("supported"):
        return False, cap.get("reason") or f"{spec.label} is not supported in this environment."

    model = str(config.get("model") or "").strip()
    if not model:
        return False, f"Model identifier is required for {spec.label}."

    if spec.category == CATEGORY_ACCOUNT:
        scope_id = str(config.get("scope_id") or storage.SCOPE_WORKSTATION)
        resolved_profile = str(config.get("resolved_profile") or config.get("profile_name") or storage.PROFILE_MANTIS_AI)
        status = oauth.credential_status(scope_id, resolved_profile)
        if not status.get("connected"):
            return False, "ChatGPT / Codex account is not connected. Click 'Connect Account' in Settings."
        return True, ""

    if spec.category == CATEGORY_CLI:
        exe_status = cli_exec.validate_cli_executable(spec.id, str(config.get("executable_path") or ""))
        if not exe_status.get("executable_found"):
            return False, exe_status.get("error") or f"{spec.label} executable was not found."
        return True, ""

    endpoint = str(config.get("endpoint") or "").strip()
    if not endpoint.startswith(("http://", "https://")):
        return False, f"Endpoint URL is required for {spec.label}."

    if spec.requires_api_key and not str(config.get("api_key") or "").strip():
        return False, f"API key is required for {spec.label}."

    return True, ""


class UnifiedAIAdapter:
    """Single execution engine shared by production inference, connection testing, and Binary Lab."""

    def __init__(self, config: Dict[str, Any], *, is_admin: bool = True):
        provider_id = resolve_provider_id(config.get("provider"), strict=True)
        self.spec: ProviderSpec = get_provider_spec(provider_id, strict=True)
        self.config = dict(config)
        self.config["provider"] = provider_id
        self.is_admin = is_admin
        self.last_finish_reason = ""
        self.last_usage: Dict[str, Any] = {}

    def generate(
        self,
        messages: List[Dict[str, str]],
        *,
        response_format: str = "text",
        temperature: Optional[float] = 0.2,
        max_output_tokens: Optional[int] = None,
        timeout_seconds: Optional[int] = None,
        stream: bool = False,
        on_chunk: Optional[Callable[[str], None]] = None,
        cancel_event: Optional[threading.Event] = None,
        cwd: Optional[str] = None,
    ) -> InferenceResponse:
        req = InferenceRequest(
            messages=messages,
            response_format=response_format,
            temperature=temperature,
            max_output_tokens=max_output_tokens,
            timeout_seconds=timeout_seconds,
            stream=bool(stream or on_chunk is not None),
            on_chunk=on_chunk,
            cancel_event=cancel_event,
            cwd=cwd,
        )
        return self.execute(req)

    def execute(self, req: InferenceRequest) -> InferenceResponse:
        if req.cancel_event is not None and req.cancel_event.is_set():
            raise AICancelledError("Inference request was cancelled before start.")

        ready, reason = check_config_ready(self.config, is_admin=self.is_admin)
        if not ready:
            raise AIUnavailable(reason)

        eff_timeout = int(req.timeout_seconds or self.config.get("timeout_seconds") or 30)
        eff_max_tokens = int(req.max_output_tokens or self.config.get("max_output_tokens") or 2200)
        model = str(self.config.get("model") or "").strip()

        if self.spec.requires_endpoint:
            validate_endpoint_security(self.config["endpoint"], is_admin=self.is_admin)

        started = time.monotonic()
        transport = self.spec.transport

        if transport == TRANSPORT_CLI:
            text, latency_ms = cli_exec.run_cli_inference(
                self.spec.id,
                req.messages,
                model=model,
                executable_path=str(self.config.get("executable_path") or ""),
                timeout_seconds=eff_timeout,
                cwd=req.cwd,
                cancel_event=req.cancel_event,
            )
            self.last_finish_reason = "stop"
            self.last_usage = {}
            return InferenceResponse(
                content=strip_special_tokens(text).strip(),
                provider=self.spec.id,
                model=model,
                finish_reason="stop",
                latency_ms=latency_ms,
            )

        if transport == TRANSPORT_CHATGPT_OAUTH:
            scope_id = str(self.config.get("scope_id") or storage.SCOPE_WORKSTATION)
            resolved_profile = str(
                self.config.get("resolved_profile")
                or self.config.get("profile_name")
                or storage.PROFILE_MANTIS_AI
            )
            text, finish_reason, usage = oauth.create_response(
                scope_id,
                resolved_profile,
                model=model,
                messages=req.messages,
                max_output_tokens=eff_max_tokens,
                timeout_seconds=eff_timeout,
                on_chunk=req.on_chunk,
                cancel_event=req.cancel_event,
            )
            self.last_finish_reason = finish_reason
            self.last_usage = usage
            return InferenceResponse(
                content=strip_special_tokens(text).strip(),
                provider=self.spec.id,
                model=model,
                finish_reason=finish_reason,
                usage=usage,
                latency_ms=int((time.monotonic() - started) * 1000),
            )

        if transport == TRANSPORT_ANTHROPIC:
            text, finish_reason, usage = self._call_anthropic(req, eff_timeout, eff_max_tokens)
        elif transport == TRANSPORT_GEMINI:
            text, finish_reason, usage = self._call_gemini(req, eff_timeout, eff_max_tokens)
        elif transport == TRANSPORT_OLLAMA:
            text, finish_reason, usage = self._call_ollama(req, eff_timeout, eff_max_tokens)
        elif transport in (TRANSPORT_OPENAI, TRANSPORT_AZURE_OPENAI):
            text, finish_reason, usage = self._call_openai_compatible(req, eff_timeout, eff_max_tokens)
        else:
            raise AIProviderError(f"Unsupported provider transport: {transport}")

        self.last_finish_reason = finish_reason
        self.last_usage = usage
        return InferenceResponse(
            content=text,
            provider=self.spec.id,
            model=model,
            finish_reason=finish_reason,
            usage=usage,
            latency_ms=int((time.monotonic() - started) * 1000),
        )

    def _call_openai_compatible(
        self,
        req: InferenceRequest,
        timeout_seconds: int,
        max_output_tokens: int,
    ) -> Tuple[str, str, Dict[str, Any]]:
        model = str(self.config["model"]).strip()
        endpoint = str(self.config["endpoint"]).strip()
        api_key = str(self.config.get("api_key") or "").strip()

        payload: Dict[str, Any] = {
            "model": model,
            "messages": req.messages,
        }
        if uses_max_completion_tokens(self.spec.id, model):
            payload["max_completion_tokens"] = max_output_tokens
        else:
            payload["max_tokens"] = max_output_tokens

        if req.temperature is not None and not omits_temperature(self.spec.id, model):
            payload["temperature"] = float(req.temperature)

        if req.response_format == "json_object":
            payload["response_format"] = {"type": "json_object"}

        if req.stream:
            payload["stream"] = True

        headers = {"Content-Type": "application/json"}
        if self.spec.transport == TRANSPORT_AZURE_OPENAI:
            if api_key:
                headers["api-key"] = api_key
        elif api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        try:
            resp = _safe_http_request(
                "POST",
                endpoint,
                is_admin=self.is_admin,
                headers=headers,
                json=payload,
                timeout=timeout_seconds,
                stream=req.stream,
            )
        except requests.exceptions.Timeout as exc:
            raise AITimeoutError(f"{self.spec.label} timed out after {timeout_seconds}s.") from exc
        except requests.exceptions.RequestException as exc:
            raise AIConnectionError(
                f"{self.spec.label} request failed: {describe_connection_error(exc)}."
            ) from exc

        try:
            _raise_for_http_status(resp, self.spec.label, api_key=api_key)

            if req.stream:
                parts: List[str] = []
                finish_reason = ""
                usage: Dict[str, Any] = {}
                for raw_line in resp.iter_lines(decode_unicode=True):
                    if req.cancel_event is not None and req.cancel_event.is_set():
                        raise AICancelledError(f"{self.spec.label} stream cancelled.")
                    if not raw_line:
                        continue
                    line = raw_line.strip()
                    if not line.startswith("data:"):
                        continue
                    data_str = line[5:].strip()
                    if data_str == "[DONE]":
                        break
                    try:
                        chunk = json.loads(data_str)
                    except ValueError:
                        continue
                    if isinstance(chunk.get("usage"), dict):
                        usage = chunk["usage"]
                    choices = chunk.get("choices") or []
                    if choices:
                        delta = choices[0].get("delta") or {}
                        text_delta = delta.get("content")
                        if isinstance(text_delta, str) and text_delta:
                            parts.append(text_delta)
                            if req.on_chunk:
                                req.on_chunk(text_delta)
                        if choices[0].get("finish_reason"):
                            finish_reason = str(choices[0]["finish_reason"])
                content = strip_special_tokens("".join(parts)).strip()
                if not content:
                    if finish_reason == "length":
                        raise AIProviderError(
                            f"{self.spec.label} exhausted its {max_output_tokens}-token output budget before writing an answer. Increase Max Output Tokens."
                        )
                    raise AIProviderError(f"{self.spec.label} returned an empty streaming response.")
                return content, finish_reason, usage

            try:
                data = resp.json()
            except ValueError as exc:
                raise AIProviderError(f"{self.spec.label} returned malformed JSON.") from exc

            choices = data.get("choices") or []
            if not choices or not isinstance(choices[0], dict):
                raise AIProviderError(f"{self.spec.label} returned no choices.")
            finish_reason = str(choices[0].get("finish_reason") or "")
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            message = choices[0].get("message") or {}
            raw_content = message.get("content")
            if isinstance(raw_content, list):
                raw_content = "".join(
                    str(part.get("text") or "") for part in raw_content if isinstance(part, dict)
                )
            content = strip_special_tokens(str(raw_content or "")).strip()
            if not content:
                if finish_reason == "length":
                    reasoning = ((usage.get("completion_tokens_details") or {}).get("reasoning_tokens"))
                    spent = f" ({reasoning} reasoning tokens)" if reasoning else ""
                    raise AIProviderError(
                        f"{self.spec.label} used its entire {max_output_tokens}-token output budget{spent} "
                        "before producing answer text. Increase Max Output Tokens in Settings."
                    )
                raise AIProviderError(f"{self.spec.label} returned an empty response.")
            return content, finish_reason, usage
        finally:
            resp.close()

    def _call_anthropic(
        self,
        req: InferenceRequest,
        timeout_seconds: int,
        max_output_tokens: int,
    ) -> Tuple[str, str, Dict[str, Any]]:
        model = str(self.config["model"]).strip()
        endpoint = str(self.config["endpoint"]).strip()
        api_key = str(self.config.get("api_key") or "").strip()

        system_parts = [str(m.get("content") or "") for m in req.messages if m.get("role") == "system" and m.get("content")]
        anth_messages = []
        for msg in req.messages:
            if msg.get("role") == "system":
                continue
            anth_messages.append(
                {
                    "role": "assistant" if msg.get("role") == "assistant" else "user",
                    "content": str(msg.get("content") or ""),
                }
            )
        if not anth_messages:
            anth_messages = [{"role": "user", "content": "Respond."}]

        payload: Dict[str, Any] = {
            "model": model,
            "messages": anth_messages,
            "max_tokens": max_output_tokens,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if req.temperature is not None:
            payload["temperature"] = float(req.temperature)
        if req.stream:
            payload["stream"] = True

        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        try:
            resp = _safe_http_request(
                "POST",
                endpoint,
                is_admin=self.is_admin,
                headers=headers,
                json=payload,
                timeout=timeout_seconds,
                stream=req.stream,
            )
        except requests.exceptions.Timeout as exc:
            raise AITimeoutError(f"{self.spec.label} timed out after {timeout_seconds}s.") from exc
        except requests.exceptions.RequestException as exc:
            raise AIConnectionError(
                f"{self.spec.label} request failed: {describe_connection_error(exc)}."
            ) from exc

        try:
            _raise_for_http_status(resp, self.spec.label, api_key=api_key)

            if req.stream:
                parts: List[str] = []
                stop_reason = ""
                usage: Dict[str, Any] = {}
                for raw_line in resp.iter_lines(decode_unicode=True):
                    if req.cancel_event is not None and req.cancel_event.is_set():
                        raise AICancelledError("Anthropic stream cancelled.")
                    if not raw_line:
                        continue
                    line = raw_line.strip()
                    if not line.startswith("data:"):
                        continue
                    try:
                        event = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    etype = event.get("type")
                    if etype == "content_block_delta":
                        delta = event.get("delta") or {}
                        if delta.get("type") == "text_delta" and delta.get("text"):
                            parts.append(str(delta["text"]))
                            if req.on_chunk:
                                req.on_chunk(str(delta["text"]))
                    elif etype == "message_delta":
                        delta = event.get("delta") or {}
                        if delta.get("stop_reason"):
                            stop_reason = str(delta["stop_reason"])
                        if isinstance(event.get("usage"), dict):
                            usage.update(event["usage"])
                    elif etype == "error":
                        err = event.get("error") or {}
                        raise AIProviderError(f"Anthropic stream error: {err.get('message') or err}")
                text = strip_special_tokens("".join(parts)).strip()
                finish_reason = "length" if stop_reason == "max_tokens" else stop_reason
                if not text:
                    raise AIProviderError("Anthropic returned an empty streaming response.")
                return text, finish_reason, usage

            try:
                data = resp.json()
            except ValueError as exc:
                raise AIProviderError("Anthropic returned malformed JSON.") from exc

            blocks = data.get("content") or []
            text = strip_special_tokens(
                "".join(str(b.get("text") or "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
            ).strip()
            stop_reason = str(data.get("stop_reason") or "")
            finish_reason = "length" if stop_reason == "max_tokens" else stop_reason
            usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
            if not text:
                if finish_reason == "length":
                    raise AIProviderError(
                        f"Anthropic exhausted its {max_output_tokens}-token output budget before producing text."
                    )
                raise AIProviderError("Anthropic returned no text content.")
            return text, finish_reason, usage
        finally:
            resp.close()

    def _call_gemini(
        self,
        req: InferenceRequest,
        timeout_seconds: int,
        max_output_tokens: int,
    ) -> Tuple[str, str, Dict[str, Any]]:
        model = str(self.config["model"]).strip()
        model_path = urllib.parse.quote(model, safe="")
        endpoint = str(self.config["endpoint"]).strip()
        api_key = str(self.config.get("api_key") or "").strip()

        if "{model}" in endpoint:
            endpoint = endpoint.replace("{model}", model_path)
        elif re.search(r"/models/[^/:]+:(generateContent|streamGenerateContent)", endpoint):
            endpoint = re.sub(
                r"/models/[^/:]+:(generateContent|streamGenerateContent)",
                lambda m: f"/models/{model_path}:{m.group(1)}",
                endpoint,
                count=1,
            )
        elif endpoint.rstrip("/").endswith(("/v1beta", "/v1", "/models")):
            base = endpoint.rstrip("/")
            if not base.endswith("/models"):
                base = base + "/models"
            endpoint = f"{base}/{model_path}:generateContent"

        if req.stream and ":generateContent" in endpoint:
            endpoint = endpoint.replace(":generateContent", ":streamGenerateContent")
            sep = "&" if "?" in endpoint else "?"
            if "alt=sse" not in endpoint:
                endpoint = f"{endpoint}{sep}alt=sse"

        system_parts = [str(m.get("content") or "") for m in req.messages if m.get("role") == "system" and m.get("content")]
        contents = []
        for msg in req.messages:
            if msg.get("role") == "system":
                continue
            contents.append(
                {
                    "role": "model" if msg.get("role") == "assistant" else "user",
                    "parts": [{"text": str(msg.get("content") or "")}],
                }
            )

        gen_cfg: Dict[str, Any] = {"maxOutputTokens": max_output_tokens}
        if req.temperature is not None:
            gen_cfg["temperature"] = float(req.temperature)
        if req.response_format in ("json_object", "json_array"):
            gen_cfg["responseMimeType"] = "application/json"

        payload: Dict[str, Any] = {"contents": contents, "generationConfig": gen_cfg}
        if system_parts:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(system_parts)}]}

        headers = {"Content-Type": "application/json", "x-goog-api-key": api_key}
        try:
            resp = _safe_http_request(
                "POST",
                endpoint,
                is_admin=self.is_admin,
                headers=headers,
                json=payload,
                timeout=timeout_seconds,
                stream=req.stream,
            )
        except requests.exceptions.Timeout as exc:
            raise AITimeoutError(f"{self.spec.label} timed out after {timeout_seconds}s.") from exc
        except requests.exceptions.RequestException as exc:
            raise AIConnectionError(
                f"{self.spec.label} request failed: {describe_connection_error(exc)}."
            ) from exc

        try:
            _raise_for_http_status(resp, self.spec.label, api_key=api_key)

            if req.stream:
                parts: List[str] = []
                finish_reason = ""
                usage: Dict[str, Any] = {}
                for raw_line in resp.iter_lines(decode_unicode=True):
                    if req.cancel_event is not None and req.cancel_event.is_set():
                        raise AICancelledError("Gemini stream cancelled.")
                    if not raw_line:
                        continue
                    line = raw_line.strip()
                    if not line.startswith("data:"):
                        continue
                    try:
                        chunk = json.loads(line[5:].strip())
                    except ValueError:
                        continue
                    if isinstance(chunk.get("usageMetadata"), dict):
                        usage = chunk["usageMetadata"]
                    cands = chunk.get("candidates") or []
                    if cands:
                        c0 = cands[0]
                        for part in ((c0.get("content") or {}).get("parts") or []):
                            if isinstance(part, dict) and part.get("text"):
                                delta = str(part["text"])
                                parts.append(delta)
                                if req.on_chunk:
                                    req.on_chunk(delta)
                        if c0.get("finishReason"):
                            raw_fr = str(c0["finishReason"])
                            finish_reason = "length" if raw_fr == "MAX_TOKENS" else raw_fr.lower()
                text = strip_special_tokens("".join(parts)).strip()
                if not text:
                    raise AIProviderError("Google Gemini returned an empty streaming response.")
                return text, finish_reason, usage

            try:
                data = resp.json()
            except ValueError as exc:
                raise AIProviderError("Google Gemini returned malformed JSON.") from exc

            block_reason = (data.get("promptFeedback") or {}).get("blockReason")
            if block_reason:
                raise AIProviderError(f"Google Gemini blocked the prompt ({block_reason}).")
            cands = data.get("candidates") or []
            if not cands:
                raise AIProviderError("Google Gemini returned no candidates.")
            c0 = cands[0]
            raw_fr = str(c0.get("finishReason") or "")
            finish_reason = "length" if raw_fr == "MAX_TOKENS" else raw_fr.lower()
            parts = ((c0.get("content") or {}).get("parts") or [])
            text = strip_special_tokens(
                "".join(str(p.get("text") or "") for p in parts if isinstance(p, dict) and not p.get("thought"))
            ).strip()
            usage = data.get("usageMetadata") if isinstance(data.get("usageMetadata"), dict) else {}
            if not text:
                if finish_reason == "length":
                    raise AIProviderError(
                        f"Google Gemini exhausted its {max_output_tokens}-token output budget before returning text."
                    )
                raise AIProviderError(f"Google Gemini returned no text content (finishReason={raw_fr or 'unknown'}).")
            return text, finish_reason, usage
        finally:
            resp.close()

    def _call_ollama(
        self,
        req: InferenceRequest,
        timeout_seconds: int,
        max_output_tokens: int,
    ) -> Tuple[str, str, Dict[str, Any]]:
        endpoint = str(self.config["endpoint"]).strip()
        # If user pointed Ollama at its OpenAI-compatible `/v1/chat/completions` path, honor it cleanly
        if endpoint.rstrip("/").endswith("/v1/chat/completions"):
            return self._call_openai_compatible(req, timeout_seconds, max_output_tokens)

        model = str(self.config["model"]).strip()
        api_key = str(self.config.get("api_key") or "").strip()

        options: Dict[str, Any] = {"num_predict": max_output_tokens}
        if req.temperature is not None:
            options["temperature"] = float(req.temperature)

        payload: Dict[str, Any] = {
            "model": model,
            "messages": req.messages,
            "stream": req.stream,
            "options": options,
        }
        if req.response_format == "json_object":
            payload["format"] = "json"

        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        try:
            resp = _safe_http_request(
                "POST",
                endpoint,
                is_admin=self.is_admin,
                headers=headers,
                json=payload,
                timeout=timeout_seconds,
                stream=req.stream,
            )
        except requests.exceptions.Timeout as exc:
            raise AITimeoutError(f"Ollama timed out after {timeout_seconds}s.") from exc
        except requests.exceptions.RequestException as exc:
            raise AIConnectionError(
                f"Ollama request failed: {describe_connection_error(exc)}."
            ) from exc

        try:
            _raise_for_http_status(resp, self.spec.label, api_key=api_key)

            if req.stream:
                parts: List[str] = []
                finish_reason = ""
                for raw_line in resp.iter_lines(decode_unicode=True):
                    if req.cancel_event is not None and req.cancel_event.is_set():
                        raise AICancelledError("Ollama stream cancelled.")
                    if not raw_line:
                        continue
                    try:
                        chunk = json.loads(raw_line)
                    except ValueError:
                        continue
                    delta = ((chunk.get("message") or {}).get("content") or chunk.get("response") or "")
                    if delta:
                        parts.append(str(delta))
                        if req.on_chunk:
                            req.on_chunk(str(delta))
                    if chunk.get("done"):
                        finish_reason = str(chunk.get("done_reason") or "stop")
                content = strip_special_tokens("".join(parts)).strip()
                if not content:
                    raise AIProviderError("Ollama returned an empty streaming response.")
                return content, finish_reason, {}

            try:
                data = resp.json()
            except ValueError as exc:
                raise AIProviderError("Ollama returned malformed JSON.") from exc

            content = strip_special_tokens(
                str(((data.get("message") or {}).get("content") or data.get("response") or ""))
            ).strip()
            finish_reason = str(data.get("done_reason") or "stop")
            usage = {
                "prompt_tokens": int(data.get("prompt_eval_count") or 0),
                "completion_tokens": int(data.get("eval_count") or 0),
            }
            if not content:
                raise AIProviderError("Ollama returned no message content.")
            return content, finish_reason, usage
        finally:
            resp.close()


def discover_models(
    scope_id: str,
    profile_name: str,
    payload: Dict[str, Any],
    *,
    is_admin: bool = True,
) -> Dict[str, Any]:
    """Perform live model discovery for a provider WITHOUT mutating saved settings."""
    candidate = storage.validate_and_build_candidate(
        scope_id,
        profile_name,
        payload,
        is_admin=is_admin,
        allow_saved_key=True,
        require_model=False,
        require_endpoint=False,
    )
    spec = get_provider_spec(candidate["provider"], strict=True)
    if not spec.supports_model_discovery:
        return {
            "ok": False,
            "provider": spec.id,
            "models": [],
            "models_url": spec.models_url,
            "error": f"{spec.label} does not support live model discovery. Enter a model ID manually.",
        }

    # Prevent SSRF key exfiltration: if user supplied a DIFFERENT endpoint than saved,
    # do NOT reuse the saved API key unless user explicitly typed a key in the request.
    api_key = candidate["api_key"]
    saved_ep = candidate.get("saved_endpoint", "")
    if (
        spec.requires_endpoint
        and not candidate["api_key_changed"]
        and saved_ep
        and candidate["endpoint"]
        and candidate["endpoint"] != saved_ep
    ):
        api_key = ""

    timeout = min(20, int(candidate.get("timeout_seconds") or 20))

    if spec.transport == TRANSPORT_CHATGPT_OAUTH:
        models = oauth.list_models(scope_id, profile_name, timeout=timeout)
        return {
            "ok": True,
            "provider": spec.id,
            "models": [m["id"] for m in models],
            "items": models,
            "source": "live",
            "models_url": spec.models_url,
        }

    endpoint = candidate["endpoint"] or spec.default_endpoint
    if not endpoint or not endpoint.startswith(("http://", "https://")):
        raise ValueError(f"Enter an http(s):// endpoint URL for {spec.label} before discovering models.")
    validate_endpoint_security(endpoint, is_admin=is_admin)

    if spec.requires_api_key and not api_key:
        raise AIAuthError(f"API key is required to discover models from {spec.label}.")

    headers: Dict[str, str] = {"Accept": "application/json"}
    if spec.transport == TRANSPORT_ANTHROPIC:
        url = _derive_anthropic_models_url(endpoint)
        headers["x-api-key"] = api_key
        headers["anthropic-version"] = "2023-06-01"
    elif spec.transport == TRANSPORT_GEMINI:
        url = _derive_gemini_models_url(endpoint)
        headers["x-goog-api-key"] = api_key
    elif spec.transport == TRANSPORT_OLLAMA:
        url = _derive_ollama_tags_url(endpoint)
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
    else:
        url = _derive_openai_models_url(endpoint)
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

    try:
        resp = _safe_http_request(
            "GET",
            url,
            is_admin=is_admin,
            headers=headers,
            timeout=timeout,
        )
    except requests.exceptions.Timeout as exc:
        raise AITimeoutError(f"Model discovery timed out for {spec.label}.") from exc
    except requests.exceptions.RequestException as exc:
        raise AIProviderError(
            f"Model discovery failed for {spec.label}: {sanitize_error_text(str(exc), secrets_to_mask=[api_key])}"
        ) from exc

    try:
        _raise_for_http_status(resp, spec.label, api_key=api_key)
        try:
            data = resp.json()
        except ValueError as exc:
            raise AIProviderError(f"{spec.label} model discovery returned malformed JSON.") from exc

        model_ids: List[str] = []
        seen = set()

        if spec.transport == TRANSPORT_OLLAMA:
            for item in data.get("models") or []:
                mid = str((item or {}).get("name") or (item or {}).get("model") or "").strip()
                if mid and mid not in seen:
                    seen.add(mid)
                    model_ids.append(mid)
        elif spec.transport == TRANSPORT_GEMINI:
            for item in data.get("models") or []:
                if not isinstance(item, dict):
                    continue
                methods = item.get("supportedGenerationMethods") or []
                if methods and "generateContent" not in methods:
                    continue
                raw_name = str(item.get("name") or "").strip()
                mid = raw_name.removeprefix("models/")
                if mid and mid not in seen:
                    seen.add(mid)
                    model_ids.append(mid)
        else:
            raw_list = data.get("data") if isinstance(data, dict) else (data if isinstance(data, list) else [])
            for item in raw_list or []:
                if isinstance(item, dict):
                    mid = str(item.get("id") or item.get("name") or "").strip()
                else:
                    mid = str(item or "").strip()
                if mid and mid not in seen:
                    seen.add(mid)
                    model_ids.append(mid)

        model_ids.sort()
        return {
            "ok": True,
            "provider": spec.id,
            "models": model_ids,
            "count": len(model_ids),
            "source": "live",
            "models_url": spec.models_url,
        }
    finally:
        resp.close()


def test_provider_connection(
    scope_id: str,
    profile_name: str,
    payload: Optional[Dict[str, Any]] = None,
    *,
    is_admin: bool = True,
) -> Dict[str, Any]:
    """Test AI inference through the EXACT SAME unified adapter as production.

    CRITICAL GUARANTEES:
      - NEVER saves or modifies provider settings!
      - NEVER reuses a saved API key from another provider or another profile!
      - NEVER forwards a saved API key to a different endpoint URL than the one it was saved for
        (prevents SSRF key exfiltration via Test Connection)!
      - Distinguishes account auth status, executable availability, and verified inference status.
    """
    payload = dict(payload or {})

    # Handle Binary Lab inheritance testing cleanly
    use_inherited = False
    if profile_name == storage.PROFILE_BINARY_LAB:
        if "use_mantis_ai" in payload:
            raw_inh = payload["use_mantis_ai"]
            use_inherited = raw_inh.lower() == "true" if isinstance(raw_inh, str) else bool(raw_inh)
        elif not payload:
            bl_state = storage.get_profile_state(scope_id, profile_name)
            use_inherited = bl_state.get("inherit_from_profile") == storage.PROFILE_MANTIS_AI

    if use_inherited:
        candidate = storage.resolve_effective_config(scope_id, storage.PROFILE_MANTIS_AI, mask=False)
        target_profile = storage.PROFILE_MANTIS_AI
    else:
        candidate = storage.validate_and_build_candidate(
            scope_id,
            profile_name,
            payload,
            is_admin=is_admin,
            allow_saved_key=True,
            require_model=True,
            require_endpoint=True,
        )
        target_profile = profile_name

        # Security check: NEVER send a saved API key to a DIFFERENT endpoint host/URL than where it was saved!
        spec_check = get_provider_spec(candidate["provider"], strict=True)
        if (
            spec_check.requires_endpoint
            and not candidate.get("api_key_changed")
            and candidate.get("api_key")
            and candidate.get("saved_endpoint")
            and candidate["endpoint"].rstrip("/") != candidate["saved_endpoint"].rstrip("/")
        ):
            raise AISecurityError(
                "Saved API key cannot be sent to an unsaved endpoint URL. "
                "Re-enter the API key explicitly or save the new endpoint first."
            )

    spec = get_provider_spec(candidate["provider"], strict=True)
    probe_messages = [
        {"role": "system", "content": "You are a connectivity probe. Reply with the single word: OK"},
        {"role": "user", "content": "Respond with OK."},
    ]
    probe_tokens = min(64, int(candidate.get("max_output_tokens") or 64))
    if uses_max_completion_tokens(spec.id, candidate["model"]):
        # Reasoning models need a small reasoning headroom even for a 1-word probe
        probe_tokens = min(max(256, probe_tokens), int(candidate.get("max_output_tokens") or 512))

    adapter = UnifiedAIAdapter(candidate, is_admin=is_admin)
    try:
        res = adapter.generate(
            probe_messages,
            response_format="text",
            temperature=0.0,
            max_output_tokens=probe_tokens,
            timeout_seconds=int(candidate.get("timeout_seconds") or 30),
        )
    except Exception as exc:
        storage.record_verification(
            scope_id,
            target_profile,
            spec.id,
            status="failed",
            model=candidate["model"],
            error=str(exc),
            expected_endpoint=candidate["endpoint"] if spec.requires_endpoint else None,
            expected_executable=candidate["executable_path"] if spec.requires_executable else None,
        )
        raise

    updated_saved_ver = storage.record_verification(
        scope_id,
        target_profile,
        spec.id,
        status="verified",
        model=res.model,
        error="",
        latency_ms=res.latency_ms,
        expected_endpoint=candidate["endpoint"] if spec.requires_endpoint else None,
        expected_executable=candidate["executable_path"] if spec.requires_executable else None,
    )

    auth_status = oauth.credential_status(scope_id, target_profile) if spec.requires_oauth else None
    exe_status = (
        cli_exec.validate_cli_executable(spec.id, candidate.get("executable_path", ""), include_version=True)
        if spec.requires_executable
        else None
    )

    return {
        "ok": True,
        "provider": spec.id,
        "provider_label": spec.label,
        "model": res.model,
        "latency_ms": res.latency_ms,
        "finish_reason": res.finish_reason,
        "raw": res.content[:300],
        "inference_status": "verified",
        "saved_verification_updated": updated_saved_ver,
        "account_status": auth_status,
        "executable_status": exe_status,
        "inherited": use_inherited,
    }
