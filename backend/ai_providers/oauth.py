"""Hardened ChatGPT / Codex OAuth (loopback PKCE) lifecycle for MANTIS.

Security & lifecycle guarantees:
  - PKCE S256 (384-bit verifier) + cryptographic `state` and `nonce`.
  - Constant-time `hmac.compare_digest` for `state` and `nonce` verification.
  - Hardened loopback callback server:
      * Strict `Host` header check (blocks DNS rebinding).
      * Validates `state` inside callback handler (stray/CSRF requests return 400 and do
        NOT poison or abort an active sign-in flow).
      * Security response headers (`Cache-Control: no-store`, `Content-Security-Policy: default-src 'none'`).
      * Thread-safe `threading.Event` synchronization.
  - Strict ID token validation via PyJWT JWKS when available, requiring `nonce` presence and match
    when `expected_nonce` was sent (never skips nonce when omitted).
  - Properly handles refresh responses that omit `id_token` without failing on an expired original `id_token`.
  - Per-scope encrypted credential storage in `ai_providers.storage` (never a global plaintext file).
  - Per-scope refresh lock prevents concurrent refresh races from burning rotating refresh tokens.
  - Automatic single 401 retry with forced refresh on both `/models` and `/responses`.
  - Best-effort token revocation on disconnect + complete local credential deletion.
  - ZERO silent model substitution: uses the exact model requested by the user/caller.
"""
from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import logging
import os
import secrets
import threading
import time
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlencode, urlparse

import requests

from ai_providers import storage
from ai_providers.errors import (
    AIAuthError,
    AICancelledError,
    AIProviderError,
    AIRateLimitError,
    AISecurityError,
    AITimeoutError,
)
from ai_providers.registry import oauth_interactive_signin_reason

logger = logging.getLogger("mantis.ai.oauth")

AUTH_ENDPOINT = "https://auth.openai.com/api/accounts/authorize"
TOKEN_ENDPOINT = "https://auth.openai.com/api/accounts/oauth/token"
REVOKE_ENDPOINT = "https://auth.openai.com/oauth/revoke"
JWKS_ENDPOINT = "https://auth.openai.com/.well-known/jwks.json"
API_RESOURCE = "https://api.openai.com/v1"
MODELS_ENDPOINT = "https://api.openai.com/v1/models"
RESPONSES_ENDPOINT = "https://api.openai.com/v1/responses"
SCOPE = "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct"
AGENT_NAME = "MANTIS"
CALLBACK_PATH = "/auth/callback"
FIRST_TIME_CLIENT_ID = "dynamic_agent_client"
PROVIDER_ID = "chatgpt_oauth"

_REFRESH_LOCKS_GUARD = threading.Lock()
_REFRESH_LOCKS: Dict[Tuple[str, str], threading.Lock] = {}


def _scope_lock(scope_id: str, profile_name: str) -> threading.Lock:
    key = (scope_id, profile_name)
    with _REFRESH_LOCKS_GUARD:
        lock = _REFRESH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _REFRESH_LOCKS[key] = lock
        return lock


def _now_ts() -> int:
    return int(time.time())


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _redact_text(text: str) -> str:
    if not text:
        return ""
    cleaned = str(text)
    if len(cleaned) > 600:
        cleaned = cleaned[:600] + "..."
    return cleaned


def _get_or_create_host_id(scope_id: str, profile_name: str) -> str:
    existing = storage.get_credential(scope_id, profile_name, PROVIDER_ID, "oauth_host_id", as_json=False)
    if existing and str(existing).strip():
        return str(existing).strip()
    host_id = f"urn:uuid:{uuid.uuid4()}"
    storage.save_credential(scope_id, profile_name, PROVIDER_ID, "oauth_host_id", host_id)
    return host_id


def _load_tokens(scope_id: str, profile_name: str) -> Dict[str, Any]:
    data = storage.get_credential(scope_id, profile_name, PROVIDER_ID, storage.CRED_OAUTH_TOKENS, as_json=True)
    return data if isinstance(data, dict) else {}


def _save_tokens(scope_id: str, profile_name: str, data: Dict[str, Any]) -> None:
    storage.save_credential(scope_id, profile_name, PROVIDER_ID, storage.CRED_OAUTH_TOKENS, data)


def _validated_id_claims(
    token: str,
    client_id: str,
    expected_nonce: Optional[str] = None,
    *,
    jwks_url: Optional[str] = None,
    verify_exp: bool = True,
) -> Tuple[Dict[str, Any], bool]:
    """Validate an OpenID Connect ID token strictly with PyJWT + JWKS."""
    if not token or not str(token).strip():
        raise AIAuthError("OAuth response did not include an ID token.")
    try:
        import jwt
        from jwt import PyJWKClient
    except ImportError as exc:
        raise AIAuthError(
            "PyJWT is required to verify OpenAI ID token signatures securely."
        ) from exc

    try:
        signing_key = PyJWKClient(jwks_url or JWKS_ENDPOINT).get_signing_key_from_jwt(token)
        claims = jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256", "ES256"],
            audience=client_id,
            issuer="https://auth.openai.com",
            options={"verify_exp": verify_exp, "require": ["iss", "sub", "aud", "exp"]},
        )
    except Exception as exc:
        raise AIAuthError(f"ID token signature/claims validation failed: {exc}") from exc

    if expected_nonce:
        actual_nonce = str(claims.get("nonce") or "")
        if not actual_nonce or not hmac.compare_digest(actual_nonce, expected_nonce):
            raise AIAuthError("ID token nonce is missing or does not match the sign-in attempt.")

    return claims, True


def _post_form(url: str, payload: Dict[str, str], timeout: int = 30) -> Dict[str, Any]:
    try:
        resp = requests.post(
            url,
            data=payload,
            headers={
                "Content-Type": "application/x-www-form-urlencoded",
                "Accept": "application/json",
            },
            timeout=timeout,
            verify=True,
        )
    except requests.exceptions.Timeout as exc:
        raise AITimeoutError("OAuth token endpoint timed out.") from exc
    except requests.exceptions.RequestException as exc:
        raise AIAuthError(f"OAuth token request failed: {exc}") from exc

    if resp.status_code >= 400:
        detail = _redact_text(resp.text)
        raise AIAuthError(
            f"OAuth token endpoint rejected request (HTTP {resp.status_code}): {detail}",
            status_code=resp.status_code,
        )
    try:
        data = resp.json()
    except ValueError as exc:
        raise AIAuthError("OAuth token endpoint returned malformed JSON.") from exc
    if not isinstance(data, dict):
        raise AIAuthError("OAuth token endpoint returned an invalid response.")
    return data


def _process_token_response(
    scope_id: str,
    profile_name: str,
    token: Dict[str, Any],
    client_id: str,
    host_id: str,
    *,
    expected_nonce: Optional[str] = None,
    previous_data: Optional[Dict[str, Any]] = None,
    is_refresh: bool = False,
) -> Dict[str, Any]:
    """Validate and persist an OAuth token exchange or refresh response."""
    raw_id_token = str(token.get("id_token") or "").strip()
    if raw_id_token:
        id_claims, sig_verified = _validated_id_claims(
            raw_id_token,
            client_id,
            expected_nonce=expected_nonce if not is_refresh else None,
            verify_exp=True,
        )
    elif is_refresh and previous_data:
        # Refresh responses may legally omit id_token; preserve verified identity metadata
        # from the original sign-in without re-checking the original expired id_token!
        id_claims = {
            "email": previous_data.get("email", ""),
            "iss": previous_data.get("issuer", "https://auth.openai.com"),
            "sub": previous_data.get("subject", ""),
        }
        raw_id_token = str(previous_data.get("id_token") or "")
        sig_verified = bool(previous_data.get("id_token_signature_verified", True))
    else:
        raise AIAuthError("OAuth sign-in response did not include a valid ID token.")

    access_token = str(token.get("access_token") or "").strip()
    if not access_token:
        raise AIAuthError("OAuth token response did not include an access_token.")

    raw_scope = str(token.get("scope") or "").strip()
    scopes = raw_scope.split() if raw_scope else list((previous_data or {}).get("scopes") or [])
    if "chatgpt.tokens.use.direct" not in scopes:
        raise AIAuthError("Required ChatGPT plan usage scope (`chatgpt.tokens.use.direct`) was not granted.")

    saved_at = _now_ts()
    expires_in = int(token.get("expires_in") or 3600)
    refresh_token = str(token.get("refresh_token") or (previous_data or {}).get("refresh_token") or "").strip()

    data = {
        "email": str(id_claims.get("email") or (previous_data or {}).get("email") or ""),
        "issuer": str(id_claims.get("iss") or "https://auth.openai.com"),
        "subject": str(id_claims.get("sub") or (previous_data or {}).get("subject") or ""),
        "client_id": client_id,
        "ext_agent_host_id": host_id,
        "id_token": raw_id_token,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": str(token.get("token_type") or "Bearer"),
        "expires_in": expires_in,
        "expires_at": saved_at + expires_in,
        "earliest_refresh_at": int(token.get("earliest_refresh_at") or 0),
        "scopes": scopes,
        "saved_at": _utc_now(),
        "id_token_signature_verified": bool(sig_verified),
    }
    _save_tokens(scope_id, profile_name, data)
    return data


def _build_callback_server(expected_state: str) -> Tuple[ThreadingHTTPServer, threading.Event, Dict[str, Any]]:
    done_event = threading.Event()
    result_box: Dict[str, Any] = {"query": None}
    result_lock = threading.Lock()

    class _HardenedCallbackHandler(BaseHTTPRequestHandler):
        def _send_html(self, status: int, body: str) -> None:
            encoded = body.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(encoded)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):  # noqa: N802
            port = int(self.server.server_address[1])
            host = str(self.headers.get("Host") or "").strip().lower()
            allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
            if host not in allowed_hosts:
                self._send_html(403, "<html><body><h3>Invalid Host header.</h3></body></html>")
                return

            parsed = urlparse(self.path)
            if parsed.path != CALLBACK_PATH:
                self._send_html(404, "<html><body><h3>Not Found</h3></body></html>")
                return

            query = parse_qs(parsed.query)
            returned_state = (query.get("state") or [""])[0]
            if not returned_state or not hmac.compare_digest(returned_state, expected_state):
                # Reject CSRF/stray requests without aborting the active legitimate sign-in wait!
                self._send_html(400, "<html><body><h3>Invalid OAuth state parameter.</h3></body></html>")
                return

            with result_lock:
                if result_box["query"] is None:
                    result_box["query"] = query
                    done_event.set()

            if query.get("error"):
                self._send_html(
                    200,
                    "<html><body><h3>MANTIS ChatGPT sign-in was cancelled or denied.</h3>"
                    "<p>You may close this window and return to MANTIS.</p></body></html>",
                )
            else:
                self._send_html(
                    200,
                    "<html><body><h3>MANTIS ChatGPT sign-in complete.</h3>"
                    "<p>You may close this window and return to MANTIS.</p></body></html>",
                )

        def log_message(self, format, *args):  # noqa: A002
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _HardenedCallbackHandler)
    server.daemon_threads = True
    return server, done_event, result_box


def credential_status(scope_id: str, profile_name: str = storage.PROFILE_MANTIS_AI) -> Dict[str, Any]:
    """Return account authentication status ONLY (distinct from verified inference status)."""
    data = _load_tokens(scope_id, profile_name)
    signin_reason = oauth_interactive_signin_reason()
    if not data:
        return {
            "provider": PROVIDER_ID,
            "connected": False,
            "signed_in": False,
            "email": "",
            "expired": False,
            "can_refresh": False,
            "expires_at": 0,
            "interactive_signin_supported": not bool(signin_reason),
            "interactive_signin_reason": signin_reason,
            "status": "not_connected",
            "message": "Not connected to a ChatGPT / Codex account.",
        }

    expires_at = int(data.get("expires_at") or 0)
    has_access = bool(data.get("access_token"))
    has_refresh = bool(data.get("refresh_token"))
    refresh_failed_reason = str(data.get("refresh_failed_reason") or "").strip()
    expired = bool((expires_at and expires_at <= _now_ts() + 60) or (not has_access))
    connected = (has_refresh and not refresh_failed_reason) or (has_access and not expired)
    status_label = (
        "connected"
        if (connected and not expired)
        else ("expired_refreshable" if (expired and has_refresh and not refresh_failed_reason) else "expired")
    )

    return {
        "provider": PROVIDER_ID,
        "connected": connected,
        "signed_in": connected,
        "email": str(data.get("email") or ""),
        "client_id": str(data.get("client_id") or ""),
        "expired": expired,
        "can_refresh": bool(has_refresh and not refresh_failed_reason),
        "refresh_failed_reason": refresh_failed_reason,
        "expires_at": expires_at,
        "saved_at": str(data.get("saved_at") or ""),
        "id_token_signature_verified": bool(data.get("id_token_signature_verified")),
        "interactive_signin_supported": not bool(signin_reason),
        "interactive_signin_reason": signin_reason,
        "status": status_label,
        "message": (
            f"Connected as {data.get('email') or 'ChatGPT account'}"
            if connected
            else "Session expired or revoked; click Reconnect Account to sign in again."
        ),
    }


def sign_in_interactive(
    scope_id: str,
    profile_name: str = storage.PROFILE_MANTIS_AI,
    *,
    timeout_seconds: int = 180,
    open_browser: Optional[Callable[[str], Any]] = None,
) -> Dict[str, Any]:
    """Run loopback PKCE OAuth sign-in and store encrypted tokens for `(scope_id, profile_name)`."""
    reason = oauth_interactive_signin_reason()
    if reason:
        raise AISecurityError(reason)

    existing = _load_tokens(scope_id, profile_name)
    host_id = str(existing.get("ext_agent_host_id") or "").strip() or _get_or_create_host_id(scope_id, profile_name)
    previous_client_id = str(existing.get("client_id") or "").strip()
    if str(existing.get("refresh_failed_reason") or "") == "unauthorized_client":
        previous_client_id = ""
    client_id_for_auth = previous_client_id or FIRST_TIME_CLIENT_ID

    state = secrets.token_urlsafe(32)
    nonce = secrets.token_urlsafe(32)
    verifier = _b64url(secrets.token_bytes(48))
    challenge = _b64url(hashlib.sha256(verifier.encode("ascii")).digest())

    server, done_event, result_box = _build_callback_server(state)
    port = int(server.server_address[1])
    redirect_uri = f"http://127.0.0.1:{port}{CALLBACK_PATH}"

    params = {
        "client_id": client_id_for_auth,
        "ext_agent_host_id": host_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": SCOPE,
        "resource": API_RESOURCE,
        "state": state,
        "nonce": nonce,
        "code_challenge_method": "S256",
        "code_challenge": challenge,
    }
    if client_id_for_auth == FIRST_TIME_CLIENT_ID:
        params["agent_name_hint"] = AGENT_NAME
    else:
        if existing.get("id_token") and not existing.get("refresh_failed_reason"):
            params["id_token_hint"] = existing["id_token"]
        if existing.get("email"):
            params["login_hint"] = existing["email"]

    auth_url = f"{AUTH_ENDPOINT}?{urlencode(params)}"
    serve_thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
    serve_thread.start()

    launcher = open_browser or webbrowser.open
    threading.Thread(target=launcher, args=(auth_url,), daemon=True).start()

    try:
        finished = done_event.wait(timeout=max(5, int(timeout_seconds or 180)))
    finally:
        server.shutdown()
        server.server_close()
        serve_thread.join(timeout=2)

    if not finished or not result_box.get("query"):
        raise AITimeoutError("Timed out waiting for ChatGPT OAuth callback.")

    query = result_box["query"]
    returned_state = (query.get("state") or [""])[0]
    if not hmac.compare_digest(returned_state, state):
        raise AIAuthError("OAuth state validation failed.")
    if query.get("error"):
        err_desc = (query.get("error_description") or query.get("error") or ["cancelled"])[0]
        raise AIAuthError(f"OAuth sign-in failed: {err_desc}")

    code = (query.get("code") or [""])[0]
    if not code:
        raise AIAuthError("OAuth callback did not include an authorization code.")

    issued_client_id = (query.get("client_id") or [""])[0] or previous_client_id
    if not issued_client_id or issued_client_id == FIRST_TIME_CLIENT_ID:
        raise AIAuthError("OAuth callback did not include an issued client_id.")
    if previous_client_id and not hmac.compare_digest(issued_client_id, previous_client_id):
        raise AIAuthError("OAuth callback returned a different client_id than the saved account.")

    token = _post_form(
        TOKEN_ENDPOINT,
        {
            "grant_type": "authorization_code",
            "client_id": issued_client_id,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "resource": API_RESOURCE,
        },
    )
    saved = _process_token_response(
        scope_id,
        profile_name,
        token,
        issued_client_id,
        host_id,
        expected_nonce=nonce,
        previous_data=existing,
        is_refresh=False,
    )
    return {
        "ok": True,
        "connected": True,
        "signed_in": True,
        "email": saved.get("email", ""),
        "client_id": saved.get("client_id", ""),
        "expires_at": saved.get("expires_at", 0),
    }


def refresh_credentials(
    scope_id: str,
    profile_name: str = storage.PROFILE_MANTIS_AI,
    *,
    force: bool = False,
) -> Dict[str, Any]:
    """Refresh OAuth access token under a per-scope lock to prevent rotating-token races."""
    with _scope_lock(scope_id, profile_name):
        data = _load_tokens(scope_id, profile_name)
        if not data:
            raise AIAuthError("ChatGPT account is not connected. Connect your account in Settings first.")

        now = _now_ts()
        expires_at = int(data.get("expires_at") or 0)
        earliest_refresh_at = int(data.get("earliest_refresh_at") or 0)

        if not force and expires_at > now + 180 and data.get("access_token"):
            return data
        if not force and earliest_refresh_at and now < earliest_refresh_at and expires_at > now + 30 and data.get("access_token"):
            return data

        refresh_token = str(data.get("refresh_token") or "").strip()
        client_id = str(data.get("client_id") or "").strip()
        if not refresh_token or not client_id:
            if not force and data.get("access_token") and expires_at > now + 15:
                return data
            raise AIAuthError("Saved ChatGPT OAuth session cannot be refreshed; reconnect your account.")

        try:
            token = _post_form(
                TOKEN_ENDPOINT,
                {
                    "grant_type": "refresh_token",
                    "client_id": client_id,
                    "refresh_token": refresh_token,
                    "resource": API_RESOURCE,
                },
            )
        except AIAuthError as exc:
            err_lower = str(exc).lower()
            if any(code in err_lower for code in ("invalid_grant", "invalid_token", "unauthorized_client")):
                reason_code = (
                    "unauthorized_client"
                    if "unauthorized_client" in err_lower
                    else ("invalid_token" if "invalid_token" in err_lower else "invalid_grant")
                )
                # Invalidate the dead refresh/access tokens so status no longer claims refreshable
                invalidated = dict(data)
                invalidated["access_token"] = ""
                invalidated["refresh_token"] = ""
                invalidated["expires_at"] = 0
                invalidated["refresh_failed_reason"] = reason_code
                _save_tokens(scope_id, profile_name, invalidated)
                raise AIAuthError(
                    f"ChatGPT OAuth session expired or was revoked ({reason_code}). "
                    "Click 'Reconnect Account' to sign in again.",
                    status_code=exc.status_code,
                ) from exc
            raise
        host_id = str(data.get("ext_agent_host_id") or _get_or_create_host_id(scope_id, profile_name))
        return _process_token_response(
            scope_id,
            profile_name,
            token,
            client_id,
            host_id,
            previous_data=data,
            is_refresh=True,
        )


def get_access_token(
    scope_id: str,
    profile_name: str = storage.PROFILE_MANTIS_AI,
    *,
    force_refresh: bool = False,
) -> str:
    data = refresh_credentials(scope_id, profile_name, force=force_refresh)
    token = str(data.get("access_token") or "").strip()
    if not token:
        raise AIAuthError("Saved ChatGPT account does not have an access token.")
    return token


def _revoke_token_best_effort(client_id: str, token_value: str, token_type_hint: str) -> bool:
    if not client_id or not token_value:
        return False
    try:
        resp = requests.post(
            REVOKE_ENDPOINT,
            data={
                "client_id": client_id,
                "token": token_value,
                "token_type_hint": token_type_hint,
            },
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            timeout=8,
            verify=True,
        )
        return resp.status_code < 400
    except Exception:
        return False


def sign_out(
    scope_id: str,
    profile_name: str = storage.PROFILE_MANTIS_AI,
    *,
    revoke_remote: bool = True,
) -> Dict[str, Any]:
    """Disconnect account: best-effort remote revocation + delete local encrypted tokens."""
    revoked = False
    with _scope_lock(scope_id, profile_name):
        data = _load_tokens(scope_id, profile_name)
        if revoke_remote and data:
            cid = str(data.get("client_id") or "")
            if data.get("refresh_token"):
                revoked = _revoke_token_best_effort(cid, data["refresh_token"], "refresh_token") or revoked
            if data.get("access_token"):
                revoked = _revoke_token_best_effort(cid, data["access_token"], "access_token") or revoked
        storage.clear_credential(scope_id, profile_name, PROVIDER_ID, storage.CRED_OAUTH_TOKENS)

        # Also clean legacy plaintext file on workstation if present
        if scope_id == storage.SCOPE_WORKSTATION:
            legacy = Path.home() / ".genesect" / "chatgpt" / "account.json"
            try:
                if legacy.exists():
                    legacy.unlink()
            except OSError:
                pass

    return {"ok": True, "connected": False, "signed_in": False, "revoked_remote": revoked}


def list_models(
    scope_id: str,
    profile_name: str = storage.PROFILE_MANTIS_AI,
    *,
    timeout: int = 20,
) -> List[Dict[str, str]]:
    """Live model discovery for the connected ChatGPT OAuth account (retries once on 401)."""
    for attempt in range(2):
        token = get_access_token(scope_id, profile_name, force_refresh=(attempt == 1))
        try:
            resp = requests.get(
                MODELS_ENDPOINT,
                headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
                timeout=timeout,
                verify=True,
            )
        except requests.exceptions.Timeout as exc:
            raise AITimeoutError("ChatGPT model discovery timed out.") from exc
        except requests.exceptions.RequestException as exc:
            raise AIProviderError(f"ChatGPT model discovery failed: {exc}") from exc

        if resp.status_code == 401 and attempt == 0:
            continue
        if resp.status_code in (401, 403):
            raise AIAuthError(
                f"ChatGPT OAuth authorization failed (HTTP {resp.status_code}). Reconnect your account.",
                status_code=resp.status_code,
            )
        if resp.status_code == 429:
            raise AIRateLimitError("ChatGPT rate limit exceeded during model discovery.", status_code=429)
        if resp.status_code >= 400:
            raise AIProviderError(
                f"ChatGPT model list failed (HTTP {resp.status_code}): {_redact_text(resp.text)}",
                status_code=resp.status_code,
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise AIProviderError("ChatGPT model list returned malformed JSON.") from exc

        raw_models = payload.get("models")
        if raw_models is None:
            raw_models = payload.get("data", [])
        results: List[Dict[str, str]] = []
        seen = set()
        for item in raw_models or []:
            if not isinstance(item, dict):
                continue
            slug = str(item.get("slug") or item.get("id") or "").strip()
            if not slug or slug in seen:
                continue
            if item.get("visibility") and item.get("visibility") != "list":
                continue
            seen.add(slug)
            results.append({"id": slug, "slug": slug, "label": str(item.get("display_name") or slug)})
        return results

    raise AIAuthError("ChatGPT OAuth authorization failed after token refresh.")


def _response_output_text(response_obj: Dict[str, Any]) -> str:
    parts: List[str] = []
    for item in (response_obj or {}).get("output") or []:
        if not isinstance(item, dict):
            continue
        for content in item.get("content") or []:
            if not isinstance(content, dict):
                continue
            text = content.get("text")
            if isinstance(text, str):
                parts.append(text)
    return "".join(parts)


def create_response(
    scope_id: str,
    profile_name: str,
    *,
    model: str,
    messages: List[Dict[str, str]],
    max_output_tokens: Optional[int] = None,
    timeout_seconds: int = 60,
    on_chunk: Optional[Callable[[str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[str, str, Dict[str, Any]]:
    """Run direct OpenAI Responses API inference using ChatGPT OAuth (never CLI).

    Strictly respects the requested `model` — NEVER substitutes another model.
    Retries once on HTTP 401 with forced token refresh.
    Returns `(text, finish_reason, usage)`.
    """
    clean_model = str(model or "").strip()
    if not clean_model or clean_model.lower() in ("auto", "default"):
        raise AIProviderError(
            "ChatGPT Account requires an explicit model identifier. "
            "Use 'Discover Models' or enter a model ID from the OpenAI models catalogue."
        )

    system_parts = [str(m.get("content") or "") for m in messages if m.get("role") == "system" and m.get("content")]
    instructions = "\n\n".join(system_parts)
    input_items = [
        {"role": "assistant" if m.get("role") == "assistant" else "user", "content": str(m.get("content") or "")}
        for m in messages
        if m.get("role") != "system"
    ]

    body: Dict[str, Any] = {
        "model": clean_model,
        "input": input_items,
        "store": False,
        "stream": True,
    }
    if instructions:
        body["instructions"] = instructions
    if max_output_tokens is not None and int(max_output_tokens) > 0:
        body["max_output_tokens"] = int(max_output_tokens)

    for attempt in range(2):
        token = get_access_token(scope_id, profile_name, force_refresh=(attempt == 1))
        try:
            resp = requests.post(
                RESPONSES_ENDPOINT,
                json=body,
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": "application/json",
                    "Accept": "text/event-stream",
                },
                timeout=max(5, int(timeout_seconds or 60)),
                stream=True,
                verify=True,
            )
        except requests.exceptions.Timeout as exc:
            raise AITimeoutError("ChatGPT OAuth inference request timed out.") from exc
        except requests.exceptions.RequestException as exc:
            raise AIProviderError(f"ChatGPT OAuth request failed: {exc}") from exc

        try:
            if resp.status_code == 401 and attempt == 0:
                continue
            if resp.status_code in (401, 403):
                raise AIAuthError(
                    f"ChatGPT OAuth authentication failed (HTTP {resp.status_code}). Reconnect your account.",
                    status_code=resp.status_code,
                )
            if resp.status_code == 429:
                retry_after = 0.0
                try:
                    retry_after = float(resp.headers.get("Retry-After") or 0)
                except ValueError:
                    pass
                raise AIRateLimitError(
                    "ChatGPT OAuth rate limit exceeded. Wait and try again.",
                    status_code=429,
                    retry_after=retry_after,
                )
            if resp.status_code >= 400:
                detail = _redact_text(resp.text)
                raise AIProviderError(
                    f"ChatGPT Responses API failed (HTTP {resp.status_code}): {detail}",
                    status_code=resp.status_code,
                )

            parts: List[str] = []
            completed = False
            finish_reason = ""
            usage: Dict[str, Any] = {}

            for raw_line in resp.iter_lines(decode_unicode=True):
                if cancel_event is not None and cancel_event.is_set():
                    raise AICancelledError("ChatGPT OAuth inference was cancelled.")
                if not raw_line:
                    continue
                line = raw_line.strip()
                if not line.startswith("data:"):
                    continue
                data = line[5:].strip()
                if not data or data == "[DONE]":
                    continue
                try:
                    event = json.loads(data)
                except ValueError:
                    continue
                event_type = str(event.get("type") or "")
                if event_type == "response.output_text.delta":
                    delta = str(event.get("delta") or "")
                    if delta:
                        parts.append(delta)
                        if on_chunk:
                            on_chunk(delta)
                elif event_type in ("response.completed", "response.incomplete"):
                    completed = True
                    resp_obj = event.get("response") or {}
                    usage = resp_obj.get("usage") or {}
                    status_str = str(resp_obj.get("status") or "")
                    incomplete_reason = str((resp_obj.get("incomplete_details") or {}).get("reason") or "")
                    if event_type == "response.incomplete" or status_str == "incomplete" or incomplete_reason == "max_output_tokens":
                        finish_reason = "length"
                    else:
                        finish_reason = "stop"
                    if not parts:
                        text = _response_output_text(resp_obj)
                        if text:
                            parts.append(text)
                            if on_chunk:
                                on_chunk(text)
                elif event_type in ("response.failed", "error"):
                    err = event.get("error") or (event.get("response") or {}).get("error") or {}
                    detail = err.get("message") or err.get("code") or str(err) if isinstance(err, dict) else str(err)
                    raise AIProviderError(f"ChatGPT account response failed: {_redact_text(detail)}")

            if not completed:
                raise AIProviderError("ChatGPT account response stream ended before completion.")

            final_text = "".join(parts).strip()
            if not final_text:
                if finish_reason == "length":
                    raise AIProviderError(
                        f"ChatGPT model '{clean_model}' exhausted max_output_tokens ({max_output_tokens}) before producing text."
                    )
                raise AIProviderError("ChatGPT account returned an empty response.")
            return final_text, finish_reason, usage
        finally:
            resp.close()

    raise AIAuthError("ChatGPT OAuth authentication failed after token refresh.")
