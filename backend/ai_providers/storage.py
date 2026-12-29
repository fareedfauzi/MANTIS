"""Encrypted, isolated per-user, per-profile, per-provider AI configuration and credential store.

Storage layout in SQLite (`mantis_ai.db`):
  - `ai_profile_state`: active provider, enabled flag, inheritance (`binary_lab` -> `mantis_ai`)
  - `ai_provider_configs`: independent saved settings + inference verification state per provider
  - `ai_provider_credentials`: AES-256-GCM encrypted credentials (API keys & OAuth tokens),
    authenticated with AAD binding `(scope_id, profile_name, provider_id, cred_type)` so
    credentials can NEVER be reused across providers, profiles, or users.
  - `ai_migration_meta`: tracks idempotent migration from legacy plaintext stores.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import secrets
import sqlite3
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import auth_service
import deployment_config
from ai_providers.errors import AISecurityError
from ai_providers.registry import (
    CATEGORY_CLI,
    CATEGORY_LOCAL,
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_PROVIDER_ID,
    DEFAULT_TIMEOUT_SECONDS,
    MAX_OUTPUT_TOKENS,
    MAX_TIMEOUT_SECONDS,
    MIN_OUTPUT_TOKENS,
    MIN_TIMEOUT_SECONDS,
    PROVIDERS_ORDERED,
    get_provider_spec,
    provider_host_capability,
    resolve_provider_id,
)

logger = logging.getLogger("mantis.ai.storage")

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BACKEND_DIR / "data"
DEFAULT_AI_DB_PATH = str(DATA_DIR / "mantis_ai.db")
LEGACY_BINARY_LAB_SETTINGS = DATA_DIR / "binary_lab" / "settings.json"

PROFILE_MANTIS_AI = "mantis_ai"
PROFILE_BINARY_LAB = "binary_lab"
VALID_PROFILES = frozenset({PROFILE_MANTIS_AI, PROFILE_BINARY_LAB})

SCOPE_WORKSTATION = "workstation"
CRED_API_KEY = "api_key"
CRED_OAUTH_TOKENS = "oauth_tokens"
MASK = "********"

_MIGRATED_DBS: set = set()


def get_db_path() -> str:
    """Resolve active SQLite DB path (honors MANTIS_AI_DB dynamically for testing)."""
    return os.environ.get("MANTIS_AI_DB") or DEFAULT_AI_DB_PATH


def resolve_scope_id(user: Optional[Dict[str, Any]] = None) -> str:
    """Resolve isolation scope for current deployment mode and user.

    - Workstation mode: single local operator scope `"workstation"`.
    - Server mode: strict per-user scope `"user:<user_id>"`.
    """
    if not deployment_config.is_server_mode():
        return SCOPE_WORKSTATION
    uid = str((user or {}).get("id") or "").strip()
    if not uid or uid == "workstation_user":
        raise AISecurityError("Authenticated user identity is required in Team Server mode.")
    return f"user:{uid}"


def is_admin_user(user: Optional[Dict[str, Any]] = None) -> bool:
    if not deployment_config.is_server_mode():
        return True
    return str((user or {}).get("role") or "").strip().lower() == "admin"


def _harden_file_permissions(path: str) -> None:
    if os.name == "posix" and os.path.exists(path):
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _aad_bytes(scope_id: str, profile_name: str, provider_id: str, cred_type: str) -> bytes:
    return f"{scope_id}|{profile_name}|{provider_id}|{cred_type}".encode("utf-8")


def _encrypt_secret(plaintext: str, aad: bytes) -> Tuple[str, str]:
    key = auth_service._encryption_keys()[0]
    nonce = secrets.token_bytes(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), aad)
    return base64.b64encode(ciphertext).decode("ascii"), base64.b64encode(nonce).decode("ascii")


def _decrypt_secret(encrypted_b64: str, nonce_b64: str, aad: bytes) -> str:
    ciphertext = base64.b64decode(encrypted_b64)
    nonce = base64.b64decode(nonce_b64)
    last_err: Optional[Exception] = None
    for key in auth_service._encryption_keys():
        try:
            return AESGCM(key).decrypt(nonce, ciphertext, aad).decode("utf-8")
        except Exception as exc:
            last_err = exc
    raise last_err or ValueError("Unable to decrypt credential")


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def connect(*, run_migration: bool = True) -> sqlite3.Connection:
    db_path = get_db_path()
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    _ensure_schema(conn)
    _harden_file_permissions(db_path)
    if run_migration and db_path not in _MIGRATED_DBS:
        try:
            migrate_legacy_storage(conn=conn)
            _MIGRATED_DBS.add(db_path)
        except Exception as exc:
            logger.warning("Legacy AI storage migration warning: %s", exc)
    return conn


def _ensure_schema(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_profile_state (
            scope_id TEXT NOT NULL,
            profile_name TEXT NOT NULL,
            active_provider TEXT NOT NULL DEFAULT 'openai',
            enabled INTEGER NOT NULL DEFAULT 1,
            inherit_from_profile TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL,
            PRIMARY KEY (scope_id, profile_name)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_provider_configs (
            scope_id TEXT NOT NULL,
            profile_name TEXT NOT NULL,
            provider_id TEXT NOT NULL,
            endpoint TEXT NOT NULL DEFAULT '',
            model TEXT NOT NULL DEFAULT '',
            executable_path TEXT NOT NULL DEFAULT '',
            timeout_seconds INTEGER NOT NULL DEFAULT 30,
            max_output_tokens INTEGER NOT NULL DEFAULT 2200,
            extra_json TEXT NOT NULL DEFAULT '{}',
            last_verified_at TEXT NOT NULL DEFAULT '',
            last_verified_model TEXT NOT NULL DEFAULT '',
            last_verified_status TEXT NOT NULL DEFAULT 'unverified',
            last_verified_error TEXT NOT NULL DEFAULT '',
            last_verified_latency_ms INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (scope_id, profile_name, provider_id)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_provider_credentials (
            scope_id TEXT NOT NULL,
            profile_name TEXT NOT NULL,
            provider_id TEXT NOT NULL,
            cred_type TEXT NOT NULL,
            encrypted_payload TEXT NOT NULL,
            nonce TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            PRIMARY KEY (scope_id, profile_name, provider_id, cred_type)
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_migration_meta (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    # Keep legacy tables created so older audit/memory queries never break
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            model TEXT,
            page TEXT,
            operation TEXT,
            proposed_tool TEXT,
            approved INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            detail TEXT
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS ai_intel_memory (
            artifact_key TEXT PRIMARY KEY,
            artifact_type TEXT NOT NULL,
            artifact_value TEXT NOT NULL,
            updated_at TEXT NOT NULL,
            confidence_json TEXT NOT NULL,
            graph_json TEXT NOT NULL,
            facts_json TEXT NOT NULL,
            gaps_json TEXT NOT NULL
        )
        """
    )
    conn.commit()


def _clamp_timeout(value: Any, fallback: int = DEFAULT_TIMEOUT_SECONDS) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = fallback
    return max(MIN_TIMEOUT_SECONDS, min(parsed, MAX_TIMEOUT_SECONDS))


def _clamp_max_tokens(value: Any, fallback: int = DEFAULT_MAX_OUTPUT_TOKENS) -> int:
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        parsed = fallback
    return max(MIN_OUTPUT_TOKENS, min(parsed, MAX_OUTPUT_TOKENS))


def _save_credential_conn(
    conn: sqlite3.Connection,
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str,
    plaintext: str,
) -> None:
    aad = _aad_bytes(scope_id, profile_name, provider_id, cred_type)
    enc, nonce = _encrypt_secret(plaintext, aad)
    conn.execute(
        """
        INSERT INTO ai_provider_credentials
            (scope_id, profile_name, provider_id, cred_type, encrypted_payload, nonce, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(scope_id, profile_name, provider_id, cred_type) DO UPDATE SET
            encrypted_payload = excluded.encrypted_payload,
            nonce = excluded.nonce,
            updated_at = excluded.updated_at
        """,
        (scope_id, profile_name, provider_id, cred_type, enc, nonce, _utc_now()),
    )


def _get_credential_conn(
    conn: sqlite3.Connection,
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str,
) -> Optional[str]:
    row = conn.execute(
        """
        SELECT encrypted_payload, nonce FROM ai_provider_credentials
        WHERE scope_id = ? AND profile_name = ? AND provider_id = ? AND cred_type = ?
        """,
        (scope_id, profile_name, provider_id, cred_type),
    ).fetchone()
    if not row:
        return None
    aad = _aad_bytes(scope_id, profile_name, provider_id, cred_type)
    try:
        return _decrypt_secret(row["encrypted_payload"], row["nonce"], aad)
    except Exception as exc:
        logger.error("Failed to decrypt %s credential for %s/%s/%s: %s", cred_type, scope_id, profile_name, provider_id, exc)
        return None


def _has_credential_conn(
    conn: sqlite3.Connection,
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str,
) -> bool:
    row = conn.execute(
        """
        SELECT 1 FROM ai_provider_credentials
        WHERE scope_id = ? AND profile_name = ? AND provider_id = ? AND cred_type = ?
        """,
        (scope_id, profile_name, provider_id, cred_type),
    ).fetchone()
    return row is not None


def _delete_credential_conn(
    conn: sqlite3.Connection,
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str,
) -> bool:
    cur = conn.execute(
        """
        DELETE FROM ai_provider_credentials
        WHERE scope_id = ? AND profile_name = ? AND provider_id = ? AND cred_type = ?
        """,
        (scope_id, profile_name, provider_id, cred_type),
    )
    return cur.rowcount > 0


def save_credential(
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str,
    secret_value: Any,
) -> None:
    canonical = resolve_provider_id(provider_id, strict=True)
    plaintext = json.dumps(secret_value, sort_keys=True) if isinstance(secret_value, (dict, list)) else str(secret_value or "")
    conn = connect()
    try:
        if not plaintext.strip():
            _delete_credential_conn(conn, scope_id, profile_name, canonical, cred_type)
        else:
            _save_credential_conn(conn, scope_id, profile_name, canonical, cred_type, plaintext)
        conn.commit()
    finally:
        conn.close()


def get_credential(
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str,
    *,
    as_json: bool = False,
) -> Any:
    canonical = resolve_provider_id(provider_id, strict=True)
    conn = connect()
    try:
        raw = _get_credential_conn(conn, scope_id, profile_name, canonical, cred_type)
    finally:
        conn.close()
    if raw is None:
        return None
    if as_json:
        try:
            return json.loads(raw)
        except Exception:
            return None
    return raw


def clear_credential(
    scope_id: str,
    profile_name: str,
    provider_id: str,
    cred_type: str = CRED_API_KEY,
) -> bool:
    canonical = resolve_provider_id(provider_id, strict=True)
    conn = connect()
    try:
        removed = _delete_credential_conn(conn, scope_id, profile_name, canonical, cred_type)
        # Invalidate verification status when credentials are cleared
        if removed:
            conn.execute(
                """
                UPDATE ai_provider_configs
                SET last_verified_status = 'unverified', last_verified_error = '', updated_at = ?
                WHERE scope_id = ? AND profile_name = ? AND provider_id = ?
                """,
                (_utc_now(), scope_id, profile_name, canonical),
            )
        conn.commit()
        return removed
    finally:
        conn.close()


def has_credential(scope_id: str, profile_name: str, provider_id: str, cred_type: str = CRED_API_KEY) -> bool:
    canonical = resolve_provider_id(provider_id, strict=False)
    if not canonical:
        return False
    conn = connect()
    try:
        return _has_credential_conn(conn, scope_id, profile_name, canonical, cred_type)
    finally:
        conn.close()


def save_integration_secret(name: str, value: str) -> None:
    """Encrypted secret of an integration of the whole installation, such as the key of a Hermes server. An empty value removes it."""
    conn = connect()
    try:
        if value:
            _save_credential_conn(conn, SCOPE_WORKSTATION, "integration", name, CRED_API_KEY, value)
        else:
            _delete_credential_conn(conn, SCOPE_WORKSTATION, "integration", name, CRED_API_KEY)
        conn.commit()
    finally:
        conn.close()


def get_integration_secret(name: str) -> str:
    conn = connect()
    try:
        return _get_credential_conn(conn, SCOPE_WORKSTATION, "integration", name, CRED_API_KEY) or ""
    finally:
        conn.close()


def _default_provider_config(provider_id: str) -> Dict[str, Any]:
    return {
        "provider": provider_id,
        "endpoint": "",
        "model": "",
        "executable_path": "",
        "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
        "max_output_tokens": DEFAULT_MAX_OUTPUT_TOKENS,
        "extra": {},
        "api_key_set": False,
        "api_key": "",
        "saved": False,
        "verification": {
            "status": "unverified",
            "verified_at": "",
            "verified_model": "",
            "error": "",
            "latency_ms": 0,
        },
        "updated_at": "",
    }


def _row_to_provider_config(
    row: sqlite3.Row,
    *,
    conn: sqlite3.Connection,
    scope_id: str,
    profile_name: str,
    mask: bool = True,
) -> Dict[str, Any]:
    pid = row["provider_id"]
    api_key_plain = _get_credential_conn(conn, scope_id, profile_name, pid, CRED_API_KEY) or ""
    has_key = bool(api_key_plain)
    try:
        extra = json.loads(row["extra_json"] or "{}")
        if not isinstance(extra, dict):
            extra = {}
    except Exception:
        extra = {}
    return {
        "provider": pid,
        "endpoint": row["endpoint"] or "",
        "model": row["model"] or "",
        "executable_path": row["executable_path"] or "",
        "timeout_seconds": _clamp_timeout(row["timeout_seconds"]),
        "max_output_tokens": _clamp_max_tokens(row["max_output_tokens"]),
        "extra": extra,
        "api_key_set": has_key,
        "api_key": (MASK if has_key else "") if mask else api_key_plain,
        "saved": True,
        "verification": {
            "status": row["last_verified_status"] or "unverified",
            "verified_at": row["last_verified_at"] or "",
            "verified_model": row["last_verified_model"] or "",
            "error": row["last_verified_error"] or "",
            "latency_ms": int(row["last_verified_latency_ms"] or 0),
        },
        "updated_at": row["updated_at"] or "",
    }


def get_profile_state(scope_id: str, profile_name: str = PROFILE_MANTIS_AI) -> Dict[str, Any]:
    default_inherit = PROFILE_MANTIS_AI if profile_name == PROFILE_BINARY_LAB else ""
    conn = connect()
    try:
        row = conn.execute(
            "SELECT * FROM ai_profile_state WHERE scope_id = ? AND profile_name = ?",
            (scope_id, profile_name),
        ).fetchone()
    finally:
        conn.close()
    if not row:
        return {
            "scope_id": scope_id,
            "profile_name": profile_name,
            "active_provider": DEFAULT_PROVIDER_ID,
            "enabled": True,
            "inherit_from_profile": default_inherit,
            "configured": False,
            "updated_at": "",
        }
    active = resolve_provider_id(row["active_provider"], strict=False) or DEFAULT_PROVIDER_ID
    return {
        "scope_id": scope_id,
        "profile_name": profile_name,
        "active_provider": active,
        "enabled": bool(row["enabled"]),
        "inherit_from_profile": row["inherit_from_profile"] or "",
        "configured": True,
        "updated_at": row["updated_at"] or "",
    }


def get_provider_config(
    scope_id: str,
    profile_name: str,
    provider_id: str,
    *,
    mask: bool = True,
) -> Dict[str, Any]:
    canonical = resolve_provider_id(provider_id, strict=True)
    conn = connect()
    try:
        row = conn.execute(
            """
            SELECT * FROM ai_provider_configs
            WHERE scope_id = ? AND profile_name = ? AND provider_id = ?
            """,
            (scope_id, profile_name, canonical),
        ).fetchone()
        if not row:
            cfg = _default_provider_config(canonical)
            api_key_plain = _get_credential_conn(conn, scope_id, profile_name, canonical, CRED_API_KEY) or ""
            cfg["api_key_set"] = bool(api_key_plain)
            cfg["api_key"] = (MASK if api_key_plain else "") if mask else api_key_plain
            return cfg
        return _row_to_provider_config(row, conn=conn, scope_id=scope_id, profile_name=profile_name, mask=mask)
    finally:
        conn.close()


def get_all_provider_configs(
    scope_id: str,
    profile_name: str = PROFILE_MANTIS_AI,
    *,
    mask: bool = True,
) -> Dict[str, Dict[str, Any]]:
    conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM ai_provider_configs WHERE scope_id = ? AND profile_name = ?",
            (scope_id, profile_name),
        ).fetchall()
        out: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            pid = resolve_provider_id(row["provider_id"], strict=False)
            if not pid:
                continue
            out[pid] = _row_to_provider_config(row, conn=conn, scope_id=scope_id, profile_name=profile_name, mask=mask)
        # Ensure any provider that has credentials stored also surfaces api_key_set
        cred_rows = conn.execute(
            "SELECT DISTINCT provider_id FROM ai_provider_credentials WHERE scope_id = ? AND profile_name = ? AND cred_type = ?",
            (scope_id, profile_name, CRED_API_KEY),
        ).fetchall()
        for crow in cred_rows:
            pid = resolve_provider_id(crow["provider_id"], strict=False)
            if pid and pid not in out:
                cfg = _default_provider_config(pid)
                api_key_plain = _get_credential_conn(conn, scope_id, profile_name, pid, CRED_API_KEY) or ""
                cfg["api_key_set"] = bool(api_key_plain)
                cfg["api_key"] = (MASK if api_key_plain else "") if mask else api_key_plain
                out[pid] = cfg
        return out
    finally:
        conn.close()


def validate_and_build_candidate(
    scope_id: str,
    profile_name: str,
    payload: Dict[str, Any],
    *,
    is_admin: bool = True,
    allow_saved_key: bool = True,
    require_model: bool = True,
    require_endpoint: bool = True,
) -> Dict[str, Any]:
    """Build and validate an execution candidate strictly for ONE provider without cross-provider leakage.

    Does NOT write to disk or mutate saved state.
    """
    state = get_profile_state(scope_id, profile_name)
    raw_provider = payload.get("provider") if "provider" in payload and payload.get("provider") else state["active_provider"]
    provider_id = resolve_provider_id(raw_provider, strict=True)
    spec = get_provider_spec(provider_id, strict=True)

    # Enforce capability / deployment authorization
    cap = provider_host_capability(spec, is_admin=is_admin)
    if not cap.get("supported"):
        raise AISecurityError(cap.get("reason") or f"Provider {spec.label} is not permitted in this deployment.")

    # Load saved config ONLY for this exact (scope_id, profile_name, provider_id)
    saved = get_provider_config(scope_id, profile_name, provider_id, mask=False)

    raw_enabled = payload.get("enabled", state["enabled"])
    enabled = raw_enabled.lower() == "true" if isinstance(raw_enabled, str) else bool(raw_enabled)

    # Endpoint: ONLY relevant for api_key / local providers
    if spec.requires_endpoint:
        endpoint = str(payload.get("endpoint") if "endpoint" in payload else saved["endpoint"]).strip()
        if endpoint:
            if not endpoint.startswith(("http://", "https://")):
                raise ValueError("Endpoint URL must start with http:// or https://.")
            from ai_providers.adapters import validate_endpoint_security
            validate_endpoint_security(endpoint, is_admin=is_admin)
        if require_endpoint and (not endpoint or not endpoint.startswith(("http://", "https://"))):
            raise ValueError(f"{spec.label} requires an http(s):// endpoint URL.")
    else:
        endpoint = ""

    # Executable path: ONLY relevant for cli providers
    if spec.requires_executable:
        executable_path = str(
            payload.get("executable_path")
            if "executable_path" in payload
            else (payload.get("executable") if "executable" in payload else saved["executable_path"])
        ).strip()
    else:
        executable_path = ""

    # Model identifier
    model = str(payload.get("model") if "model" in payload else saved["model"]).strip()
    if require_model and not model:
        raise ValueError("Model identifier is required.")

    timeout_seconds = _clamp_timeout(
        payload.get("timeout_seconds") if "timeout_seconds" in payload else saved["timeout_seconds"],
        saved["timeout_seconds"],
    )
    max_output_tokens = _clamp_max_tokens(
        payload.get("max_output_tokens") if "max_output_tokens" in payload else saved["max_output_tokens"],
        saved["max_output_tokens"],
    )

    # API Key resolution: STRICTLY isolated to this (scope_id, profile_name, provider_id).
    # NEVER reuses a key from another provider or another profile!
    api_key = ""
    api_key_changed = False
    clear_key = bool(payload.get("clear_api_key"))
    if spec.accepts_api_key:
        incoming_key = str(payload.get("api_key") or "").strip() if "api_key" in payload else ""
        if clear_key:
            api_key = ""
            api_key_changed = True
        elif incoming_key and incoming_key != MASK:
            api_key = incoming_key
            api_key_changed = True
        elif allow_saved_key:
            api_key = saved.get("api_key", "")
        else:
            api_key = ""

    extra = dict(saved.get("extra") or {})
    if isinstance(payload.get("extra"), dict):
        extra.update(payload["extra"])

    return {
        "scope_id": scope_id,
        "profile_name": profile_name,
        "provider": provider_id,
        "enabled": enabled,
        "endpoint": endpoint,
        "model": model,
        "executable_path": executable_path,
        "timeout_seconds": timeout_seconds,
        "max_output_tokens": max_output_tokens,
        "api_key": api_key,
        "api_key_set": bool(api_key),
        "api_key_changed": api_key_changed,
        "clear_api_key": clear_key,
        "extra": extra,
        "saved_endpoint": saved.get("endpoint", ""),
    }


def save_profile_settings(
    scope_id: str,
    profile_name: str,
    payload: Dict[str, Any],
    *,
    is_admin: bool = True,
    set_active: bool = True,
) -> Dict[str, Any]:
    """Persist settings for a single provider independently and optionally set it active."""
    if profile_name not in VALID_PROFILES:
        raise ValueError(f"Unknown AI profile: {profile_name}")

    # Handle Binary Lab inheritance mode update cleanly
    inherit_from = ""
    if profile_name == PROFILE_BINARY_LAB:
        current_state = get_profile_state(scope_id, profile_name)
        if "use_mantis_ai" in payload:
            use_mantis = payload["use_mantis_ai"]
            if isinstance(use_mantis, str):
                use_mantis = use_mantis.strip().lower() == "true"
            inherit_from = PROFILE_MANTIS_AI if bool(use_mantis) else ""
        elif "inherit_from_profile" in payload:
            inherit_from = str(payload.get("inherit_from_profile") or "").strip()
        else:
            inherit_from = current_state.get("inherit_from_profile", "")

        # When saving with inheritance enabled and no explicit independent provider edits,
        # only persist the profile state without overwriting Binary Lab's independent configs!
        if inherit_from == PROFILE_MANTIS_AI and not payload.get("save_provider_config"):
            conn = connect()
            try:
                now = _utc_now()
                raw_enabled = payload.get("enabled", current_state["enabled"])
                enabled = raw_enabled.lower() == "true" if isinstance(raw_enabled, str) else bool(raw_enabled)
                conn.execute(
                    """
                    INSERT INTO ai_profile_state
                        (scope_id, profile_name, active_provider, enabled, inherit_from_profile, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT(scope_id, profile_name) DO UPDATE SET
                        enabled = excluded.enabled,
                        inherit_from_profile = excluded.inherit_from_profile,
                        updated_at = excluded.updated_at
                    """,
                    (scope_id, profile_name, current_state["active_provider"], 1 if enabled else 0, inherit_from, now),
                )
                conn.commit()
            finally:
                conn.close()
            return get_profile_state(scope_id, profile_name)

    candidate = validate_and_build_candidate(
        scope_id,
        profile_name,
        payload,
        is_admin=is_admin,
        allow_saved_key=True,
        require_model=True,
        require_endpoint=True,
    )
    provider_id = candidate["provider"]
    spec = get_provider_spec(provider_id, strict=True)
    prev = get_provider_config(scope_id, profile_name, provider_id, mask=False)

    # Determine if config materially changed (invalidating prior inference verification)
    config_changed = (
        prev.get("endpoint") != candidate["endpoint"]
        or prev.get("model") != candidate["model"]
        or prev.get("executable_path") != candidate["executable_path"]
        or candidate["api_key_changed"]
        or candidate["clear_api_key"]
    )
    now = _utc_now()
    conn = connect()
    try:
        if set_active:
            conn.execute(
                """
                INSERT INTO ai_profile_state
                    (scope_id, profile_name, active_provider, enabled, inherit_from_profile, updated_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(scope_id, profile_name) DO UPDATE SET
                    active_provider = excluded.active_provider,
                    enabled = excluded.enabled,
                    inherit_from_profile = excluded.inherit_from_profile,
                    updated_at = excluded.updated_at
                """,
                (
                    scope_id,
                    profile_name,
                    provider_id,
                    1 if candidate["enabled"] else 0,
                    inherit_from,
                    now,
                ),
            )
        if config_changed:
            ver_status = "unverified"
            ver_at = ""
            ver_model = ""
            ver_err = ""
            ver_lat = 0
        else:
            ver = prev.get("verification") or {}
            ver_status = ver.get("status", "unverified")
            ver_at = ver.get("verified_at", "")
            ver_model = ver.get("verified_model", "")
            ver_err = ver.get("error", "")
            ver_lat = int(ver.get("latency_ms") or 0)

        conn.execute(
            """
            INSERT INTO ai_provider_configs
                (scope_id, profile_name, provider_id, endpoint, model, executable_path,
                 timeout_seconds, max_output_tokens, extra_json,
                 last_verified_at, last_verified_model, last_verified_status,
                 last_verified_error, last_verified_latency_ms, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(scope_id, profile_name, provider_id) DO UPDATE SET
                endpoint = excluded.endpoint,
                model = excluded.model,
                executable_path = excluded.executable_path,
                timeout_seconds = excluded.timeout_seconds,
                max_output_tokens = excluded.max_output_tokens,
                extra_json = excluded.extra_json,
                last_verified_at = excluded.last_verified_at,
                last_verified_model = excluded.last_verified_model,
                last_verified_status = excluded.last_verified_status,
                last_verified_error = excluded.last_verified_error,
                last_verified_latency_ms = excluded.last_verified_latency_ms,
                updated_at = excluded.updated_at
            """,
            (
                scope_id,
                profile_name,
                provider_id,
                candidate["endpoint"],
                candidate["model"],
                candidate["executable_path"],
                candidate["timeout_seconds"],
                candidate["max_output_tokens"],
                json.dumps(candidate["extra"], sort_keys=True),
                ver_at,
                ver_model,
                ver_status,
                ver_err,
                ver_lat,
                now,
            ),
        )

        # Save or clear API key credential encrypted with AAD binding
        if spec.accepts_api_key:
            if candidate["clear_api_key"]:
                _delete_credential_conn(conn, scope_id, profile_name, provider_id, CRED_API_KEY)
            elif candidate["api_key_changed"]:
                if candidate["api_key"]:
                    _save_credential_conn(conn, scope_id, profile_name, provider_id, CRED_API_KEY, candidate["api_key"])
                else:
                    _delete_credential_conn(conn, scope_id, profile_name, provider_id, CRED_API_KEY)

        conn.commit()
    finally:
        conn.close()

    return candidate


def record_verification(
    scope_id: str,
    profile_name: str,
    provider_id: str,
    *,
    status: str,
    model: str,
    error: str = "",
    latency_ms: int = 0,
    expected_endpoint: Optional[str] = None,
    expected_executable: Optional[str] = None,
) -> bool:
    """Update verification metadata ONLY if a saved row already exists and matches the tested config.

    Never creates or modifies saved endpoint/model/key settings during Test Connection!
    """
    canonical = resolve_provider_id(provider_id, strict=False)
    if not canonical:
        return False
    conn = connect()
    try:
        row = conn.execute(
            """
            SELECT endpoint, model, executable_path FROM ai_provider_configs
            WHERE scope_id = ? AND profile_name = ? AND provider_id = ?
            """,
            (scope_id, profile_name, canonical),
        ).fetchone()
        if not row:
            return False
        if (row["model"] or "") != (model or ""):
            return False
        if expected_endpoint is not None and (row["endpoint"] or "") != expected_endpoint:
            return False
        if expected_executable is not None and (row["executable_path"] or "") != expected_executable:
            return False
        conn.execute(
            """
            UPDATE ai_provider_configs
            SET last_verified_at = ?, last_verified_model = ?, last_verified_status = ?,
                last_verified_error = ?, last_verified_latency_ms = ?
            WHERE scope_id = ? AND profile_name = ? AND provider_id = ?
            """,
            (
                _utc_now(),
                model or "",
                status,
                (error or "")[:500],
                int(latency_ms or 0),
                scope_id,
                profile_name,
                canonical,
            ),
        )
        conn.commit()
        return True
    finally:
        conn.close()


def resolve_effective_config(
    scope_id: str,
    profile_name: str = PROFILE_MANTIS_AI,
    *,
    provider_override: Optional[str] = None,
    model_override: Optional[str] = None,
    mask: bool = False,
) -> Dict[str, Any]:
    """Resolve the exact execution config for a profile (including Binary Lab inheritance).

    - If `profile_name == "binary_lab"` and `inherit_from_profile == "mantis_ai"` (and no explicit
      override profile is requested), resolves the active `mantis_ai` profile for the same `scope_id`.
    - If `provider_override` is explicitly given, loads THAT provider's saved config & credentials
      from the resolved profile (NEVER mixes provider B with provider A's endpoint or key!).
    """
    state = get_profile_state(scope_id, profile_name)
    source_profile = profile_name
    inherited = False

    if state["inherit_from_profile"] and state["inherit_from_profile"] in VALID_PROFILES:
        source_profile = state["inherit_from_profile"]
        source_state = get_profile_state(scope_id, source_profile)
        inherited = True
    else:
        source_state = state

    if provider_override:
        provider_id = resolve_provider_id(provider_override, strict=True)
    else:
        provider_id = source_state["active_provider"]

    cfg = get_provider_config(scope_id, source_profile, provider_id, mask=mask)
    if model_override and str(model_override).strip():
        cfg = dict(cfg)
        cfg["model"] = str(model_override).strip()

    cfg["enabled"] = bool(state["enabled"]) and bool(source_state["enabled"])
    cfg["scope_id"] = scope_id
    cfg["profile_name"] = profile_name
    cfg["resolved_profile"] = source_profile
    cfg["inherited"] = inherited
    return cfg


def migrate_legacy_storage(conn: Optional[sqlite3.Connection] = None) -> Dict[str, Any]:
    """Idempotently migrate legacy plaintext settings & credentials into encrypted scoped tables.

    Migrates:
      1. Legacy `ai_settings` flat key-value table -> `("workstation", "mantis_ai", provider)`
      2. Legacy `data/binary_lab/settings.json` AI fields -> `("workstation", "binary_lab", provider)`
      3. Legacy `~/.genesect/chatgpt/account.json` -> encrypted `oauth_tokens` for workstation `mantis_ai`

    Preserves non-AI Binary Lab settings, jobs, reports, audit logs, and intel memory.
    Scrubs plaintext API keys from legacy stores after encrypted migration succeeds.
    """
    own_conn = conn is None
    if own_conn:
        conn = connect(run_migration=False)
    report: Dict[str, Any] = {"mantis_ai": False, "binary_lab": False, "chatgpt_oauth": False}
    try:
        done = {
            row["key"]: row["value"]
            for row in conn.execute("SELECT key, value FROM ai_migration_meta").fetchall()
        }

        # 1. Legacy flat `ai_settings` table
        if not done.get("v1_mantis_ai_migrated"):
            rows = conn.execute("SELECT key, value FROM ai_settings").fetchall()
            legacy = {r["key"]: r["value"] for r in rows}
            if legacy:
                raw_pid = legacy.get("provider") or DEFAULT_PROVIDER_ID
                pid = resolve_provider_id(raw_pid, strict=False) or DEFAULT_PROVIDER_ID
                spec = get_provider_spec(pid, strict=True)
                enabled = str(legacy.get("enabled", "true")).lower() != "false"
                endpoint = str(legacy.get("endpoint") or "").strip()
                exe_path = str(legacy.get("executable_path") or "").strip()
                model = str(legacy.get("model") or "").strip()
                api_key = str(legacy.get("api_key") or "").strip()
                timeout_s = _clamp_timeout(legacy.get("timeout_seconds"), DEFAULT_TIMEOUT_SECONDS)
                max_tok = _clamp_max_tokens(legacy.get("max_output_tokens"), DEFAULT_MAX_OUTPUT_TOKENS)

                # Legacy CLI configs stored executable_path inside `endpoint`
                if spec.requires_executable:
                    if not exe_path and endpoint and not endpoint.startswith(("http://", "https://")):
                        exe_path = endpoint
                    endpoint = ""
                elif not spec.requires_endpoint:
                    endpoint = ""
                    exe_path = ""

                now = _utc_now()
                # Only insert if new tables don't already have workstation mantis_ai configured
                existing_state = conn.execute(
                    "SELECT 1 FROM ai_profile_state WHERE scope_id = ? AND profile_name = ?",
                    (SCOPE_WORKSTATION, PROFILE_MANTIS_AI),
                ).fetchone()
                if not existing_state:
                    conn.execute(
                        """
                        INSERT INTO ai_profile_state
                            (scope_id, profile_name, active_provider, enabled, inherit_from_profile, updated_at)
                        VALUES (?, ?, ?, ?, '', ?)
                        """,
                        (SCOPE_WORKSTATION, PROFILE_MANTIS_AI, pid, 1 if enabled else 0, now),
                    )
                existing_cfg = conn.execute(
                    "SELECT 1 FROM ai_provider_configs WHERE scope_id = ? AND profile_name = ? AND provider_id = ?",
                    (SCOPE_WORKSTATION, PROFILE_MANTIS_AI, pid),
                ).fetchone()
                if not existing_cfg:
                    conn.execute(
                        """
                        INSERT INTO ai_provider_configs
                            (scope_id, profile_name, provider_id, endpoint, model, executable_path,
                             timeout_seconds, max_output_tokens, extra_json, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
                        """,
                        (SCOPE_WORKSTATION, PROFILE_MANTIS_AI, pid, endpoint, model, exe_path, timeout_s, max_tok, now),
                    )
                if api_key and api_key != MASK and spec.accepts_api_key:
                    if not _has_credential_conn(conn, SCOPE_WORKSTATION, PROFILE_MANTIS_AI, pid, CRED_API_KEY):
                        _save_credential_conn(conn, SCOPE_WORKSTATION, PROFILE_MANTIS_AI, pid, CRED_API_KEY, api_key)
                # Scrub plaintext api_key from legacy table
                if api_key:
                    conn.execute("UPDATE ai_settings SET value = '' WHERE key = 'api_key'")
                report["mantis_ai"] = True
            conn.execute(
                "INSERT OR REPLACE INTO ai_migration_meta(key, value) VALUES('v1_mantis_ai_migrated', ?)",
                (_utc_now(),),
            )

        # 2. Legacy `data/binary_lab/settings.json` (only when using default production DB or explicit path)
        bl_path = Path(os.environ.get("MANTIS_BINARY_LAB_SETTINGS") or LEGACY_BINARY_LAB_SETTINGS)
        if not done.get("v1_binary_lab_migrated") and (
            os.environ.get("MANTIS_BINARY_LAB_SETTINGS") or get_db_path() == DEFAULT_AI_DB_PATH
        ):
            if bl_path.exists():
                try:
                    bl_data = json.loads(bl_path.read_text(encoding="utf-8"))
                except Exception:
                    bl_data = {}
                if isinstance(bl_data, dict):
                    use_mantis = bool(bl_data.get("use_mantis_ai", True))
                    raw_pid = bl_data.get("provider") or DEFAULT_PROVIDER_ID
                    pid = resolve_provider_id(raw_pid, strict=False) or DEFAULT_PROVIDER_ID
                    spec = get_provider_spec(pid, strict=True)
                    endpoint = str(bl_data.get("api_url") or bl_data.get("endpoint") or "").strip()
                    model = str(bl_data.get("model") or "").strip()
                    exe_path = str(bl_data.get("executable") or bl_data.get("executable_path") or "").strip()
                    api_key = str(bl_data.get("api_key") or "").strip()
                    if not spec.requires_endpoint:
                        endpoint = ""
                    if not spec.requires_executable:
                        exe_path = ""
                    now = _utc_now()
                    existing_bl_state = conn.execute(
                        "SELECT 1 FROM ai_profile_state WHERE scope_id = ? AND profile_name = ?",
                        (SCOPE_WORKSTATION, PROFILE_BINARY_LAB),
                    ).fetchone()
                    if not existing_bl_state:
                        conn.execute(
                            """
                            INSERT INTO ai_profile_state
                                (scope_id, profile_name, active_provider, enabled, inherit_from_profile, updated_at)
                            VALUES (?, ?, ?, 1, ?, ?)
                            """,
                            (
                                SCOPE_WORKSTATION,
                                PROFILE_BINARY_LAB,
                                pid,
                                PROFILE_MANTIS_AI if use_mantis else "",
                                now,
                            ),
                        )
                    if (endpoint or model or exe_path or api_key) and not conn.execute(
                        "SELECT 1 FROM ai_provider_configs WHERE scope_id = ? AND profile_name = ? AND provider_id = ?",
                        (SCOPE_WORKSTATION, PROFILE_BINARY_LAB, pid),
                    ).fetchone():
                        conn.execute(
                            """
                            INSERT INTO ai_provider_configs
                                (scope_id, profile_name, provider_id, endpoint, model, executable_path,
                                 timeout_seconds, max_output_tokens, extra_json, updated_at)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, '{}', ?)
                            """,
                            (
                                SCOPE_WORKSTATION,
                                PROFILE_BINARY_LAB,
                                pid,
                                endpoint,
                                model,
                                exe_path,
                                DEFAULT_TIMEOUT_SECONDS,
                                DEFAULT_MAX_OUTPUT_TOKENS,
                                now,
                            ),
                        )
                    if api_key and api_key != MASK and spec.accepts_api_key:
                        if not _has_credential_conn(conn, SCOPE_WORKSTATION, PROFILE_BINARY_LAB, pid, CRED_API_KEY):
                            _save_credential_conn(conn, SCOPE_WORKSTATION, PROFILE_BINARY_LAB, pid, CRED_API_KEY, api_key)
                    # Scrub plaintext api_key from settings.json while keeping all non-AI RE tool settings intact
                    changed_json = False
                    for secret_field in ("api_key", "fallback_api_key"):
                        if bl_data.get(secret_field):
                            bl_data[secret_field] = ""
                            changed_json = True
                    if changed_json:
                        try:
                            tmp = str(bl_path) + ".migrating"
                            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                                json.dump(bl_data, fh, indent=2)
                            os.replace(tmp, bl_path)
                        except OSError as exc:
                            logger.warning("Could not scrub plaintext key from binary_lab settings.json: %s", exc)
                    report["binary_lab"] = True
            conn.execute(
                "INSERT OR REPLACE INTO ai_migration_meta(key, value) VALUES('v1_binary_lab_migrated', ?)",
                (_utc_now(),),
            )

        # 3. Legacy `~/.genesect/chatgpt/account.json` -> encrypted workstation OAuth store
        if not done.get("v1_chatgpt_oauth_migrated") and (
            os.environ.get("MANTIS_LEGACY_CHATGPT_ACCOUNT") or get_db_path() == DEFAULT_AI_DB_PATH
        ):
            legacy_oauth_path = Path(
                os.environ.get("MANTIS_LEGACY_CHATGPT_ACCOUNT")
                or (Path.home() / ".genesect" / "chatgpt" / "account.json")
            )
            if legacy_oauth_path.exists():
                try:
                    tok = json.loads(legacy_oauth_path.read_text(encoding="utf-8"))
                    if isinstance(tok, dict) and (tok.get("access_token") or tok.get("refresh_token")):
                        if not _has_credential_conn(
                            conn, SCOPE_WORKSTATION, PROFILE_MANTIS_AI, "chatgpt_oauth", CRED_OAUTH_TOKENS
                        ):
                            _save_credential_conn(
                                conn,
                                SCOPE_WORKSTATION,
                                PROFILE_MANTIS_AI,
                                "chatgpt_oauth",
                                CRED_OAUTH_TOKENS,
                                json.dumps(tok, sort_keys=True),
                            )
                            report["chatgpt_oauth"] = True
                except Exception as exc:
                    logger.warning("Could not migrate legacy ChatGPT OAuth token file: %s", exc)
            conn.execute(
                "INSERT OR REPLACE INTO ai_migration_meta(key, value) VALUES('v1_chatgpt_oauth_migrated', ?)",
                (_utc_now(),),
            )

        conn.commit()
    finally:
        if own_conn:
            conn.close()
    return report
