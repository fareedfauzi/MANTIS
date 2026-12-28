"""Shared backend-enforced secret redaction for social intelligence modules (Telegram, Discord, X)."""
from __future__ import annotations

import re
from typing import Any

# Telegram bot token: <6-15 digits>:<30-50 url-safe token chars>
TG_BOT_TOKEN_RE = re.compile(r"\b(\d{6,15}):([A-Za-z0-9_-]{30,50})\b")

# Discord webhook URL: https://[canary.|ptb.]discord[app].com/api[/vN]/webhooks/<id>/<secret>
DISCORD_WEBHOOK_RE = re.compile(
    r"(https?://(?:(?:canary|ptb)\.)?discord(?:app)?\.com/api(?:/v\d+)?/webhooks/\d+/)([A-Za-z0-9_-]{20,})",
    re.IGNORECASE,
)

# Discord bot/user token format (3 dot-separated base64-like segments)
DISCORD_TOKEN_RE = re.compile(r"\b([MN][A-Za-z\d]{23,28}\.[\w-]{6}\.[\w-]{27,45})\b")

# Generic Authorization Bearer token
BEARER_TOKEN_RE = re.compile(r"\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b", re.IGNORECASE)


def redact_text(value: Any) -> str:
    """Redact authentication tokens and webhook secrets from arbitrary text."""
    text = "" if value is None else str(value)
    if not text:
        return ""
    text = DISCORD_WEBHOOK_RE.sub(r"\1[REDACTED]", text)
    text = TG_BOT_TOKEN_RE.sub(r"\1:[REDACTED]", text)
    text = DISCORD_TOKEN_RE.sub("[REDACTED_DISCORD_TOKEN]", text)
    text = BEARER_TOKEN_RE.sub(r"\1[REDACTED]", text)
    return text


def redact_obj(obj: Any) -> Any:
    """Recursively redact sensitive authentication values across strings, lists, and dicts."""
    if isinstance(obj, str):
        return redact_text(obj)
    if isinstance(obj, list):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, tuple):
        return [redact_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v) for k, v in obj.items()}
    return obj


def contains_secret(value: Any) -> bool:
    """Return True if text appears to contain an unredacted Telegram/Discord/Bearer secret."""
    text = "" if value is None else str(value)
    return bool(
        DISCORD_WEBHOOK_RE.search(text)
        or TG_BOT_TOKEN_RE.search(text)
        or DISCORD_TOKEN_RE.search(text)
        or BEARER_TOKEN_RE.search(text)
    )
