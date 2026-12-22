"""Shared IOC regexes and defang/refang helpers used across MANTIS AI & threat modules."""
from __future__ import annotations

import re

HASH_RE = re.compile(
    r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{96}\b|\b[a-fA-F0-9]{128}\b"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\b")
URL_RE = re.compile(r"\bhttps?://[^\s\"'<>]+", re.I)


def defang_ioc(value: str) -> str:
    """Safely defang URLs, domains, and IPv4 addresses for analyst reports."""
    s = str(value or "").strip()
    if not s:
        return ""
    s = re.sub(r"^https://", "hxxps://", s, flags=re.I)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.I)
    if "." in s and not re.fullmatch(r"[a-fA-F0-9]{32,128}", s):
        s = s.replace(".", "[.]")
    return s


def refang_ioc(value: str) -> str:
    """Restore defanged IOC strings back to canonical form."""
    s = str(value or "").strip()
    if not s:
        return ""
    s = re.sub(r"^hxxps://", "https://", s, flags=re.I)
    s = re.sub(r"^hxxp://", "http://", s, flags=re.I)
    s = s.replace("[.]", ".").replace("(.)", ".").replace("[:]", ":")
    return s
