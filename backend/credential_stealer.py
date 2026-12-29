"""Credential Stealer Intelligence & Harvester module for MANTIS.

Capabilities:
- Local folder / file scanner (recursive .txt, .log, .csv, .zip/.rar/.7z) with native Windows folder picker.
- Telegram channel & external cloud link harvester (Pixeldrain, GoFile, MediaFire, Mega, direct URLs)
  with automatic password extraction from message captions and ephemeral archive cleanup.
- Weekly automated scheduler daemon (configurable day & UTC hour) + on-demand full sync.
- Plaintext password vault storage in SQLite (with SHA-256 deduplication hash, victim telemetry,
  and corporate watchlist hit detection).
- Built-in high-speed stealer & combo parsers + AI Agent Parser Studio that synthesizes and tests
  Python named-group regexes on unrecognized .txt log formats via MANTIS AI (with heuristic fallback).
"""
import asyncio
import csv
import hashlib
import io
import hmac
import sys
import zlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.parse
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple

import requests

import deployment_config

logger = logging.getLogger("mantis.credential_stealer")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
CS_DB_PATH = os.environ.get("MANTIS_CS_DB") or os.path.join(DATA_DIR, "credential_stealer.db")
STAGING_TEMP_DIR = os.path.join(DATA_DIR, "cs_staging_tmp")
DISK_FLOOR_BYTES = 2 * 1024 * 1024 * 1024
TG_BATCH_SIZE = 100
TEXT_EXTS = (".txt", ".log", ".csv")
ARCHIVE_EXTS = (".zip", ".rar", ".7z")
SYSINFO_FILENAMES = {"system.txt", "userinformation.txt", "information.txt", "info.txt"}
MAX_EXTRACT_BYTES = 4 * 1024 * 1024 * 1024
MAX_EXTRACT_FILES = 100_000
MAX_ARCHIVE_DEPTH = 3
MAX_UPLOAD_BYTES = int(os.environ.get("MANTIS_CS_MAX_UPLOAD_MB") or 2048) * 1024 * 1024
MAX_PATTERN_CHARS = 4000
MAX_SAMPLE_CHARS = 200_000
PATTERN_TIMEOUT_S = 4
MAX_LINE_CHARS = 4096
MAX_AI_PARSERS_PER_RUN = 5
PASSWORD_MASK = "••••••••"
NO_SOURCES_MESSAGE = "No active sources configured. Scheduled synchronization is inactive."
_URL_GROUPS = {"url", "host", "domain"}
_USER_GROUPS = {"username", "user", "email", "login"}
_PASS_GROUPS = {"password", "pass", "pwd"}
_HOSTNAME_RE = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+(?:xn--[a-z0-9-]{2,59}|[a-z]{2,24})")


class TelegramSyncStopped(Exception):
    """A channel sync was stopped by an analyst."""


class DuplicateError(ValueError):
    """The item already exists or the work is already running."""


class ArchiveLimitError(ValueError):
    """An archive exceeds the extraction limits."""


WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
COMMON_ARCHIVE_PASSWORDS = [
    "", "infected", "1234", "123456", "virus", "malware", "pass", "password", "123", "12345",
]

DEFAULT_SETTINGS = {
    "weekly_enabled": "true",
    "weekly_day": "Sunday",
    "weekly_hour_utc": "2",
    "auto_ai_parse": "true",
    "ephemeral_delete_archives": "true",
    "delete_after_parse": "false",
    "max_archive_mb": "250",
    "max_files_per_sync": "200",
    "extra_extensions": ".json,.sql,.db,.tar,.gz,.tgz",
    "last_weekly_run": "",
}

_CREDENTIALS_COLUMNS_SQL = """(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
    url TEXT NOT NULL DEFAULT '',
    username TEXT NOT NULL DEFAULT '' COLLATE NOCASE,
    email TEXT NOT NULL DEFAULT '',
    password_plain TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL DEFAULT '',
    stealer_family TEXT NOT NULL DEFAULT 'Unknown',
    victim_ip TEXT NOT NULL DEFAULT '',
    victim_country TEXT NOT NULL DEFAULT '',
    victim_os TEXT NOT NULL DEFAULT '',
    victim_hwid TEXT NOT NULL DEFAULT '',
    source_type TEXT NOT NULL DEFAULT 'local',
    source_name TEXT NOT NULL DEFAULT '',
    file_name TEXT NOT NULL DEFAULT '',
    parser_name TEXT NOT NULL DEFAULT '',
    matched_watchlist INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    sightings INTEGER NOT NULL DEFAULT 1,
    UNIQUE(domain, username, password_hash)
)"""

_CREDENTIALS_INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_cs_creds_domain ON cs_credentials(domain);
CREATE INDEX IF NOT EXISTS idx_cs_creds_email ON cs_credentials(email);
CREATE INDEX IF NOT EXISTS idx_cs_creds_user ON cs_credentials(username);
CREATE INDEX IF NOT EXISTS idx_cs_creds_family ON cs_credentials(stealer_family);
CREATE INDEX IF NOT EXISTS idx_cs_creds_watchlist ON cs_credentials(matched_watchlist);
CREATE INDEX IF NOT EXISTS idx_cs_creds_seen ON cs_credentials(last_seen DESC);
CREATE INDEX IF NOT EXISTS idx_cs_creds_source ON cs_credentials(source_name);
CREATE INDEX IF NOT EXISTS idx_cs_creds_source_type ON cs_credentials(source_type);
"""

SCHEMA_SQL = f"""
CREATE TABLE IF NOT EXISTS cs_credentials {_CREDENTIALS_COLUMNS_SQL};
{_CREDENTIALS_INDEXES_SQL}

CREATE TABLE IF NOT EXISTS cs_sources_local (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    folder_path TEXT NOT NULL UNIQUE,
    label TEXT NOT NULL DEFAULT '',
    recursive INTEGER NOT NULL DEFAULT 1,
    auto_weekly INTEGER NOT NULL DEFAULT 1,
    delete_after_parse INTEGER NOT NULL DEFAULT 0,
    last_scanned_at TEXT DEFAULT '',
    files_scanned INTEGER NOT NULL DEFAULT 0,
    total_creds INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'ready',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cs_sources_tg (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    title TEXT NOT NULL DEFAULT '',
    download_mode TEXT NOT NULL DEFAULT 'all',
    max_messages INTEGER NOT NULL DEFAULT 0,
    last_message_id INTEGER NOT NULL DEFAULT 0,
    last_synced_at TEXT DEFAULT '',
    total_creds INTEGER NOT NULL DEFAULT 0,
    files_downloaded INTEGER NOT NULL DEFAULT 0,
    messages_read INTEGER NOT NULL DEFAULT 0,
    messages_remaining INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'idle',
    last_error TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cs_parsers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    stealer_family TEXT NOT NULL DEFAULT 'Generic',
    mode TEXT NOT NULL DEFAULT 'block_regex',
    pattern TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    sample_text TEXT NOT NULL DEFAULT '',
    is_builtin INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    matches_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cs_unparsed_queue (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    file_path TEXT NOT NULL,
    file_name TEXT NOT NULL,
    source_name TEXT NOT NULL DEFAULT '',
    sample_snippet TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    suggested_parser_json TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cs_watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL DEFAULT 'domain',
    value TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    hits_count INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cs_watchlist_matches (
    watchlist_id INTEGER NOT NULL,
    credential_id INTEGER NOT NULL,
    PRIMARY KEY (watchlist_id, credential_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_cs_wl_matches_cred ON cs_watchlist_matches(credential_id);

CREATE TABLE IF NOT EXISTS cs_jobs (
    id TEXT PRIMARY KEY,
    job_type TEXT NOT NULL,
    source_label TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'running',
    files_processed INTEGER NOT NULL DEFAULT 0,
    files_total INTEGER NOT NULL DEFAULT 0,
    files_downloaded INTEGER NOT NULL DEFAULT 0,
    files_skipped INTEGER NOT NULL DEFAULT 0,
    messages_remaining INTEGER NOT NULL DEFAULT 0,
    creds_found INTEGER NOT NULL DEFAULT 0,
    creds_new INTEGER NOT NULL DEFAULT 0,
    unparsed_files INTEGER NOT NULL DEFAULT 0,
    current_file TEXT NOT NULL DEFAULT '',
    stage TEXT NOT NULL DEFAULT '',
    stage_detail TEXT NOT NULL DEFAULT '',
    progress REAL,
    log_lines TEXT NOT NULL DEFAULT '[]',
    error_msg TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT ''
);

CREATE TABLE IF NOT EXISTS cs_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""

_RESERVED_LABELS = {
    "url", "host", "hostname", "username", "user", "user name", "userid", "user id",
    "login", "mail", "email", "password", "pass", "passwd", "pwd", "secret",
    "soft", "software", "browser", "application", "program", "profile", "app",
    "null", "none", "undefined", "unknown", "[not_saved]",
}


def _is_dangerous_catchall_regex(pattern: str) -> bool:
    """Detects dangerous catch-all regexes that match arbitrary non-empty lines without delimiters or key labels."""
    if not pattern:
        return True
    p = pattern.strip()
    p_no_classes = re.sub(r"\[\^?[^\]]*\]", "", p)
    p_no_names = re.sub(r"\(\?P<[a-zA-Z0-9_]+>", "", p_no_classes)
    has_newline_transition = bool(re.search(r"\\n|\n", p_no_classes))
    has_key_markers = bool(re.search(r"(?:url|host|user|login|pass|mail|email|account|web|soft|browser)\b", p_no_names, flags=re.I))
    # If the regex spans multiple lines without having any literal key markers outside character classes, it is a dangerous catch-all
    return has_newline_transition and not has_key_markers


# Runs an untrusted pattern in a throwaway interpreter so a pathological regex
# can be killed. `re` holds the GIL, so the same pattern would freeze the server.
_PATTERN_CHECK_SCRIPT = """
import json, re, sys
job = json.load(sys.stdin)
rx = re.compile(job["pattern"], job["flags"])
for text in job["texts"]:
    if job["lines"]:
        for line in text.splitlines():
            rx.search(line.strip())
    else:
        for _ in rx.finditer(text):
            pass
"""


def _pattern_flags(mode: str) -> int:
    return re.MULTILINE if mode == "line_regex" else (re.MULTILINE | re.DOTALL)


def _validate_parser_pattern(pattern: str, mode: str, texts: List[str]) -> None:
    """Rejects patterns that are invalid, cannot yield credentials, or do not finish quickly on `texts`."""
    if not pattern or not pattern.strip():
        raise ValueError("Regex pattern cannot be empty.")
    if len(pattern) > MAX_PATTERN_CHARS:
        raise ValueError(f"Regex pattern is too long (limit {MAX_PATTERN_CHARS:,} characters).")
    try:
        groups = set(re.compile(pattern, _pattern_flags(mode)).groupindex)
    except (re.error, RecursionError, OverflowError) as exc:
        raise ValueError(f"Invalid regular expression: {exc}") from None
    if not groups & _PASS_GROUPS or not groups & (_USER_GROUPS | _URL_GROUPS):
        raise ValueError("The pattern needs named groups: (?P<password>...) and at least one of (?P<username>...) or (?P<url>...).")
    job = {"pattern": pattern, "flags": int(_pattern_flags(mode)), "lines": mode == "line_regex", "texts": texts}
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-S", "-c", _PATTERN_CHECK_SCRIPT],
            input=json.dumps(job).encode("ascii"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=PATTERN_TIMEOUT_S, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        raise ValueError("The pattern takes too long to run. Simplify nested or repeated wildcards.") from None
    if proc.returncode != 0:
        raise ValueError("The pattern could not be run safely.")


def _stress_texts(sample: str) -> List[str]:
    """Inputs that expose catastrophic backtracking before a pattern is saved."""
    return [sample, "\n" * 3000, "a" * 3000, "a:" * 1500, "a " * 1500 + "\n", "https://" + "a." * 1500, "URL: a\n" * 400, "a@a." * 800]


_SECRET_LABELS = ("url", "host", "site", "web", "domain", "link", "origin", "server", "portal", "target", "user", "login",
                  "mail", "account", "nick", "pass", "pwd", "secret", "pin", "token", "key", "soft", "browser", "app",
                  "program", "profile", "country", "hwid")


def redact_evidence(text: str) -> str:
    """Replaces every value in a log excerpt with a same-shaped placeholder.

    Labels and separators survive, so parsers can still be written and tested
    against the result, but no account, secret, or host from the evidence does.
    """
    label_re = re.compile(r"^(\s*)([^\W\d_][\w \-]{0,28}?)(\s*[:=]\s*)(?=\S|$)")
    lines = (text or "").splitlines()
    seen: Dict[str, int] = {}
    for line in lines:
        m = label_re.match(line)
        if m:
            seen[m.group(2).lower()] = seen.get(m.group(2).lower(), 0) + 1

    def shape(m: "re.Match[str]") -> str:
        tok = m.group(0)
        low = tok.lower()
        if "://" in low:
            return low.split("://", 1)[0] + "://example.com/login" if low.split("://", 1)[0] in ("http", "https", "ftp", "android") else "https://example.com/login"
        if "@" in tok and "." in tok.rsplit("@", 1)[-1]:
            return "user@example.com"
        if re.fullmatch(r"(?:[\w-]+\.)+[a-z]{2,}(?:/\S*)?", low):
            return "example.com"
        return "".join("0" if ch.isdigit() else ("X" if ch.isupper() else "x") if ch.isalpha() else ch for ch in tok)

    token_re = re.compile(r"[A-Za-z]{2,10}://[^\s|;,\t:]+(?::\d+(?=[/\s|;,\t:]|$))?[^\s|;,\t:]*|[^\s|;,\t:=]+")
    out = []
    for line in lines:
        m = label_re.match(line)
        prefix = ""
        if m:
            label = m.group(2).lower()
            if any(k in label for k in _SECRET_LABELS) or seen[label] >= 3:
                prefix, line = line[:m.end()], line[m.end():]
        out.append(prefix + token_re.sub(shape, line))
    return "\n".join(out)


def _redacted_matches(matches: List[Dict[str, Any]], limit: int) -> List[Dict[str, Any]]:
    """Parser previews never return secrets."""
    return [{**m, "password_plain": PASSWORD_MASK, "password_masked": True} for m in matches[:limit]]


def preview_parser(sample_text: str, pattern: str, mode: str = "block_regex", stealer_family: str = "Custom") -> Dict[str, Any]:
    """Analyst-facing parser test: bounded input, bounded time, masked output."""
    sample = sample_text or ""
    if not sample.strip():
        raise ValueError("Paste sample text to test the pattern against.")
    if len(sample) > MAX_SAMPLE_CHARS:
        raise ValueError(f"Sample text is too long (limit {MAX_SAMPLE_CHARS:,} characters).")
    _validate_parser_pattern(pattern, mode, [sample])
    result = test_parser_pattern(sample, pattern, mode, stealer_family)
    result["matches"] = _redacted_matches(result["matches"], 50)
    return result


ORDER_AGNOSTIC_PARSER = "Order-Agnostic Stealer Parser"

BUILTIN_PARSERS = [
    {
        "name": "Standard Stealer Block (RedLine / Lumma / Vidar / Stealc / MetaStealer)",
        "stealer_family": "Stealer Log",
        "mode": "block_regex",
        "pattern": (
            r"(?im)^[ \t]*(?:url|host|hostname|origin|action_url|web|website|site|target|uri|portal|link)\s*[:=]\s*(?P<url>[^\s\r\n]+)"
            r"(?:\r?\n\s*(?:soft(?:ware)?|browser|application|program|profile)\s*[:=][^\r\n]*)?"
            r"\r?\n\s*(?:user(?:\s*name)?|userid|login|mail|email|account)\s*[:=]\s*(?P<username>[^\r\n]*)"
            r"\r?\n\s*(?:pass(?:word)?|passwd|pwd|secret)\s*[:=][ \t]*(?P<password>[^\r\n]+)"
            r"(?:\r?\n\s*(?:soft(?:ware)?|browser|application|program|profile)\s*[:=][^\r\n]*)?"
        ),
        "description": "Multi-line stealer Password.txt blocks with URL/Host, Username/Login, Password, and optional Soft/Browser line.",
        "sample_text": "URL: https://portal.example.com/login\nUsername: alice@example.com\nPassword: P@ssword123!\nApplication: Chrome",
    },
    {
        "name": "Order-Agnostic Stealer Parser",
        "stealer_family": "Stealer Log",
        "mode": "block_regex",
        "pattern": (
            r"(?im)^[ \t]*(?:url|host|hostname|origin|web|website|site|target|portal|link)\s*[:=]\s*(?P<url>[^\s\r\n]+)"
            r"(?:\r?\n[^\r\n]{0,200}){0,4}?\r?\n\s*"
            r"(?:user(?:\s*name)?|userid|login|mail|email|account)\s*[:=]\s*(?P<username>[^\r\n]*)"
            r"(?:\r?\n[^\r\n]{0,200}){0,4}?\r?\n\s*"
            r"(?:pass(?:word)?|passwd|pwd|secret)\s*[:=][ \t]*(?P<password>[^\r\n]+)"
        ),
        "description": "Comprehensive order-agnostic stealer parser handling all header orderings, separators, and banner lines.",
        "sample_text": "URL: https://portal.example.com/login\nUsername: alice@example.com\nPassword: P@ssword123!",
    },
    {
        "name": "RedLine / Vidar / CocCoc Block (Soft First)",
        "stealer_family": "RedLine",
        "mode": "block_regex",
        "pattern": (
            r"(?im)^[ \t]*(?:soft(?:ware)?|browser|application|program|profile)\s*[:=][^\r\n]*"
            r"\r?\n\s*(?:host|url|hostname|origin|web|website|site|target|uri|portal|link)\s*[:=]\s*(?P<url>[^\s\r\n]+)"
            r"(?:\r?\n[^\r\n]{0,160}){0,3}?\r?\n\s*"
            r"(?:login|user(?:\s*name)?|userid|mail|email|account)\s*[:=]\s*(?P<username>[^\r\n]*)"
            r"(?:\r?\n[^\r\n]{0,160}){0,3}?\r?\n\s*"
            r"(?:pass(?:word)?|passwd|pwd|secret)\s*[:=][ \t]*(?P<password>[^\r\n]+)"
        ),
        "description": "Multi-line stealer logs with Soft/Browser line first, followed by Host/URL, Login, and Password.",
        "sample_text": "Soft: Google Chrome (Default)\nHost: https://example.com\nLogin: admin\nPassword: SecretPassword123",
    },
    {
        "name": "Raccoon / Mars / Meta Stealer Block",
        "stealer_family": "Raccoon / Meta",
        "mode": "block_regex",
        "pattern": (
            r"(?im)^[ \t]*(?:Host|URL|Web|Website|Server|Origin|Target|URI|Portal)\s*[:=]\s*(?P<url>[^\s\r\n]+)"
            r"(?:\r?\n[^\r\n]{0,160}){0,3}?\r?\n\s*"
            r"(?:Login|User(?:\s*Name)?|UserId|Account|Email)\s*[:=]\s*(?P<username>[^\r\n]*)"
            r"\r?\n\s*(?:Password|Passwd|Pass|Pwd|Secret)\s*[:=][ \t]*(?P<password>[^\r\n]+)"
        ),
        "description": "Flexible multi-line blocks where metadata lines sit between Host/URL and Login/Password.",
        "sample_text": "Host: https://vpn.acme.org\nBrowser: Chrome Default\nLogin: jdoe\nPassword: Secret99!",
    },
    {
        "name": "Standard Colon ULP (http(s)://url:user:pass)",
        "stealer_family": "ULP Combo",
        "mode": "line_regex",
        "pattern": (
            r"^(?P<url>(?:https?://)?[a-zA-Z0-9.-]+(?::\d+)?(?:/[^:\r\n]*)?):(?P<username>[^:\r\n]+):(?P<password>[^\r\n]+)$"
        ),
        "description": "Single-line URL:USER:PASS format with standard colon delimiters, supporting lines with or without http(s):// protocol prefix.",
        "sample_text": "https://sso.corp.com/auth:bob@corp.com:Winter2026!\nsite.com/login:bob@corp.com:Winter2026!",
    },
    {
        "name": "ULP Combo List (url:user:pass / pipe / tab)",
        "stealer_family": "ULP Combo",
        "mode": "line_regex",
        "pattern": (
            r"^(?P<url>(?:https?://|android://|ftp://)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:/[^\s:|;\t]*)?)"
            r"(?:[ \t]*[|;\t][ \t]*|:)(?P<username>[^:|;\t\r\n]{1,160})(?:[ \t]*[|;\t][ \t]*|:)(?P<password>[^\r\n]{1,256})$"
        ),
        "description": "Single-line ULP combo format separated by :, |, ;, or Tab.",
        "sample_text": "https://sso.corp.com/auth:bob@corp.com:Winter2026!",
    },
    {
        "name": "Reversed ULP Combo (user:pass:url)",
        "stealer_family": "ULP Combo",
        "mode": "line_regex",
        "pattern": (
            r"^(?P<username>(?!https?://|android://|ftp://)[^:|;\t\r\n]{1,160})"
            r"(?:[ \t]*[|;\t][ \t]*|:)(?P<password>[^:|;\t\r\n]{1,256})"
            r"(?:[ \t]*[|;\t][ \t]*|:)(?P<url>(?:https?://|android://|ftp://)?[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}(?::\d+)?(?:/[^\s\r\n]*)?)$"
        ),
        "description": "Single-line reversed combo format (username:password:url or email|password|domain).",
        "sample_text": "bob@corp.com:Winter2026!:https://sso.corp.com/auth",
    },
    {
        "name": "Email:Password Combo",
        "stealer_family": "Email Combo",
        "mode": "line_regex",
        "pattern": (
            r"^(?P<username>[a-zA-Z0-9_.+-]+@(?P<url>[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+))"
            r"(?:[ \t]*[|;\t][ \t]*|:)(?P<password>[^\r\n]{1,256})$"
        ),
        "description": "Standard email:password or email|password combo lists (infers domain from email).",
        "sample_text": "admin@target-domain.io:SummerPass#42",
    },
    {
        "name": "Generic Account Combo (username:password)",
        "stealer_family": "Account Combo",
        "mode": "line_regex",
        "pattern": (
            r"^(?P<username>(?!(?:https?|android|ftp)://)"
            r"(?!(?i:url|host|hostname|origin|web|website|site|target|targetsite|soft|software|browser|application|program|profile|user|username|userid|login|mail|email|account|accountid|pass|password|passwd|pwd|secret|secretpass|ip|os|country|hwid|uid|build|location|geo|server|port|note|comment|date|time)[ \t]*[:|;\t])"
            r"(?:[a-zA-Z0-9_.-]+\\)?[^\s:|;\t/]{1,120})"
            r"(?:[ \t]*[|;\t][ \t]*|:(?!\s))(?P<password>[^\s:|;\t\r\n][^:|;\t\r\n]{0,255})$"
        ),
        "description": "Two-column username:password or domain\\user:password combo lists without URLs.",
        "sample_text": "CORP\\jdoe:WinterPass#2026",
    },
    {
        "name": "Key-Value Inline (url=... user=... pass=...)",
        "stealer_family": "KV Inline",
        "mode": "line_regex",
        "pattern": (
            r"(?i)(?:url|host|site|target|website|uri)\s*[:=]\s*(?P<url>\S+)[\s,|;]+"
            r"(?:user(?:\s*name)?|userid|login|email)\s*[:=]\s*(?P<username>[^\s,|;]+)[\s,|;]+"
            r"(?:pass(?:word)?|passwd|pwd|secret)\s*[:=]\s*(?P<password>\S+)"
        ),
        "description": "Single-line key-value pairs separated by spaces, commas, or pipes.",
        "sample_text": "url=https://mail.example.net | user=support | pass=Tr0ub4dor&3",
    },
]

PASSWORD_HINT_RE = re.compile(
    r"(?:pass(?:word)?|pwd|passphrase|key|code|parol|пароль)\s*[:=\-]?\s*[`\"']?([^\s\r\n<>\"'`]{2,48})",
    re.IGNORECASE,
)
URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'\])]+", re.IGNORECASE)
NON_CRED_FILENAMES = {
    "system.txt", "userinformation.txt", "information.txt", "info.txt",
    "readme.txt", "domaindetects.txt", "installedprograms.txt",
    "processlist.txt", "processes.txt", "process.txt", "clipboard.txt",
    "screenshot.jpg", "screenshot.png", "screen.png", "screen.jpg",
    "hardware.txt", "software.txt", "softwares.txt", "installedbrowsers.txt",
    "installedsoftware.txt", "importantautofills.txt", "tokens.txt",
    "autofills.txt", "creditcards.txt", "desktop.ini", "thumbs.db",
    "brute.txt", "rdx.txt",
}
NON_CRED_DIRNAMES = {
    "autofills", "cookies", "creditcards", "filegrabber", "discord",
    "steam", "wallets", "telegram", "history", "downloads",
    "googleaccounts", "important files", "important_files",
}
PASSWORD_FILENAME_KEYWORDS = {
    "passwords.txt", "password.txt", "all passwords.txt",
    "all_passwords.txt", "allpasswords.txt", "all-passwords.txt",
    "credentials.txt", "creds.txt",
}


def _is_password_filename(filename: str) -> bool:
    """Robust matcher for stealer password files (e.g. 'All Passwords.txt', 'Passwords.txt', 'all_passwords.txt')."""
    fn = os.path.basename(filename or "").strip().lower()
    if not fn:
        return False
    if fn in PASSWORD_FILENAME_KEYWORDS:
        return True
    stem, ext = os.path.splitext(fn)
    if ext not in (".txt", ".log", ""):
        return False
    clean_stem = re.sub(r"[\s_\-]+", "", stem)
    return clean_stem in {
        "passwords", "password", "allpasswords", "allpassword", "pass", "allpass",
        "creds", "credentials", "allcreds", "allcredentials", "logins", "alllogins",
    } or clean_stem.endswith("passwords") or clean_stem.startswith("passwords")


def _is_non_cred_filename(filename: str) -> bool:
    fn = (filename or "").lower()
    if _is_password_filename(fn):
        return False
    return fn in NON_CRED_FILENAMES or fn.startswith(("cookies", "autofill", "history", "credit", "cc_", "process", "installed"))


def _is_non_cred_path(path: str) -> bool:
    norm = os.path.normpath(path).replace("\\", "/").lower()
    parts = norm.split("/")
    for part in parts[:-1]:
        if part in NON_CRED_DIRNAMES:
            return True
    return _is_non_cred_filename(parts[-1])

_scheduler_thread: Optional[threading.Thread] = None
_sync_all_lock = threading.Lock()
_scheduler_lock = threading.Lock()
_db_init_lock = threading.Lock()
_db_initialized = ""  # path of the database that is ready


def now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def connect_db() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(CS_DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=60000")
    except sqlite3.Error:
        pass
    return conn


def _migrate_and_dedup_credentials(conn: sqlite3.Connection) -> None:
    """Upgrades legacy cs_credentials schema and deduplicates existing rows by (domain, username, password_hash)."""
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='cs_credentials'"
    ).fetchone()
    ddl = (row[0] if row else "") or ""
    ddl_compact = re.sub(r"\s+", "", ddl).upper()
    if "UNIQUE(DOMAIN,USERNAME,PASSWORD_HASH)" in ddl_compact:
        return

    logger.info("Migrating cs_credentials to deduplicated UNIQUE(domain, username, password_hash) schema...")
    conn.execute("DROP TABLE IF EXISTS cs_credentials_dedup")
    conn.execute(f"CREATE TABLE cs_credentials_dedup {_CREDENTIALS_COLUMNS_SQL}")
    conn.execute(
        """
        INSERT INTO cs_credentials_dedup
        (domain, url, username, email, password_plain, password_hash, stealer_family,
         victim_ip, victim_country, victim_os, victim_hwid, source_type, source_name,
         file_name, parser_name, matched_watchlist, first_seen, last_seen, sightings)
        SELECT
            CASE
                WHEN LOWER(TRIM(domain)) LIKE 'www.%.%' THEN SUBSTR(LOWER(TRIM(domain)), 5)
                ELSE LOWER(TRIM(domain))
            END,
            RTRIM(TRIM(url), '/'),
            TRIM(CASE WHEN TRIM(username) != '' THEN username ELSE email END),
            LOWER(TRIM(email)),
            password_plain,
            password_hash,
            stealer_family,
            victim_ip,
            victim_country,
            victim_os,
            victim_hwid,
            source_type,
            source_name,
            file_name,
            parser_name,
            matched_watchlist,
            first_seen,
            last_seen,
            CASE WHEN sightings > 0 THEN sightings ELSE 1 END
        FROM cs_credentials
        WHERE 1
        ORDER BY id ASC
        ON CONFLICT(domain, username, password_hash) DO UPDATE SET
            url = CASE WHEN LENGTH(excluded.url) > LENGTH(cs_credentials_dedup.url) THEN excluded.url ELSE cs_credentials_dedup.url END,
            email = CASE WHEN cs_credentials_dedup.email = '' THEN excluded.email ELSE cs_credentials_dedup.email END,
            first_seen = CASE WHEN excluded.first_seen < cs_credentials_dedup.first_seen THEN excluded.first_seen ELSE cs_credentials_dedup.first_seen END,
            last_seen = CASE WHEN excluded.last_seen > cs_credentials_dedup.last_seen THEN excluded.last_seen ELSE cs_credentials_dedup.last_seen END,
            sightings = cs_credentials_dedup.sightings + excluded.sightings,
            matched_watchlist = MAX(cs_credentials_dedup.matched_watchlist, excluded.matched_watchlist)
        """
    )
    conn.execute("DROP TABLE cs_credentials")
    conn.execute("ALTER TABLE cs_credentials_dedup RENAME TO cs_credentials")
    conn.executescript(_CREDENTIALS_INDEXES_SQL)


def init_db() -> None:
    global _db_initialized
    with _db_init_lock:
        conn = connect_db()
        try:
            conn.executescript(SCHEMA_SQL)
            _migrate_and_dedup_credentials(conn)
            try:
                conn.execute("ALTER TABLE cs_sources_local ADD COLUMN delete_after_parse INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            for column in ("files_downloaded", "files_skipped", "messages_remaining"):
                try:
                    conn.execute(f"ALTER TABLE cs_jobs ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
                except sqlite3.OperationalError:
                    pass
            for column in ("stage TEXT NOT NULL DEFAULT ''", "stage_detail TEXT NOT NULL DEFAULT ''", "progress REAL"):
                try:
                    conn.execute(f"ALTER TABLE cs_jobs ADD COLUMN {column}")
                except sqlite3.OperationalError:
                    pass
            for column in ("messages_read", "messages_remaining"):
                try:
                    conn.execute(f"ALTER TABLE cs_sources_tg ADD COLUMN {column} INTEGER NOT NULL DEFAULT 0")
                except sqlite3.OperationalError:
                    pass
            migration_done = conn.execute("SELECT 1 FROM cs_settings WHERE key='_tg_default_50_migrated'").fetchone()
            if not migration_done:
                migrated = conn.execute("UPDATE cs_sources_tg SET max_messages=0 WHERE max_messages=50").rowcount
                conn.execute("INSERT INTO cs_settings(key,value) VALUES('_tg_default_50_migrated','1')")
                logger.info("Migrated %d Telegram channels from the old 50-message default to unlimited", migrated)
            for table, column in (("cs_watchlist", "last_checked_at"), ("cs_unparsed_queue", "source_type")):
                try:
                    conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT NOT NULL DEFAULT ''")
                except sqlite3.OperationalError:
                    pass
            ts = now_iso()
            for key, val in DEFAULT_SETTINGS.items():
                conn.execute(
                    "INSERT OR IGNORE INTO cs_settings(key, value) VALUES(?, ?)",
                    (key, str(val)),
                )
            for p in BUILTIN_PARSERS:
                conn.execute(
                    """
                    INSERT INTO cs_parsers
                    (name, stealer_family, mode, pattern, description, sample_text, is_builtin, enabled, created_at)
                    VALUES (?, ?, ?, ?, ?, ?, 1, 1, ?)
                    ON CONFLICT(name) DO UPDATE SET
                        stealer_family = excluded.stealer_family,
                        mode = excluded.mode,
                        pattern = excluded.pattern,
                        description = excluded.description,
                        sample_text = excluded.sample_text
                    WHERE is_builtin = 1
                    """,
                    (
                        p["name"], p["stealer_family"], p["mode"], p["pattern"],
                        p["description"], p["sample_text"], ts,
                    ),
                )
            # Nothing can still be running when the database is first opened.
            conn.execute("UPDATE cs_sources_local SET status = 'ready' WHERE status = 'scanning'")
            conn.execute("UPDATE cs_sources_tg SET status = 'idle' WHERE status IN ('syncing', 'stopping')")
            conn.execute(
                """UPDATE cs_jobs SET status = 'cancelled', finished_at = ?, current_file = '',
                   error_msg = 'Interrupted because MANTIS stopped.' WHERE status = 'running'""", (ts,)
            )

            # Ensure FTS5 trigram virtual table and sync triggers exist
            _ensure_fts_index(conn)
            _upgrade_stored_records(conn)

            conn.commit()
            _db_initialized = CS_DB_PATH
        finally:
            conn.close()


def _upgrade_stored_records(conn: sqlite3.Connection) -> None:
    """One-time, in-place upgrades of records written by earlier versions."""
    conn.execute(
        """CREATE TRIGGER IF NOT EXISTS cs_credentials_unlink AFTER DELETE ON cs_credentials BEGIN
             DELETE FROM cs_watchlist_matches WHERE credential_id = old.id;
           END"""
    )
    if not conn.execute("SELECT 1 FROM cs_settings WHERE key = '_watchlist_links_built'").fetchone():
        conn.execute("UPDATE cs_credentials SET matched_watchlist = 0 WHERE matched_watchlist != 0")
        for rule in conn.execute("SELECT id, target_type, value FROM cs_watchlist").fetchall():
            _rescan_watchlist_rule(conn, dict(rule))
        conn.execute("INSERT INTO cs_settings(key, value) VALUES('_watchlist_links_built', '1')")
    if conn.execute("SELECT 1 FROM cs_credentials WHERE length(password_hash) = 64 LIMIT 1").fetchone() and _cred_cipher_key():
        conn.create_function("keyed_fingerprint", 1, _keyed_fingerprint, deterministic=True)
        conn.execute(
            """UPDATE OR IGNORE cs_credentials SET password_hash = keyed_fingerprint(password_hash)
               WHERE length(password_hash) = 64 AND password_hash NOT GLOB '*[^0-9a-f]*'"""
        )
    for row in conn.execute(
        "SELECT id, sample_snippet FROM cs_unparsed_queue WHERE sample_snippet != '' AND sample_snippet NOT LIKE 'enc:v2:%'"
    ).fetchall():
        conn.execute("UPDATE cs_unparsed_queue SET sample_snippet = ? WHERE id = ?",
                     (_encrypt_password_for_storage(row["sample_snippet"]), row["id"]))


def _ensure_fts_index(conn: sqlite3.Connection) -> None:
    """Ensure FTS5 virtual table with trigram tokenizer and sync triggers exist."""
    try:
        row = conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='cs_credentials_fts'"
        ).fetchone()
        fts_created = not row
        # Re-sighting a record used to rewrite its index entry every time.
        conn.execute("DROP TRIGGER IF EXISTS cs_credentials_au")
        if fts_created:
            conn.execute("""
                CREATE VIRTUAL TABLE IF NOT EXISTS cs_credentials_fts USING fts5(
                    domain, url, username, email, victim_ip, source_name,
                    content='cs_credentials',
                    content_rowid='id',
                    tokenize='trigram'
                )
            """)
        conn.executescript("""
                CREATE TRIGGER IF NOT EXISTS cs_credentials_ai AFTER INSERT ON cs_credentials BEGIN
                  INSERT INTO cs_credentials_fts(rowid, domain, url, username, email, victim_ip, source_name)
                  VALUES (new.id, new.domain, new.url, new.username, new.email, new.victim_ip, new.source_name);
                END;

                CREATE TRIGGER IF NOT EXISTS cs_credentials_ad AFTER DELETE ON cs_credentials BEGIN
                  INSERT INTO cs_credentials_fts(cs_credentials_fts, rowid, domain, url, username, email, victim_ip, source_name)
                  VALUES('delete', old.id, old.domain, old.url, old.username, old.email, old.victim_ip, old.source_name);
                END;

                CREATE TRIGGER IF NOT EXISTS cs_credentials_text_au AFTER UPDATE ON cs_credentials
                WHEN old.domain IS NOT new.domain OR old.url IS NOT new.url OR old.username IS NOT new.username
                  OR old.email IS NOT new.email OR old.victim_ip IS NOT new.victim_ip OR old.source_name IS NOT new.source_name
                BEGIN
                  INSERT INTO cs_credentials_fts(cs_credentials_fts, rowid, domain, url, username, email, victim_ip, source_name)
                  VALUES('delete', old.id, old.domain, old.url, old.username, old.email, old.victim_ip, old.source_name);
                  INSERT INTO cs_credentials_fts(rowid, domain, url, username, email, victim_ip, source_name)
                  VALUES (new.id, new.domain, new.url, new.username, new.email, new.victim_ip, new.source_name);
                END;
        """)

        if fts_created:
            has_rows = conn.execute("SELECT 1 FROM cs_credentials LIMIT 1").fetchone()
            if has_rows:
                logger.info("[FTS5] Rebuilding cs_credentials_fts index from existing records...")
                conn.execute("INSERT INTO cs_credentials_fts(cs_credentials_fts) VALUES('rebuild')")
                logger.info("[FTS5] cs_credentials_fts index rebuilt successfully.")
    except Exception as e:
        logger.warning("[FTS5] FTS5 initialization error (will use fallback LIKE queries): %s", e)


def ensure_db() -> None:
    if _db_initialized != CS_DB_PATH:
        init_db()


# ---------------------------------------------------------------------------
# Settings Helpers
# ---------------------------------------------------------------------------
def _extra_extensions(raw: Any) -> List[str]:
    parts = raw.split(",") if isinstance(raw, str) else raw
    if not isinstance(parts, (list, tuple)) or len(parts) > 20:
        raise ValueError("extra_extensions accepts at most 20 extensions")
    cleaned = []
    for part in parts:
        ext = str(part).strip().lower()
        if not ext:
            continue
        ext = "." + ext.lstrip(".")
        if len(ext) > 10 or "/" in ext or "\\" in ext or not re.fullmatch(r"\.[a-z0-9]+", ext):
            raise ValueError(f"Invalid extension: {ext[:20]}")
        if ext not in cleaned:
            cleaned.append(ext)
    return cleaned


def get_settings() -> Dict[str, Any]:
    ensure_db()
    conn = connect_db()
    try:
        raw = dict(DEFAULT_SETTINGS)
        for row in conn.execute("SELECT key, value FROM cs_settings"):
            raw[row["key"]] = row["value"]
        return {
            "weekly_enabled": str(raw.get("weekly_enabled", "true")).lower() == "true",
            "weekly_day": raw.get("weekly_day", "Sunday") if raw.get("weekly_day") in WEEKDAYS else "Sunday",
            "weekly_hour_utc": max(0, min(23, int(raw.get("weekly_hour_utc", 2) or 2))),
            "auto_ai_parse": str(raw.get("auto_ai_parse", "true")).lower() == "true",
            "ephemeral_delete_archives": str(raw.get("ephemeral_delete_archives", "true")).lower() == "true",
            "delete_after_parse": str(raw.get("delete_after_parse", "false")).lower() == "true",
            "max_archive_mb": max(10, min(2048, int(raw.get("max_archive_mb", 250) or 250))),
            "max_files_per_sync": max(10, min(5000, int(raw.get("max_files_per_sync", 200) or 200))),
            "extra_extensions": _extra_extensions(raw.get("extra_extensions", DEFAULT_SETTINGS["extra_extensions"])),
            "retention_days": max(0, min(3650, int(raw.get("retention_days", 0) or 0))),
            "last_weekly_run": raw.get("last_weekly_run", ""),
            "schedule_changed_at": raw.get("schedule_changed_at", ""),
        }
    finally:
        conn.close()


def _set_setting(key: str, value: str) -> None:
    conn = connect_db()
    try:
        with conn:
            conn.execute(
                "INSERT INTO cs_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value)
            )
    finally:
        conn.close()


def save_settings(payload: Dict[str, Any]) -> Dict[str, Any]:
    current = get_settings()

    def flag(key: str) -> str:
        value = payload.get(key, current[key])
        return "true" if value is True or str(value).strip().lower() in ("true", "1", "yes", "on") else "false"

    def number(key: str, low: int, high: int) -> str:
        try:
            return str(max(low, min(high, int(payload.get(key, current[key])))))
        except (TypeError, ValueError):
            raise ValueError(f"{key} must be a whole number.") from None

    day = payload.get("weekly_day", current["weekly_day"])
    if day not in WEEKDAYS:
        raise ValueError("weekly_day must be a day of the week.")
    updated = {
        "weekly_enabled": flag("weekly_enabled"),
        "weekly_day": day,
        "weekly_hour_utc": number("weekly_hour_utc", 0, 23),
        "auto_ai_parse": flag("auto_ai_parse"),
        "ephemeral_delete_archives": flag("ephemeral_delete_archives"),
        "delete_after_parse": flag("delete_after_parse"),
        "max_archive_mb": number("max_archive_mb", 10, 2048),
        "max_files_per_sync": number("max_files_per_sync", 10, 5000),
        "retention_days": number("retention_days", 0, 3650),
        "extra_extensions": ",".join(_extra_extensions(payload.get("extra_extensions", current["extra_extensions"]))),
    }
    schedule = (updated["weekly_enabled"] == "true", updated["weekly_day"], int(updated["weekly_hour_utc"]))
    if schedule != (current["weekly_enabled"], current["weekly_day"], current["weekly_hour_utc"]):
        updated["schedule_changed_at"] = now_iso()  # a new schedule starts at its next slot
    for key, value in updated.items():
        _set_setting(key, value)
    return get_settings()


# ---------------------------------------------------------------------------
# Normalization & Victim Telemetry Extraction
# ---------------------------------------------------------------------------
def extract_domain(url_or_domain: str, username: str = "") -> str:
    """Fast string-splitting domain extractor optimized for multi-million-line log streams."""
    raw = (url_or_domain or "").strip()
    if raw:
        raw = re.sub(r"^(?:url|host|hostname|web|site|portal|link|origin|domain)\s*[:=]\s*", "", raw, flags=re.I).strip()
        scheme_idx = raw.find("://")
        if scheme_idx != -1:
            raw = raw[scheme_idx + 3:]
        for sep in ("/", "?", "#"):
            sep_idx = raw.find(sep)
            if sep_idx != -1:
                raw = raw[:sep_idx]
        at_idx = raw.rfind("@")
        if at_idx != -1:
            raw = raw[at_idx + 1:]
        if ":" in raw and not raw.startswith("["):
            raw = raw.split(":", 1)[0]
        cleaned = raw.strip(".").lower()
        if cleaned.startswith("www.") and "." in cleaned[4:]:
            cleaned = cleaned[4:]
        if re.search(r"[=\-*_~#]", cleaned) or not re.search(r"[a-z0-9]", cleaned):
            cleaned = ""
        if "." in cleaned:
            return cleaned[:180]
    if "@" in (username or ""):
        u = username.split("@", 1)[-1].strip().lower()
        if "." in u and not re.search(r"[=\-*_~#]", u):
            return u[:180]
    return ""


def _normalize_cred_fields(domain: str, url: str, username: str, email: str = "") -> Tuple[str, str, str, str]:
    """Normalizes credential identifiers so case, scheme/path, and www differences deduplicate consistently."""
    u_raw = (username or email or "").strip()
    u_clean = re.sub(r"^(?:user(?:\s*name)?|userid|user id|login|mail|email|account)\s*[:=]\s*", "", u_raw, flags=re.I).strip()
    if u_clean.lower() in _RESERVED_LABELS or re.match(r"^[=\-*_~#]{2,}$", u_clean):
        u_clean = ""
    user_val = u_clean[:200]
    email_val = (email or extract_email(user_val)).strip().lower()[:254]

    url_raw = (url or "").strip()
    url_clean = re.sub(r"^(?:url|host|hostname|web|website|site|target|portal|link|origin)\s*[:=]\s*", "", url_raw, flags=re.I).strip().rstrip("/")
    if url_clean.lower() in _RESERVED_LABELS or re.match(r"^[=\-*_~#]{2,}$", url_clean):
        url_clean = ""
    url_val = url_clean[:500]

    dom_raw = (domain or "").strip()
    dom_clean = re.sub(r"^(?:domain|host|url|site)\s*[:=]\s*", "", dom_raw, flags=re.I).strip()
    if dom_clean.lower() in _RESERVED_LABELS or re.match(r"^[=\-*_~#]{2,}$", dom_clean):
        dom_clean = ""

    dom_val = extract_domain(dom_clean or url_val, user_val)
    if not dom_val and dom_clean and "." in dom_clean and not re.search(r"[=\-*_~#]", dom_clean):
        dom_val = dom_clean.lower()[:180]

    if dom_val.startswith("www.") and "." in dom_val[4:]:
        dom_val = dom_val[4:]

    if not url_val and dom_val:
        url_val = dom_val[:500]

    return dom_val, url_val, user_val, email_val


def extract_email(username: str) -> str:
    u = (username or "").strip()
    if "@" in u and "." in u.split("@")[-1]:
        return u[:254].lower()
    return ""


def detect_stealer_family(filename: str = "", content: str = "", default_family: str = "Unknown") -> str:
    combined = (f"{filename}\n{content[:2500]}").lower()
    markers = [
        ("LummaC2", ["lummac2", "lumma"]),
        ("RedLine", ["redline", "build id:", "redline stealer", "redline_market_bot"]),
        ("Vidar", ["vidar", "vidar stealer"]),
        ("Stealc", ["stealc"]),
        ("Raccoon", ["raccoon"]),
        ("MetaStealer", ["metastealer", "meta stealer", "metastealer_bot"]),
        ("RisePro", ["risepro"]),
        ("Aurora", ["aurora stealer"]),
        ("Mystic", ["mystic stealer"]),
        ("Taurus", ["taurus"]),
        ("Formbook", ["formbook", "xloader"]),
    ]
    for fam, keys in markers:
        if any(k in combined for k in keys):
            return fam
    return default_family


def parse_victim_system_info(text: str, filename: str = "") -> Dict[str, str]:
    info = {
        "victim_ip": "",
        "victim_country": "",
        "victim_os": "",
        "victim_hwid": "",
        "stealer_family": detect_stealer_family(filename, text, ""),
    }
    if not text:
        return info
    m_ip = re.search(r"(?im)^(?:IP(?:\s*Address)?|External\s*IP)\s*[:=]\s*([0-9]{1,3}(?:\.[0-9]{1,3}){3})", text)
    if m_ip:
        info["victim_ip"] = m_ip.group(1).strip()
    m_country = re.search(r"(?im)^(?:Country|Location|Geo)\s*[:=]\s*([A-Za-z]{2}(?:\s*\([^)]+\))?|[A-Za-z\s]{2,32})", text)
    if m_country:
        info["victim_country"] = m_country.group(1).strip()[:32]
    m_os = re.search(r"(?im)^(?:OS|Operating\s*System|Windows)\s*[:=]\s*([^\r\n]{2,80})", text)
    if m_os:
        info["victim_os"] = m_os.group(1).strip()[:80]
    m_hwid = re.search(r"(?im)^(?:HWID|Machine\s*ID|UID|Build\s*ID)\s*[:=]\s*([A-Za-z0-9\-_]{6,80})", text)
    if m_hwid:
        info["victim_hwid"] = m_hwid.group(1).strip()[:80]
    return info


# ---------------------------------------------------------------------------
# Parser Execution Engine
# ---------------------------------------------------------------------------
def list_parsers(conn: Optional[sqlite3.Connection] = None) -> List[Dict[str, Any]]:
    ensure_db()
    own = conn is None
    if own:
        conn = connect_db()
    try:
        rows = conn.execute(
            "SELECT * FROM cs_parsers ORDER BY is_builtin DESC, id ASC"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        if own:
            conn.close()


def _append_dedup_match(
    matches: List[Dict[str, Any]],
    seen: Dict[Tuple[str, str, str], int],
    url_raw: str,
    user_raw: str,
    pass_raw: str,
    stealer_family: str,
) -> None:
    """Normalizes, validates, and deduplicates parsed credentials in-batch."""
    p_raw = (pass_raw or "").strip()
    p_clean = re.sub(r"^(?:pass(?:word)?|passwd|pwd|secret)\s*[:=]\s*", "", p_raw, flags=re.I).strip()

    if not p_clean or re.match(r"^[=\-*_~#]{2,}$", p_clean):
        return
    if p_clean.lower() in _RESERVED_LABELS:
        return
    if re.match(r"^(?:username|user|url|host|soft|application|browser)\s*[:=]", p_raw, flags=re.I):
        return

    domain_val, url_val, user_val, email_val = _normalize_cred_fields("", url_raw, user_raw, "")

    if not user_val and not url_val and not domain_val:
        return

    if p_clean in {"UNKNOWN", "[NOT_SAVED]", "null", "None"} and not url_val and not domain_val:
        return

    key = (domain_val, user_val.lower(), p_clean)
    existing_idx = seen.get(key)
    if existing_idx is not None:
        if len(url_val) > len(matches[existing_idx]["url"]):
            matches[existing_idx]["url"] = url_val
        return
    seen[key] = len(matches)
    matches.append({
        "domain": domain_val,
        "url": url_val,
        "username": user_val,
        "email": email_val,
        "password_plain": p_clean,
        "stealer_family": stealer_family,
    })


def test_parser_pattern(
    sample_text: str,
    pattern: str,
    mode: str = "block_regex",
    stealer_family: str = "Custom",
    max_matches: int = 2_000_000,
) -> Dict[str, Any]:
    if not pattern or not pattern.strip():
        raise ValueError("Regex pattern cannot be empty.")
    try:
        flags = re.MULTILINE if mode == "line_regex" else (re.MULTILINE | re.DOTALL)
        compiled = re.compile(pattern, flags)
    except re.error as exc:
        raise ValueError(f"Invalid regular expression: {exc}")

    matches: List[Dict[str, Any]] = []
    seen: Dict[Tuple[str, str, str], int] = {}

    if mode == "line_regex":
        for line in (sample_text or "").splitlines():
            line_s = line.strip()
            if not line_s or len(line_s) > MAX_LINE_CHARS:
                continue
            m = compiled.search(line_s)
            if not m:
                continue
            gd = m.groupdict()
            url_val = (gd.get("url") or gd.get("host") or gd.get("domain") or "").strip()
            user_val = (gd.get("username") or gd.get("user") or gd.get("email") or gd.get("login") or "").strip()
            pass_val = (gd.get("password") or gd.get("pass") or gd.get("pwd") or "").strip()
            if not (user_val or url_val) or not pass_val:
                continue
            _append_dedup_match(matches, seen, url_val, user_val, pass_val, stealer_family or "Custom")
            if len(matches) >= max_matches:
                break
    else:
        for m in compiled.finditer(sample_text or ""):
            gd = m.groupdict()
            url_val = (gd.get("url") or gd.get("host") or gd.get("domain") or "").strip()
            user_val = (gd.get("username") or gd.get("user") or gd.get("email") or gd.get("login") or "").strip()
            pass_val = (gd.get("password") or gd.get("pass") or gd.get("pwd") or "").strip()
            if not pass_val or (not url_val and not user_val):
                continue
            # Filter out placeholder "UNKNOWN" / "[NOT_SAVED]" lines if obviously empty
            if pass_val in {"UNKNOWN", "[NOT_SAVED]", "null", "None"} and not url_val:
                continue
            _append_dedup_match(matches, seen, url_val, user_val, pass_val, stealer_family or "Custom")
            if len(matches) >= max_matches:
                break

    return {
        "valid": True,
        "count": len(matches),
        "matches": matches,
        "named_groups": list(compiled.groupindex.keys()),
    }


_KV_URL_KEYS = {
    "url", "host", "hostname", "origin", "action_url", "web", "website",
    "site", "target", "targetsite", "target site", "uri", "portal", "link",
    "domain", "server", "application",
}
_KV_USER_KEYS = {
    "user", "username", "user name", "userid", "user id", "login", "mail",
    "email", "account", "accountid", "account id", "uname", "id",
}
_KV_PASS_KEYS = {
    "pass", "password", "passwd", "pwd", "secret", "secretpass", "secret pass",
    "pin", "code", "token",
}
_GENERIC_CRED_STEMS = {
    "", "passwords", "password", "all_passwords", "all-passwords", "combo",
    "combos", "creds", "credentials", "log", "logs", "snippet",
}


def _read_text_file(fpath: str, max_bytes: int = 25 * 1024 * 1024) -> str:
    """Reads a text log file while handling UTF-8, UTF-16 LE/BE, BOMs, and NUL bytes."""
    with open(fpath, "rb") as f:
        raw = f.read(max_bytes)
    if not raw:
        return ""
    if raw.startswith(b"\xff\xfe"):
        text = raw[2:].decode("utf-16-le", errors="ignore")
    elif raw.startswith(b"\xfe\xff"):
        text = raw[2:].decode("utf-16-be", errors="ignore")
    elif raw.startswith(b"\xef\xbb\xbf"):
        text = raw[3:].decode("utf-8", errors="ignore")
    elif raw[:256].count(b"\x00") > 10:
        text = raw.decode("utf-16-le", errors="ignore")
    else:
        text = raw.decode("utf-8", errors="ignore")
    return text.replace("\ufeff", "").replace("\x00", "")


def _fallback_domain_from_filename(filename: str) -> str:
    """Uses a file name as the domain only when it is one, e.g. "portal.example.com.txt"."""
    stem = os.path.splitext(os.path.basename(filename or ""))[0].strip().lower()
    if len(stem) <= 180 and _HOSTNAME_RE.fullmatch(stem):
        return stem[4:] if stem.startswith("www.") else stem
    return ""


_STEALER_URL_KEYS = {
    "url", "host", "hostname", "origin", "action_url", "action url", "web", "website",
    "site", "target", "targetsite", "target site", "uri", "portal", "link",
    "domain", "server", "http", "https", "address",
}
_STEALER_USER_KEYS = {
    "user", "username", "user name", "userid", "user id", "login", "mail",
    "email", "account", "accountid", "account id", "uname", "id", "name", "client",
}
_STEALER_PASS_KEYS = {
    "pass", "password", "passwd", "pwd", "secret", "secretpass", "secret pass",
    "pin", "code", "пароль", "passphrase",
}
_STEALER_APP_KEYS = {"soft", "software", "browser", "application", "program", "profile", "app"}
_STEALER_IGNORE_KEYS = {
    "telegram", "channel", "support", "admin", "dev", "owner", "contact", "watermark",
    "date", "time", "ip", "country", "hwid", "os", "build", "screen", "display",
    "ram", "gpu", "cpu", "location", "path", "wallet", "version",
}


def _clean_field_val(val: str) -> str:
    """Strips common leading field labels if a parser or line erroneously retained them."""
    return re.sub(
        r"^(?:url|host|hostname|web|site|user(?:\s*name)?|userid|login|mail|email|pass(?:word)?|passwd|pwd|soft|browser|application)\s*[:=]\s*",
        "",
        (val or "").strip(),
        flags=re.I,
    ).strip()


def _score_matches(matches: List[Dict[str, Any]]) -> float:
    """Computes quality score for parsed matches to reject noisy catch-all regexes."""
    if not matches:
        return 0.0
    valid_score = 0.0
    penalty = 0.0
    for m in matches:
        dom = m.get("domain", "")
        url = m.get("url", "")
        usr = m.get("username", "")
        pwd = m.get("password_plain", "")

        # Immediate disqualifiers: delimiter lines or reserved header labels as values
        if not pwd or re.match(r"^[=\-*_~#]{2,}$", pwd):
            penalty += 25.0
            continue
        if re.match(r"^[=\-*_~#]{2,}$", dom) or re.match(r"^[=\-*_~#]{2,}$", url):
            penalty += 25.0
            continue
        if usr.lower() in _RESERVED_LABELS:
            penalty += 20.0
            continue
        if re.search(r"^(?:url|host|username|password|soft|application)\s*[:=]", usr, flags=re.I):
            penalty += 20.0
            continue
        if re.search(r"^(?:url|host|username|password|soft|application)\s*[:=]", pwd, flags=re.I):
            penalty += 20.0
            continue

        item_score = 1.0
        if dom and "." in dom and not re.search(r"[=\-*_~#]", dom):
            item_score += 2.0
        if url.startswith(("http://", "https://")):
            item_score += 1.5
        if usr and "@" in usr:
            item_score += 1.5
        elif usr:
            item_score += 1.0
        if len(pwd) >= 3:
            item_score += 1.0
        valid_score += item_score

    return max(0.0, valid_score - penalty)


def _parse_order_agnostic_blocks(content: str, stealer_family: str = "Stealer Log") -> List[Dict[str, Any]]:
    """Extracts credentials from multi-line stealer blocks regardless of key ordering, watermarks, or banners."""
    matches: List[Dict[str, Any]] = []
    seen: Dict[Tuple[str, str, str], int] = {}
    cur: Dict[str, str] = {}

    def _flush() -> None:
        nonlocal cur
        p_val = _clean_field_val(cur.get("password") or "")
        url_val = _clean_field_val(cur.get("url") or "")
        u_val = _clean_field_val(cur.get("username") or "")
        cur = {}
        if not p_val or (not url_val and not u_val):
            return
        if p_val.lower() in {"unknown", "[not_saved]", "null", "none"} and not url_val:
            return
        if re.match(r"^[=\-*_~#]{2,}$", p_val) or re.match(r"^[=\-*_~#]{2,}$", url_val):
            return
        _append_dedup_match(matches, seen, url_val, u_val, p_val, stealer_family or "Stealer Log")

    for raw_line in (content or "").splitlines():
        line = raw_line.strip()
        if not line:
            # An empty line concludes the block if we already have password and (url or user)
            if cur.get("password") and (cur.get("url") or cur.get("username")):
                _flush()
            continue

        # Common block separators: ======, ------, ******, [LOG...], [BOT...]
        if re.match(r"^(?:[=\-*_~#]{3,}|\[LOG[^\]]*\]|\[BOT[^\]]*\])$", line):
            _flush()
            continue

        m = re.match(r"^([A-Za-z\u0400-\u04FF][A-Za-z0-9 _\-]{0,28})\s*[:=]\s*(.*)$", line)
        if not m:
            continue

        key_raw = m.group(1).strip()
        val = m.group(2).strip()
        norm_key = re.sub(r"[\s_\-]+", " ", key_raw.lower())

        if norm_key in _STEALER_IGNORE_KEYS or "t.me/" in val.lower():
            continue

        if norm_key in _STEALER_URL_KEYS:
            if cur.get("url") or (cur.get("password") and cur.get("username")):
                _flush()
            cur["url"] = val
        elif norm_key in _STEALER_USER_KEYS:
            if cur.get("username") and cur.get("password"):
                _flush()
            cur["username"] = val
        elif norm_key in _STEALER_PASS_KEYS:
            if cur.get("password") and (cur.get("url") or cur.get("username")):
                _flush()
            cur["password"] = val
        elif norm_key in _STEALER_APP_KEYS:
            if cur.get("password") and (cur.get("url") or cur.get("username")):
                cur["app"] = val
                _flush()
            else:
                cur["app"] = val

    _flush()
    return matches


def _looks_like_credential_file(filename: str, content: str) -> bool:
    if _is_password_filename(filename):
        return True
    if _is_non_cred_filename(filename):
        return False
    fn = (filename or "").lower()
    if any(k in fn for k in ("password", "pass", "cred", "combo", "ulp", "login", "account")):
        return True
    sample = (content or "")[:4000]
    lines = [ln.strip() for ln in sample.splitlines() if ln.strip()]
    if len(lines) < 1:
        return False
    # Check if there are indicators of structured credential lines or key-value blocks
    sample_l = sample.lower()
    if any(tok in sample_l for tok in ("pass:", "password:", "pwd:", "login:", "username:", "http://", "https://")):
        return True
    delim_hits = sum(1 for ln in lines[:25] if ln.count(":") >= 1 or ln.count("|") >= 2 or ln.count(";") >= 2 or "\t" in ln)
    return delim_hits >= min(2, len(lines))


def parse_text_with_parsers(
    content: str,
    filename: str = "",
    victim_info: Optional[Dict[str, str]] = None,
    parsers: Optional[List[Dict[str, Any]]] = None,
    update_match_stats: bool = True,
    force_parser_name: Optional[str] = None,
) -> Tuple[List[Dict[str, Any]], str]:
    if parsers is None:
        parsers = list_parsers()
    vinfo = victim_info or {}
    inferred_family = vinfo.get("stealer_family") or detect_stealer_family(filename, content, "")

    # A parser chosen by the user runs alone; if it finds nothing we fall back to
    # automatic detection so an upload never silently returns zero credentials.
    if force_parser_name:
        spec = next((p for p in parsers if (p.get("name") or "") == force_parser_name), None)
        if spec is not None and spec.get("enabled", 1):
            forced_matches: List[Dict[str, Any]] = []
            try:
                res = test_parser_pattern(
                    content,
                    spec.get("pattern", ""),
                    spec.get("mode", "block_regex"),
                    inferred_family or spec.get("stealer_family") or "Unknown",
                )
                forced_matches = res.get("matches") or []
            except Exception:
                forced_matches = []
            if forced_matches:
                fallback_dom = _fallback_domain_from_filename(filename).lower()
                if fallback_dom:
                    for item in forced_matches:
                        if not item.get("domain"):
                            item["domain"] = fallback_dom
                        if not item.get("url"):
                            item["url"] = fallback_dom
                if update_match_stats and spec.get("id"):
                    conn = connect_db()
                    try:
                        conn.execute(
                            "UPDATE cs_parsers SET matches_count = matches_count + ? WHERE id = ?",
                            (len(forced_matches), int(spec["id"])),
                        )
                        conn.commit()
                    finally:
                        conn.close()
                return forced_matches, force_parser_name

    best_matches: List[Dict[str, Any]] = []
    best_parser_name = ""
    best_parser_id = 0
    best_score = 0.0
    order_agnostic_id = next((int(p["id"]) for p in parsers if p.get("name") == ORDER_AGNOSTIC_PARSER), 0)

    # 1. Detect if the content is a multi-line stealer log (Passwords.txt, or lines starting with URL:, Host:, Username:, Password:)
    is_pwd_fn = _is_password_filename(filename)
    sample_text = (content or "")[:25000]
    sample_lines = sample_text.splitlines()
    stealer_hits = 0
    for ln in sample_lines[:80]:
        ln_s = ln.strip().lower()
        if any(ln_s.startswith(k) for k in ("url:", "host:", "username:", "login:", "password:", "pass:", "application:", "soft:", "browser:")):
            stealer_hits += 1

    is_stealer_log = is_pwd_fn or (stealer_hits >= 2)

    # If this is a stealer log, prioritize Order-Agnostic Stealer Parser and built-in stealer blocks!
    if is_stealer_log:
        ag_matches = _parse_order_agnostic_blocks(content, inferred_family or "Stealer Log")
        ag_score = _score_matches(ag_matches)
        if ag_matches and ag_score > 0:
            best_matches = ag_matches
            best_parser_name = ORDER_AGNOSTIC_PARSER
            best_parser_id = order_agnostic_id
            best_score = ag_score

        # Also test structured built-in stealer block regexes
        for p in parsers:
            if not p.get("enabled", 1) or not p.get("is_builtin", 0) or p.get("mode") != "block_regex":
                continue
            p_name = p.get("name", "")
            if not any(k in p_name.lower() for k in ("stealer", "redline", "raccoon", "meta", "vidar")):
                continue
            try:
                res = test_parser_pattern(
                    content,
                    p["pattern"],
                    p.get("mode", "block_regex"),
                    inferred_family or p.get("stealer_family") or "Stealer Log",
                )
                score = _score_matches(res["matches"])
                if score > best_score:
                    best_matches = res["matches"]
                    best_parser_name = p["name"]
                    best_parser_id = int(p["id"])
                    best_score = score
            except Exception:
                continue

        # If a stealer parser succeeded, return it immediately without letting loose line/combo parsers shred the blocks
        if best_matches:
            fallback_dom = _fallback_domain_from_filename(filename).lower()
            if fallback_dom:
                for item in best_matches:
                    if not item.get("domain"):
                        item["domain"] = fallback_dom
                    if not item.get("url"):
                        item["url"] = fallback_dom
            if best_parser_id and update_match_stats:
                conn = connect_db()
                try:
                    conn.execute("UPDATE cs_parsers SET matches_count = matches_count + ? WHERE id = ?", (len(best_matches), best_parser_id))
                    conn.commit()
                finally:
                    conn.close()
            return best_matches, best_parser_name

    # 2. General parsing for single-line combo dumps (URL:USER:PASS, email:pass, tab/pipe delimited)
    ordered = sorted(parsers, key=lambda p: (0 if p.get("is_builtin", 0) else 1, int(p.get("id", 0))))
    generic_names = {"Generic Account Combo (username:password)"}
    primary_parsers = [p for p in ordered if p.get("name") not in generic_names]
    fallback_parsers = [p for p in ordered if p.get("name") in generic_names]

    def _run_parser_group(group: List[Dict[str, Any]]) -> None:
        nonlocal best_matches, best_parser_name, best_parser_id, best_score
        for p in group:
            if not p.get("enabled", 1):
                continue
            pattern = p.get("pattern", "")
            if _is_dangerous_catchall_regex(pattern):
                continue
            try:
                res = test_parser_pattern(
                    content,
                    pattern,
                    p.get("mode", "block_regex"),
                    inferred_family or p.get("stealer_family") or "Unknown",
                )
                score = _score_matches(res["matches"])
                if score > best_score:
                    best_matches = res["matches"]
                    best_parser_name = p["name"]
                    best_parser_id = int(p["id"])
                    best_score = score
            except Exception:
                continue

    _run_parser_group(primary_parsers)

    if not best_matches and "\n" in content:
        ag_matches = _parse_order_agnostic_blocks(content, inferred_family or "Stealer Log")
        ag_score = _score_matches(ag_matches)
        if ag_matches and ag_score > best_score:
            best_matches = ag_matches
            best_parser_name = ORDER_AGNOSTIC_PARSER
            best_parser_id = order_agnostic_id
            best_score = ag_score

    if not best_matches and fallback_parsers:
        _run_parser_group(fallback_parsers)

    if best_matches:
        fallback_dom = _fallback_domain_from_filename(filename).lower()
        if fallback_dom:
            for item in best_matches:
                if not item.get("domain"):
                    item["domain"] = fallback_dom
                if not item.get("url"):
                    item["url"] = fallback_dom

    if best_matches and best_parser_id and update_match_stats:
        conn = connect_db()
        try:
            conn.execute(
                "UPDATE cs_parsers SET matches_count = matches_count + ? WHERE id = ?",
                (len(best_matches), best_parser_id),
            )
            conn.commit()
        finally:
            conn.close()

    return best_matches, best_parser_name


# ---------------------------------------------------------------------------
# Watchlist Matching & Credential Upsert
# ---------------------------------------------------------------------------
def list_watchlist(conn: Optional[sqlite3.Connection] = None) -> List[Dict[str, Any]]:
    """Watchlist rules with the number of stored records that match each one now."""
    ensure_db()
    own = conn is None
    if own:
        conn = connect_db()
    try:
        rows = conn.execute(
            """
            SELECT w.id, w.target_type, w.value, w.description, w.created_at, w.last_checked_at,
                   (SELECT COUNT(*) FROM cs_watchlist_matches m WHERE m.watchlist_id = w.id) AS hits_count
            FROM cs_watchlist w ORDER BY w.id DESC
            """
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        if own:
            conn.close()


def _matching_rules(domain: str, url: str, username: str, email: str, rules: List[Dict[str, Any]]) -> List[int]:
    """Ids of every watchlist rule a record matches. Domains match on label boundaries only."""
    dl = (domain or "").lower()
    ul = (url or "").lower()
    usrl = (username or "").lower()
    eml = (email or "").lower()
    hosts = {dl, extract_domain(ul)}
    mail_domains = {v.rsplit("@", 1)[1] for v in (usrl, eml) if "@" in v}

    def under(host: str, target: str) -> bool:
        return host == target or host.endswith("." + target)

    hits = []
    for r in rules:
        val = (r.get("value") or "").strip().lower().lstrip("@")
        ttype = r.get("target_type", "domain")
        if not val:
            continue
        if ttype == "domain":
            matched = any(under(h, val) for h in hosts)
        elif ttype == "email_domain":
            matched = any(under(d, val) for d in mail_domains)
        else:
            matched = val in dl or val in ul or val in usrl or val in eml
        if matched:
            hits.append(int(r["id"]))
    return hits


def _like_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _rescan_watchlist_rule(conn: sqlite3.Connection, rule: Dict[str, Any]) -> int:
    """Links every stored record matching `rule`. SQL narrows the candidates; Python applies the exact rule."""
    like = f"%{_like_escape(rule['value'])}%"
    rows = conn.execute(
        r"""SELECT id, domain, url, username, email FROM cs_credentials
            WHERE domain LIKE ? ESCAPE '\' OR url LIKE ? ESCAPE '\' OR username LIKE ? ESCAPE '\' OR email LIKE ? ESCAPE '\'""",
        (like,) * 4,
    )
    ids = [(r["id"],) for r in rows if _matching_rules(r["domain"], r["url"], r["username"], r["email"], [rule])]
    conn.executemany(f"INSERT OR IGNORE INTO cs_watchlist_matches(watchlist_id, credential_id) VALUES({int(rule['id'])}, ?)", ids)
    conn.executemany("UPDATE cs_credentials SET matched_watchlist = 1 WHERE id = ?", ids)
    conn.execute("UPDATE cs_watchlist SET last_checked_at = ? WHERE id = ?", (now_iso(), rule["id"]))
    return len(ids)


def _normalize_watchlist_value(target_type: str, value: str) -> str:
    val = (value or "").strip().lower()
    if not val:
        raise ValueError("Enter a value to monitor.")
    if target_type == "keyword":
        if len(val) < 3:
            raise ValueError("Keywords need at least 3 characters.")
        return val[:200]
    val = re.sub(r"^[a-z][a-z0-9+.-]*://", "", val).rsplit("@", 1)[-1]
    val = re.split(r"[/?#:]", val, maxsplit=1)[0].strip(".")
    val = re.sub(r"^(?:\*\.|www\.)", "", val)
    if not _HOSTNAME_RE.fullmatch(val):
        raise ValueError("Enter a valid domain, for example example.com.")
    return val


_UPSERT_SQL = """
INSERT INTO cs_credentials
(domain, url, username, email, password_plain, password_hash, stealer_family,
 victim_ip, victim_country, victim_os, victim_hwid, source_type, source_name,
 file_name, parser_name, matched_watchlist, first_seen, last_seen, sightings)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
ON CONFLICT(domain, username, password_hash) DO UPDATE SET
    url = CASE WHEN LENGTH(excluded.url) > LENGTH(cs_credentials.url) THEN excluded.url ELSE cs_credentials.url END,
    email = CASE WHEN cs_credentials.email = '' THEN excluded.email ELSE cs_credentials.email END,
    password_plain = excluded.password_plain,
    last_seen = excluded.last_seen,
    sightings = cs_credentials.sightings
        + (excluded.source_name != cs_credentials.source_name OR excluded.file_name != cs_credentials.file_name),
    matched_watchlist = MAX(cs_credentials.matched_watchlist, excluded.matched_watchlist)
"""


def _upsert_credentials_accurate(
    creds: List[Dict[str, Any]],
    source_type: str,
    source_name: str,
    file_name: str,
    parser_name: str,
    victim_info: Optional[Dict[str, str]] = None,
    *,
    conn: Optional[sqlite3.Connection] = None,
    rules: Optional[List[Dict[str, Any]]] = None,
    measure_new: bool = True,
) -> Tuple[int, int]:
    """Batched executemany upsert (25k rows/batch) with accurate new-row counting."""
    if not creds:
        return 0, 0
    ensure_db()
    vinfo = victim_info or {}
    own_conn = conn is None
    if own_conn:
        conn = connect_db()
    ts = now_iso()
    src_trim = source_name[:120]
    fn_trim = file_name[:220]
    pname_trim = parser_name[:120]
    vip = vinfo.get("victim_ip", "")
    vcountry = vinfo.get("victim_country", "")
    vos = vinfo.get("victim_os", "")
    vhwid = vinfo.get("victim_hwid", "")
    default_fam = vinfo.get("stealer_family") or "Unknown"

    rows_to_upsert: List[Tuple[Any, ...]] = []
    watch_links: List[Tuple[int, str, str, str]] = []
    inserted_new = 0
    try:
        if rules is None:
            rules = list_watchlist(conn)
        has_rules = bool(rules)
        cipher_key = _cred_cipher_key()
        for item in creds:
            pass_plain = str(item.get("password_plain") or "")
            if not pass_plain:
                continue
            pass_hash = _keyed_fingerprint(hashlib.sha256(pass_plain.encode("utf-8", "ignore")).hexdigest(), cipher_key)
            domain, url, username, email = _normalize_cred_fields(
                str(item.get("domain") or ""),
                str(item.get("url") or ""),
                str(item.get("username") or ""),
                str(item.get("email") or ""),
            )
            fam = (item.get("stealer_family") or default_fam)[:64]

            rule_ids = _matching_rules(domain, url, username, email, rules) if has_rules else []
            matched_flag = 1 if rule_ids else 0
            watch_links += [(rid, domain, username, pass_hash) for rid in rule_ids]

            stored_pass = _encrypt_password_for_storage(pass_plain, cipher_key)
            rows_to_upsert.append((
                domain, url, username, email, stored_pass, pass_hash, fam,
                vip, vcountry, vos, vhwid,
                source_type, src_trim, fn_trim, pname_trim,
                matched_flag, ts, ts,
            ))

        if not rows_to_upsert:
            return 0, 0

        # Hold the write lock from the first lookup so a concurrent scan cannot
        # claim the same new credential. Keep each lookup under 999 parameters.
        if measure_new and not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        batch_size = 300 if measure_new else 25000
        for offset in range(0, len(rows_to_upsert), batch_size):
            batch = rows_to_upsert[offset:offset + batch_size]
            if measure_new:
                placeholders = ", ".join(["(?, ?, ?)"] * len(batch))
                keys = [value for row in batch for value in (row[0], row[2], row[5])]
                inserted_new += conn.execute(
                    f"""
                    WITH incoming(domain, username, password_hash) AS (VALUES {placeholders}),
                    distinct_keys AS (
                        SELECT DISTINCT domain COLLATE NOCASE AS domain,
                               username COLLATE NOCASE AS username, password_hash
                        FROM incoming
                    )
                    SELECT COUNT(*) FROM distinct_keys AS incoming
                    WHERE NOT EXISTS (
                        SELECT 1 FROM cs_credentials AS existing
                        WHERE existing.domain = incoming.domain
                          AND existing.username = incoming.username
                          AND existing.password_hash = incoming.password_hash
                    )
                    """,
                    keys,
                ).fetchone()[0]
            conn.executemany(_UPSERT_SQL, batch)

        conn.executemany(
            """INSERT OR IGNORE INTO cs_watchlist_matches(watchlist_id, credential_id)
               SELECT ?, id FROM cs_credentials WHERE domain = ? AND username = ? AND password_hash = ?""",
            watch_links,
        )
        if has_rules:
            conn.execute("UPDATE cs_watchlist SET last_checked_at = ?", (ts,))

        conn.commit()

    finally:
        if own_conn:
            conn.close()
    return len(rows_to_upsert), inserted_new


def add_watchlist_target(target_type: str, value: str, description: str = "") -> Dict[str, Any]:
    ensure_db()
    if target_type not in ("domain", "email_domain", "keyword"):
        raise ValueError("Unsupported target type. Use domain, email domain, or keyword.")
    clean_val = _normalize_watchlist_value(target_type, value)
    conn = connect_db()
    try:
        with conn:
            cur = conn.execute(
                """INSERT INTO cs_watchlist(target_type, value, description, hits_count, created_at)
                   VALUES(?, ?, ?, 0, ?) ON CONFLICT(value) DO NOTHING""",
                (target_type, clean_val, (description or "").strip()[:240], now_iso()),
            )
            if not cur.rowcount:
                raise DuplicateError(f"{clean_val} is already on the watchlist.")
            rule_id = int(cur.lastrowid)
            _rescan_watchlist_rule(conn, {"id": rule_id, "target_type": target_type, "value": clean_val})
        return next(w for w in list_watchlist(conn) if w["id"] == rule_id)
    finally:
        conn.close()


def delete_watchlist_target(item_id: int) -> bool:
    ensure_db()
    conn = connect_db()
    try:
        with conn:
            conn.execute(
                """UPDATE cs_credentials SET matched_watchlist = 0
                   WHERE id IN (SELECT credential_id FROM cs_watchlist_matches WHERE watchlist_id = ?)
                     AND NOT EXISTS (SELECT 1 FROM cs_watchlist_matches m
                                     WHERE m.credential_id = cs_credentials.id AND m.watchlist_id != ?)""",
                (int(item_id), int(item_id)),
            )
            conn.execute("DELETE FROM cs_watchlist_matches WHERE watchlist_id = ?", (int(item_id),))
            return conn.execute("DELETE FROM cs_watchlist WHERE id = ?", (int(item_id),)).rowcount > 0
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Jobs Tracker Helpers
# ---------------------------------------------------------------------------
def _job_create(job_type: str, source_label: str, files_total: int = 0, job_id: str = "") -> str:
    ensure_db()
    job_id = job_id or f"cs-{uuid.uuid4().hex[:10]}"
    conn = connect_db()
    try:
        conn.execute(
            """
            INSERT INTO cs_jobs(id, job_type, source_label, status, files_total, started_at, log_lines)
            VALUES(?, ?, ?, 'running', ?, ?, ?)
            """,
            (job_id, job_type, source_label[:200], int(files_total), now_iso(), json.dumps([f"[{now_iso()}] Job started: {source_label}"])),
        )
        conn.commit()
    finally:
        conn.close()
    return job_id


_UNSET = object()


def _job_update(
    job_id: str,
    *,
    files_total: Optional[int] = None,
    files_processed: Optional[int] = None,
    files_downloaded: Optional[int] = None,
    files_skipped: Optional[int] = None,
    messages_remaining: Optional[int] = None,
    creds_found: Optional[int] = None,
    creds_new: Optional[int] = None,
    unparsed_files: Optional[int] = None,
    current_file: Optional[str] = None,
    stage: Optional[str] = None,
    stage_detail: Optional[str] = None,
    progress: Any = _UNSET,
    log_msg: Optional[str] = None,
    status: Optional[str] = None,
    error_msg: Optional[str] = None,
) -> None:
    conn = connect_db()
    try:
        conn.execute("BEGIN IMMEDIATE")
        row = conn.execute("SELECT * FROM cs_jobs WHERE id = ?", (job_id,)).fetchone()
        if not row:
            return
        logs = json.loads(row["log_lines"] or "[]")
        if log_msg:
            logs.append(f"[{now_iso()}] {log_msg}")
            if len(logs) > 200:
                logs = logs[-200:]
        finished_at = row["finished_at"]
        if status is not None and status != "running":
            finished_at = now_iso()
            current_file = stage = stage_detail = ""
            if status == "completed":
                progress = 1.0
        conn.execute(
            """
            UPDATE cs_jobs SET
                files_total = ?,
                files_processed = ?,
                files_downloaded = ?,
                files_skipped = ?,
                messages_remaining = ?,
                creds_found = ?,
                creds_new = ?,
                unparsed_files = ?,
                current_file = ?,
                stage = ?,
                stage_detail = ?,
                progress = ?,
                log_lines = ?,
                status = ?,
                error_msg = ?,
                finished_at = ?
            WHERE id = ?
            """,
            (
                files_total if files_total is not None else row["files_total"],
                files_processed if files_processed is not None else row["files_processed"],
                files_downloaded if files_downloaded is not None else row["files_downloaded"],
                files_skipped if files_skipped is not None else row["files_skipped"],
                messages_remaining if messages_remaining is not None else row["messages_remaining"],
                creds_found if creds_found is not None else row["creds_found"],
                creds_new if creds_new is not None else row["creds_new"],
                unparsed_files if unparsed_files is not None else row["unparsed_files"],
                current_file if current_file is not None else row["current_file"],
                stage if stage is not None else row["stage"],
                stage_detail if stage_detail is not None else row["stage_detail"],
                row["progress"] if progress is _UNSET else progress,
                json.dumps(logs),
                status if status is not None else row["status"],
                error_msg if error_msg is not None else row["error_msg"],
                finished_at,
                job_id,
            ),
        )
        conn.commit()
    finally:
        conn.close()


class ImportCancelled(Exception):
    """The user cancelled a running import."""


_cancel_requests: set = set()


def cancel_import(job_id: str) -> None:
    """Asks a running evidence import to stop at its next progress check."""
    job = get_job(job_id)
    if not job:
        raise LookupError("Job not found.")
    if job["job_type"] != "upload" or job["status"] != "running":
        raise DuplicateError("Only a running evidence import can be cancelled.")
    _cancel_requests.add(job_id)


class _JobProgress:
    """Writes measured progress to a job row at most twice per second.

    `fraction` is the share of evidence bytes already parsed, or None while the amount of
    remaining work is unknown (for example, during archive extraction).
    """

    def __init__(self, job_id: str) -> None:
        self.job_id = job_id
        self.stage = ""
        self.next_at = 0.0

    def __call__(self, fraction: Optional[float], stage: str, name: str, detail: str = "", **counts: int) -> None:
        if self.job_id in _cancel_requests:
            raise ImportCancelled()
        now = time.monotonic()
        if now < self.next_at and stage == self.stage:
            return
        self.stage, self.next_at = stage, now + 0.5
        _job_update(self.job_id, progress=None if fraction is None else max(0.0, min(1.0, fraction)),
                    stage=stage, stage_detail=detail, current_file=name, **counts)


STAGE_EXTRACT = "Extracting archive"
STAGE_PARSE = "Parsing evidence"


def _mb(size: float) -> str:
    return f"{size / 1048576:,.1f} MB"


def get_job(job_id: str) -> Optional[Dict[str, Any]]:
    ensure_db()
    conn = connect_db()
    try:
        row = conn.execute("SELECT * FROM cs_jobs WHERE id = ?", (job_id,)).fetchone()
        return _job_dict(row) if row else None
    finally:
        conn.close()


def _job_dict(row: sqlite3.Row) -> Dict[str, Any]:
    d = dict(row)
    try:
        d["log_lines"] = json.loads(d.get("log_lines") or "[]")
    except ValueError:
        d["log_lines"] = []
    d["trigger"] = "scheduled" if d["job_type"] == "weekly_auto" else "manual"
    return d


def list_jobs(limit: int = 30, status: str = "", job_type: str = "") -> List[Dict[str, Any]]:
    ensure_db()
    clauses, params = ["1=1"], []
    for column, value in (("status", status), ("job_type", job_type)):
        if value and value.lower() != "all":
            clauses.append(f"{column} = ?")
            params.append(value)
    conn = connect_db()
    try:
        rows = conn.execute(
            f"SELECT * FROM cs_jobs WHERE {' AND '.join(clauses)} ORDER BY started_at DESC, rowid DESC LIMIT ?",
            params + [max(1, min(200, int(limit)))],
        ).fetchall()
        return [_job_dict(r) for r in rows]
    finally:
        conn.close()


def _job_outcome(stats: Dict[str, Any]) -> Tuple[str, str]:
    """Final (status, message) for an ingestion run."""
    errors = stats.get("errors") or []
    detail = "; ".join(errors[:3]) + (f"; and {len(errors) - 3} more" if len(errors) > 3 else "")
    if errors:
        return ("partial" if stats["found"] or stats["files"] > len(errors) else "failed"), detail
    if not stats["files"]:
        return "skipped", "No supported evidence files were found."
    return "completed", ""


def clear_jobs(keep_running: bool = True) -> int:
    """Clear historical ingestion and harvester job execution logs."""
    ensure_db()
    conn = connect_db()
    try:
        with conn:
            if keep_running:
                deleted = conn.execute("DELETE FROM cs_jobs WHERE status != 'running'").rowcount
            else:
                deleted = conn.execute("DELETE FROM cs_jobs").rowcount
        return deleted
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Unparsed Queue & AI Agent Parser Studio
# ---------------------------------------------------------------------------
def queue_unparsed_file(file_path: str, file_name: str, source_name: str, content: str, source_type: str = "local") -> int:
    ensure_db()
    snippet = "\n".join((content or "").splitlines()[:35])[:4000]
    if not snippet.strip():
        return 0
    if file_path.startswith(("upload://", "ephemeral://")):
        # Many archives contain a file with the same name; identify these by content.
        file_path = f"{file_path}#{hashlib.sha256(content.encode('utf-8', 'ignore')).hexdigest()[:16]}"
    conn = connect_db()
    try:
        with conn:
            existing = conn.execute(
                "SELECT id FROM cs_unparsed_queue WHERE file_path = ? AND source_name = ? AND status = 'pending'",
                (file_path, source_name[:120]),
            ).fetchone()
            if existing:
                return int(existing["id"])
            cur = conn.execute(
                """
                INSERT INTO cs_unparsed_queue(file_path, file_name, source_name, source_type, sample_snippet, status, created_at)
                VALUES(?, ?, ?, ?, ?, 'pending', ?)
                """,
                (file_path, file_name[:220], source_name[:120], source_type, _encrypt_password_for_storage(snippet), now_iso()),
            )
            return int(cur.lastrowid)
    finally:
        conn.close()


def list_unparsed_queue(status: str = "pending", limit: int = 100, redact: bool = True) -> List[Dict[str, Any]]:
    ensure_db()
    conn = connect_db()
    try:
        where, params = ("", []) if status == "all" else ("WHERE status = ?", [status])
        rows = conn.execute(f"SELECT * FROM cs_unparsed_queue {where} ORDER BY id DESC LIMIT ?", params + [limit]).fetchall()
    finally:
        conn.close()
    items = []
    for r in rows:
        item = dict(r)
        snippet = _decrypt_password_from_storage(item["sample_snippet"])
        item["sample_snippet"] = redact_evidence(snippet) if redact else snippet
        if redact:
            item["original_available"] = os.path.isfile(item.pop("file_path") or "")
        items.append(item)
    return items


def _finish_unparsed(conn: sqlite3.Connection, status: str, item_id: Optional[int] = None) -> int:
    """Resolves queue items and drops the evidence excerpt, which is no longer needed."""
    sql = "UPDATE cs_unparsed_queue SET status = ?, sample_snippet = '' WHERE status = 'pending'"
    args: List[Any] = [status]
    if item_id is not None:
        sql += " AND id = ?"
        args.append(int(item_id))
    return conn.execute(sql, args).rowcount


def _heuristic_synthesize_parser(sample_text: str, hint_family: str = "") -> Dict[str, Any]:
    """Synthesizes a Python named-group regex directly from unrecognized text structure."""
    lines = [ln.rstrip() for ln in (sample_text or "").splitlines() if ln.strip() and not ln.strip().startswith(("#", "//", "---", "==="))]
    if not lines:
        raise ValueError("Sample snippet is empty.")

    # Check 1: Delimited single lines using ->, |, ;, tab, comma, or whitespace
    for sep_name, sep_esc in [
        ("arrow", r"\s*->\s*"),
        ("pipe", r"\s*\|\s*"),
        ("semicolon", r"\s*;\s*"),
        ("tab", r"\t+"),
        ("comma", r"\s*,\s*"),
        ("colon", r":"),
    ]:
        delim_counts = [len(re.split(sep_esc, ln)) for ln in lines[:12]]
        avg_cols = sum(delim_counts) / max(1, len(delim_counts))
        if avg_cols >= 2.8:
            # Inspect sample columns to determine order of url/email/username/password
            parts = re.split(sep_esc, lines[0])
            col_types = []
            for p in parts[:4]:
                pl = p.lower()
                if "http" in pl or (re.search(r"\.[a-z]{2,}", pl) and "@" not in pl and " " not in pl):
                    col_types.append("url")
                elif "@" in pl:
                    col_types.append("email")
                else:
                    col_types.append("text")

            if len(parts) >= 3:
                g0, g1, g2 = "url", "username", "password"
                if col_types[0] == "email" and col_types[1] == "url":
                    g0, g1, g2 = "username", "url", "password"
                elif col_types[0] != "url" and col_types[1] == "url":
                    g0, g1, g2 = "username", "url", "password"
                non_sep = r"[^|;\t\r\n]+" if sep_name != "colon" else r"\S+"
                url_part = r"https?://[^\s|;\t\r\n]+|\S+" if sep_name == "colon" else non_sep
                p0 = url_part if g0 == "url" else non_sep
                p1 = url_part if g1 == "url" else non_sep
                pattern = f"^(?P<{g0}>{p0}){sep_esc}(?P<{g1}>{p1}){sep_esc}(?P<{g2}>[^\\r\\n]+)$"
                return {
                    "name": f"Auto-{sep_name.title()} Custom Parser",
                    "stealer_family": hint_family or "Custom Delimited",
                    "mode": "line_regex",
                    "pattern": pattern,
                    "explanation": f"Heuristic synthesizer detected {len(parts)}-column '{sep_name}' separated lines.",
                }

    # Check 2: Multi-line labelled key: value blocks
    url_keys = []
    user_keys = []
    pass_keys = []
    for ln in lines[:40]:
        m = re.match(r"^\s*([A-Za-z0-9 _\-]{2,24})\s*[:=]\s*(.+)$", ln)
        if not m:
            continue
        k, v = m.group(1).strip(), m.group(2).strip()
        kl = k.lower()
        vl = v.lower()
        if any(w in kl for w in ("url", "host", "site", "domain", "target", "link", "origin", "server", "web")) or "http" in vl:
            if k not in url_keys:
                url_keys.append(re.escape(k))
        elif any(w in kl for w in ("user", "login", "mail", "email", "acct", "account", "uid", "nick", "id")):
            if k not in user_keys:
                user_keys.append(re.escape(k))
        elif any(w in kl for w in ("pass", "pwd", "secret", "key", "token", "pin")):
            if k not in pass_keys:
                pass_keys.append(re.escape(k))

    if url_keys and user_keys and pass_keys:
        uk = "|".join(url_keys[:4])
        lk = "|".join(user_keys[:4])
        pk = "|".join(pass_keys[:4])
        # Determine appearance order in the first block
        first_idx = {}
        for idx, ln in enumerate(lines[:15]):
            m = re.match(r"^\s*([A-Za-z0-9 _\-]{2,24})\s*[:=]", ln)
            if m:
                esc = re.escape(m.group(1).strip())
                if esc in url_keys and "url" not in first_idx:
                    first_idx["url"] = idx
                elif esc in user_keys and "username" not in first_idx:
                    first_idx["username"] = idx
                elif esc in pass_keys and "password" not in first_idx:
                    first_idx["password"] = idx
        ordered_fields = sorted(first_idx.items(), key=lambda x: x[1])
        if len(ordered_fields) == 3:
            key_map = {"url": uk, "username": lk, "password": pk}
            parts = [f"(?:{key_map[fld]})\\s*[:=]\\s*(?P<{fld}>[^\\r\\n]+)" for fld, _ in ordered_fields]
            pattern = r"(?im)^[ \t]*" + r"[^\r\n]*(?:\r?\n[^\r\n]*){0,2}?\r?\n\s*".join(parts)
            return {
                "name": "Auto Multi-Line Key-Value Parser",
                "stealer_family": hint_family or "Custom Stealer Log",
                "mode": "block_regex",
                "pattern": pattern,
                "explanation": "Heuristic synthesizer extracted key labels and line ordering from sample block.",
            }

    # Check 3: Bracketed or spaced tabular format (e.g. "example.com   alice   Pass123")
    if all(len(ln.split()) == 3 for ln in lines[:4]) and any("." in tok or "@" in tok for tok in lines[0].split()):
        pattern = r"^(?P<url>\S+)\s+(?P<username>\S+)\s+(?P<password>[^\r\n]+)$"
        return {
            "name": "Whitespace Separated ULP Parser",
            "stealer_family": hint_family or "Custom Combo",
            "mode": "line_regex",
            "pattern": pattern,
            "explanation": "Heuristic synthesizer detected whitespace-delimited columns.",
        }

    raise ValueError("Could not automatically infer a credential pattern from the provided snippet. Configure MANTIS AI in Settings or adjust sample lines.")


def get_mantis_ai_status(*, scope_id: Optional[str] = None) -> Dict[str, Any]:
    """Checks whether MANTIS AI has an active, configured provider."""
    try:
        import ai_service as ai_mod

        pub = ai_mod.get_settings(mask=True, scope_id=scope_id)
        provider = str(pub.get("provider") or "").strip()
        availability = pub["availability"]
        return {
            "available": bool(availability["available"]),
            "state": availability["state"],
            "provider": provider,
            "provider_label": str(pub.get("provider_label") or provider or "MANTIS AI"),
            "model": str(pub.get("model") or "").strip(),
            "reason": " ".join(filter(None, (availability["message"], availability["reason"]))),
        }
    except Exception:
        logger.exception("MANTIS AI status check failed")
        return {
            "available": False, "state": "disconnected", "provider": "", "provider_label": "", "model": "",
            "reason": "MANTIS AI status is unavailable.",
        }


def ai_generate_parser(sample_snippet: str, hint_family: str = "", *, scope_id: Optional[str] = None) -> Dict[str, Any]:
    """Uses MANTIS AI to write a named-group regex. The provider only ever receives redacted evidence;
    the result is checked locally against the original sample."""
    ai_status = get_mantis_ai_status(scope_id=scope_id)
    if not ai_status.get("available"):
        raise ValueError(ai_status.get("reason") or "MANTIS AI is not configured.")

    snippet = (sample_snippet or "").strip()[:5000]
    if not snippet:
        raise ValueError("Sample text is required to generate a parser.")

    used_llm = False
    model_used = "heuristic-synthesizer"
    warning = ""
    candidate: Optional[Dict[str, Any]] = None

    try:
        import ai_service as ai_mod
        settings = ai_mod._settings_raw(scope_id=scope_id)
        system_prompt = (
            "You are MANTIS AI, a parser generator for defensive analysis of credential stealer logs.\n"
            "Given a REDACTED sample (all values are placeholders), write ONE valid Python `re` regular expression "
            "to extract every credential entry.\n"
            "CRITICAL REQUIREMENTS:\n"
            "1. Return ONLY a single valid JSON object (no markdown fences) with keys: "
            "\"name\", \"stealer_family\", \"mode\" (\"line_regex\" or \"block_regex\"), \"pattern\", \"explanation\".\n"
            "2. The `pattern` MUST contain Python named capture groups: (?P<url>...) or (?P<domain>...), (?P<username>...), and (?P<password>...).\n"
            "3. Match on labels and separators, never on the placeholder values. Real values may contain any character.\n"
            "4. Keep the regex non-greedy and safe against catastrophic backtracking."
        )
        raw_out = ai_mod.AIProvider(settings).generate([
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": f"Optional hint family: {hint_family or 'Auto-detect'}\n\nREDACTED SAMPLE:\n{redact_evidence(snippet)}"},
        ], response_format="json_object")
        parsed_json = ai_mod.parse_structured_json(raw_out, expect_array=False)
        ai_mod.log_audit(settings.get("model"), "credential_stealer", "ai_generate_parser", None, False, "ok", "")
        if isinstance(parsed_json, dict) and parsed_json.get("pattern"):
            mode = parsed_json.get("mode") if parsed_json.get("mode") in ("line_regex", "block_regex") else "block_regex"
            pattern = str(parsed_json["pattern"])
            family = str(parsed_json.get("stealer_family") or hint_family or "AI Custom")[:48]
            _validate_parser_pattern(pattern, mode, _stress_texts(snippet))
            if not _is_dangerous_catchall_regex(pattern) and test_parser_pattern(snippet, pattern, mode, family)["count"]:
                used_llm = True
                model_used = str(settings.get("model") or "mantis-ai")
                candidate = {
                    "name": str(parsed_json.get("name") or "AI Generated Stealer Parser")[:80],
                    "stealer_family": family,
                    "mode": mode,
                    "pattern": pattern,
                    "explanation": str(parsed_json.get("explanation") or "Generated by MANTIS AI.")[:300],
                }
        if candidate is None:
            warning = "The AI pattern was too broad or matched nothing, so MANTIS built one from the sample structure instead."
    except Exception as exc:
        logger.warning("AI parser generation fell back to the heuristic: %s", exc)
        warning = "MANTIS AI did not return a usable pattern, so MANTIS built one from the sample structure instead."

    if candidate is None:
        candidate = _heuristic_synthesize_parser(snippet, hint_family=hint_family)
        _validate_parser_pattern(candidate["pattern"], candidate["mode"], _stress_texts(snippet))

    test_out = test_parser_pattern(snippet, candidate["pattern"], candidate["mode"], candidate["stealer_family"])
    return {
        "parser": candidate,
        "test_matches": _redacted_matches(test_out["matches"], 50),
        "match_count": test_out["count"],
        "used_llm": used_llm,
        "model": model_used,
        "warning": warning,
    }


def save_parser_and_reparse(
    name: str,
    stealer_family: str,
    mode: str,
    pattern: str,
    description: str = "",
    sample_text: str = "",
    reparse_queue: bool = True,
) -> Dict[str, Any]:
    ensure_db()
    clean_name = (name or "").strip()[:100]
    if not clean_name:
        raise ValueError("Parser name is required.")
    clean_mode = mode if mode in ("line_regex", "block_regex") else "block_regex"
    sample = (sample_text or "")[:4000]
    _validate_parser_pattern(pattern, clean_mode, _stress_texts(sample))
    if _is_dangerous_catchall_regex(pattern):
        raise ValueError("Pattern rejected: it matches almost any text. Add labels or delimiters so it cannot corrupt multi-line logs.")

    conn = connect_db()
    try:
        with conn:
            cur = conn.execute(
                """
                INSERT INTO cs_parsers(name, stealer_family, mode, pattern, description, sample_text, is_builtin, enabled, created_at)
                VALUES(?, ?, ?, ?, ?, ?, 0, 1, ?)
                ON CONFLICT(name) DO UPDATE SET
                    stealer_family = excluded.stealer_family,
                    mode = excluded.mode,
                    pattern = excluded.pattern,
                    description = excluded.description,
                    sample_text = excluded.sample_text,
                    enabled = 1
                WHERE cs_parsers.is_builtin = 0
                """,
                (
                    clean_name, (stealer_family or "Custom")[:64], clean_mode, pattern,
                    (description or "")[:300], redact_evidence(sample), now_iso(),
                ),
            )
            if not cur.rowcount:
                raise ValueError("A built-in parser already uses this name. Choose another name.")
        parser_row = dict(conn.execute("SELECT * FROM cs_parsers WHERE name = ?", (clean_name,)).fetchone())
    finally:
        conn.close()

    reparse_stats = {"files_reparsed": 0, "creds_found": 0, "creds_new": 0, "excerpt_only": 0}
    if reparse_queue:
        reparse_stats = reparse_pending_queue()
    return {"parser": parser_row, "reparse": reparse_stats}


def reparse_pending_queue() -> Dict[str, int]:
    """Retries every pending file. `excerpt_only` counts files whose original is gone, so only the
    stored excerpt could be read and the evidence should be imported again."""
    ensure_db()
    parsers = list_parsers()
    out = {"files_reparsed": 0, "creds_found": 0, "creds_new": 0, "excerpt_only": 0}
    for item in list_unparsed_queue("pending", limit=100_000, redact=False):
        fpath = item.get("file_path") or ""
        content = ""
        on_disk = os.path.isfile(fpath)
        if on_disk:
            try:
                content = _read_text_file(fpath, max_bytes=_STREAM_THRESHOLD_BYTES)
            except OSError:
                on_disk = False
        content = content or item.get("sample_snippet") or ""
        if not content.strip():
            continue
        name = item.get("file_name") or "snippet.txt"
        vinfo = parse_victim_system_info(content, name)
        creds, pname = parse_text_with_parsers(content, name, victim_info=vinfo, parsers=parsers)
        if not creds:
            continue
        source_type = item.get("source_type") or "local"
        source_name = item.get("source_name") or "Queue Reparse"
        if on_disk and os.path.getsize(fpath) > _STREAM_THRESHOLD_BYTES:
            found, new_c, _, parsers = _ingest_large_text_file_stream(
                fpath, source_type=source_type, source_name=source_name, rel_name=name,
                victim_info=vinfo, parsers=parsers, settings={},
            )
        else:
            found, new_c = _upsert_credentials_accurate(creds, source_type, source_name, name, pname, victim_info=vinfo)
        conn = connect_db()
        try:
            with conn:
                _finish_unparsed(conn, "parsed", item["id"])
        finally:
            conn.close()
        out["files_reparsed"] += 1
        out["creds_found"] += found
        out["creds_new"] += new_c
        out["excerpt_only"] += 0 if on_disk else 1
    return out


def list_public_parsers() -> List[Dict[str, Any]]:
    """Parser catalog for the API. Older custom parsers may hold raw evidence as their sample."""
    return [p if p["is_builtin"] else {**p, "sample_text": redact_evidence(p["sample_text"])} for p in list_parsers()]


def delete_parser(parser_id: int) -> bool:
    ensure_db()
    conn = connect_db()
    try:
        cur = conn.execute("DELETE FROM cs_parsers WHERE id = ? AND is_builtin = 0", (int(parser_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def dismiss_unparsed_item(unparsed_id: int) -> bool:
    ensure_db()
    conn = connect_db()
    try:
        with conn:
            return _finish_unparsed(conn, "ignored", unparsed_id) > 0
    finally:
        conn.close()


def dismiss_all_unparsed() -> int:
    ensure_db()
    conn = connect_db()
    try:
        with conn:
            return _finish_unparsed(conn, "ignored")
    finally:
        conn.close()


def _select_credential_files(names: List[str]) -> List[str]:
    """Within each victim folder that has a password file, keeps only its password files.

    `names` are paths relative to the scanned root. Folders without one keep all
    their files, so a combo list next to extracted victim folders is still read.
    """
    def group(name: str) -> str:
        parts = name.replace("\\", "/").split("/")
        return parts[0] if len(parts) > 1 else ""

    with_passwords = {group(n) for n in names if _is_password_filename(n)}
    return [n for n in names if group(n) not in with_passwords or _is_password_filename(n)]


def _run_extractor(cmd: List[str], cwd: str, on_unpack: Callable[[int, int], None] = lambda done, total: None) -> int:
    """Runs an external unpacker, stopping it at the time, size, or disk limit."""
    proc = subprocess.Popen(cmd, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    deadline = time.monotonic() + 600
    pause = 0.1
    try:
        while True:
            try:
                code = proc.wait(timeout=pause)
            except subprocess.TimeoutExpired:
                code = None
            size = count = 0
            for dirpath, _, filenames in os.walk(cwd):
                for fn in filenames:
                    count += 1
                    try:
                        size += os.lstat(os.path.join(dirpath, fn)).st_size
                    except OSError:
                        pass
            if size > MAX_EXTRACT_BYTES or count > MAX_EXTRACT_FILES:
                raise ArchiveLimitError("The archive expands beyond the extraction limit.")
            on_unpack(size, 0)
            if code is not None:
                return code
            if time.monotonic() > deadline:
                raise ArchiveLimitError("Archive extraction timed out.")
            if shutil.disk_usage(cwd).free < DISK_FLOOR_BYTES:
                raise ArchiveLimitError("Archive extraction stopped because free disk space is low.")
            pause = min(1.0, pause * 2)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()


def _extract_zip(archive_path: str, out_dir: str, pwds: List[str],
                 on_unpack: Callable[[int, int], None] = lambda done, total: None) -> None:
    root = os.path.realpath(out_dir)
    with zipfile.ZipFile(archive_path, "r") as zf:
        wanted = []
        for info in zf.infolist():
            name = info.filename.replace("\\", "/")
            base = os.path.basename(name).lower()
            if info.is_dir() or not base.endswith(TEXT_EXTS + ARCHIVE_EXTS):
                continue
            if any(p.lower() in NON_CRED_DIRNAMES for p in name.split("/")[:-1]):
                continue
            if base not in SYSINFO_FILENAMES and _is_non_cred_filename(base):
                continue
            target = os.path.realpath(os.path.join(root, name))
            if not target.startswith(root + os.sep):
                logger.warning("Skipped an archive entry that points outside the extraction folder")
                continue
            wanted.append((info, target))
        if len(wanted) > MAX_EXTRACT_FILES or sum(i.file_size for i, _ in wanted) > MAX_EXTRACT_BYTES:
            raise ArchiveLimitError("The archive expands beyond the extraction limit.")
        if sum(i.file_size for i, _ in wanted) > shutil.disk_usage(root).free - DISK_FLOOR_BYTES:
            raise ArchiveLimitError("Not enough free disk space to extract this archive.")
        total = sum(i.file_size for i, _ in wanted)
        for pwd in pwds:
            done = 0
            pwd_bytes = pwd.encode("utf-8") if pwd else None
            try:
                for info, target in wanted:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    with zf.open(info, pwd=pwd_bytes) as src, open(target, "wb") as dst:
                        while chunk := src.read(1024 * 1024):
                            dst.write(chunk)
                            done += len(chunk)
                            on_unpack(done, total)
                return
            except (RuntimeError, zipfile.BadZipFile, zlib.error, EOFError, NotImplementedError):
                continue  # wrong password or damaged entry
    raise ValueError("The ZIP archive is damaged or requires a different password.")


# ---------------------------------------------------------------------------
# Archive Extraction & File Processing Helpers
# ---------------------------------------------------------------------------
def _extract_passwords_from_text(text: str) -> List[str]:
    found = []
    for m in PASSWORD_HINT_RE.finditer(text or ""):
        cand = m.group(1).strip()
        if cand and cand not in found:
            found.append(cand)
    return found


def _extract_archive_to_dir(archive_path: str, out_dir: str, password_candidates: Optional[List[str]] = None,
                            on_unpack: Callable[[int, int], None] = lambda done, total: None) -> None:
    """Unpacks an archive. `on_unpack(done, total)` receives bytes; total is 0 when it is unknown."""
    if os.path.getsize(archive_path) == 0:
        raise ValueError("The archive is empty (0 bytes).")
    pwds = list(dict.fromkeys((password_candidates or []) + COMMON_ARCHIVE_PASSWORDS))

    ext = Path(archive_path).suffix.lower()
    if ext == ".zip":
        if not zipfile.is_zipfile(archive_path):
            raise ValueError("The file is not a valid ZIP archive.")
        _extract_zip(archive_path, out_dir, pwds, on_unpack)
        return
    if ext not in ARCHIVE_EXTS:
        raise ValueError("Unsupported archive type.")

    seven_zip = shutil.which("7z") or shutil.which("7zz")
    if not seven_zip and os.name == "nt":
        for env_var in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
            program_dir = os.environ.get(env_var)
            candidate = Path(program_dir or "") / "7-Zip" / "7z.exe"
            if program_dir and candidate.is_file():
                seven_zip = str(candidate)
                break
    bsdtar = shutil.which("bsdtar")
    if not bsdtar and os.name == "nt":
        candidate = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "tar.exe"
        if candidate.is_file():
            bsdtar = str(candidate)

    archive = os.path.abspath(archive_path)
    commands = [[seven_zip, "x", "-y", f"-p{pwd}", "--", archive] for pwd in pwds] if seven_zip else []
    if bsdtar:
        commands.append([bsdtar, "-xf", archive])
    if not commands:
        raise ValueError(f"Install 7-Zip on the MANTIS host to unpack {ext.upper()[1:]} archives.")

    for cmd in commands:
        # Failed password attempts can leave partial files. Only keep a successful extraction.
        with tempfile.TemporaryDirectory(dir=out_dir, ignore_cleanup_errors=True) as attempt_dir:
            try:
                code = _run_extractor(cmd, attempt_dir, on_unpack)
            except OSError:
                continue
            if code == 0:
                for entry in Path(attempt_dir).iterdir():
                    shutil.move(str(entry), str(Path(out_dir) / entry.name))
                return
    raise ValueError(f"Could not unpack the {ext.upper()[1:]} archive. Check its password, integrity, and whether all parts are available.")


def _handle_unparsed_file(
    stored_path: str,
    rel_name: str,
    source_type: str,
    source_name: str,
    content: str,
    victim_info: Dict[str, str],
    parsers: List[Dict[str, Any]],
    settings: Dict[str, Any],
    job_id: Optional[str] = None,
) -> Tuple[int, int, int, List[Dict[str, Any]]]:
    """Queues an unrecognized non-empty text file and optionally asks MANTIS AI for a parser."""
    if not (content or "").strip() or _is_non_cred_filename(rel_name):
        return 0, 0, 0, parsers
    qid = queue_unparsed_file(stored_path, rel_name, source_name, content, source_type)
    if not qid:
        return 0, 0, 0, parsers
    # `settings` is shared by the whole run, which bounds AI requests per job.
    attempts = settings.get("_ai_attempts", 0)
    if settings.get("auto_ai_parse") and attempts < MAX_AI_PARSERS_PER_RUN and get_mantis_ai_status().get("available"):
        settings["_ai_attempts"] = attempts + 1
        try:
            excerpt = "\n".join(content.splitlines()[:35])
            gen = ai_generate_parser(excerpt, hint_family=victim_info.get("stealer_family", ""))
            if gen.get("match_count", 0) > 0:
                p_spec = gen["parser"]
                taken = {p["name"] for p in parsers}
                name, n = p_spec["name"], 2
                while name in taken:
                    name, n = f"{p_spec['name'][:90]} ({n})", n + 1
                save_parser_and_reparse(
                    name, p_spec["stealer_family"], p_spec["mode"],
                    p_spec["pattern"], p_spec.get("explanation", ""), excerpt, reparse_queue=False,
                )
                parsers = list_parsers()
                creds2, pname2 = parse_text_with_parsers(content, rel_name, victim_info=victim_info, parsers=parsers)
                if creds2:
                    f2, n2 = _upsert_credentials_accurate(
                        creds2, source_type, source_name, rel_name, pname2, victim_info=victim_info
                    )
                    conn = connect_db()
                    try:
                        with conn:
                            _finish_unparsed(conn, "parsed", qid)
                    finally:
                        conn.close()
                    if job_id:
                        _job_update(job_id, log_msg=f"New parser '{name}' matched {f2} records in {rel_name}")
                    return f2, n2, 0, parsers
        except Exception as exc:
            logger.warning("Automatic parser generation failed for a queued file: %s", exc)
    return 0, 0, 1, parsers


def _record_uploaded_source(fname: str, files_count: int, creds_found: int, unparsed_count: int) -> None:
    """Records or updates a direct browser upload inside cs_sources_local so it appears in Sources."""
    ensure_db()
    ts = now_iso()
    folder_key = f"upload://{fname}"
    label = f"Uploaded: {fname}"[:120]
    status = "unparsed" if (creds_found == 0 and unparsed_count > 0) else "ready"
    conn = connect_db()
    try:
        conn.execute(
            """
            INSERT INTO cs_sources_local
            (folder_path, label, recursive, auto_weekly, last_scanned_at, files_scanned, total_creds, status, created_at)
            VALUES (?, ?, 0, 0, ?, ?, ?, ?, ?)
            ON CONFLICT(folder_path) DO UPDATE SET
                label = excluded.label,
                last_scanned_at = excluded.last_scanned_at,
                files_scanned = cs_sources_local.files_scanned + excluded.files_scanned,
                total_creds = MAX(cs_sources_local.total_creds, excluded.total_creds),
                status = excluded.status
            """,
            (folder_key, label, ts, max(1, int(files_count)), int(creds_found), status, ts),
        )
        conn.commit()
    finally:
        conn.close()


_STREAM_THRESHOLD_BYTES = 10 * 1024 * 1024  # larger files are never read whole
_STREAM_MIN_BYTES = 1024 * 1024
_STREAM_CHUNK_BYTES = 256 * 1024  # small enough to report progress about once a second


def _detect_stream_encoding(head: bytes) -> Tuple[str, int]:
    """Detects text encoding and BOM byte length from the leading bytes of a file."""
    if head.startswith(b"\xff\xfe"):
        return "utf-16-le", 2
    if head.startswith(b"\xfe\xff"):
        return "utf-16-be", 2
    if head.startswith(b"\xef\xbb\xbf"):
        return "utf-8", 3
    if head[:256].count(b"\x00") > 10:
        return "utf-16-le", 0
    return "utf-8", 0


def _decode_stream_bytes(raw: bytes, enc: str) -> str:
    return raw.decode(enc, errors="ignore").replace("\ufeff", "").replace("\x00", "")


class _FormatNotDetected(Exception):
    """The start of a file did not identify its format."""


def _ingest_large_text_file_stream(
    tf: str,
    *,
    source_type: str,
    source_name: str,
    rel_name: str,
    victim_info: Dict[str, str],
    parsers: List[Dict[str, Any]],
    settings: Dict[str, Any],
    job_id: Optional[str] = None,
    on_progress: Callable[[float, int], None] = lambda fraction, found: None,
    force_parser_name: Optional[str] = None,
    is_ephemeral: bool = False,
) -> Tuple[int, int, int, List[Dict[str, Any]]]:
    """Streams large text files in line-aligned chunks with batched SQLite upserts.

    `on_progress(fraction, found)` runs after every chunk with the share of bytes parsed.
    Raises _FormatNotDetected when the first part of a file small enough to read whole matches no parser.
    """
    ensure_db()
    file_size = os.path.getsize(tf)
    if file_size <= 0:
        return 0, 0, 0, parsers

    with open(tf, "rb") as fb:
        sample_bytes = fb.read(256 * 1024)
    enc, bom_len = _detect_stream_encoding(sample_bytes)
    sample_text = _decode_stream_bytes(sample_bytes[bom_len:], enc)
    if not sample_text.strip():
        return 0, 0, 0, parsers

    vinfo = dict(victim_info or {})
    if not vinfo.get("stealer_family"):
        vinfo["stealer_family"] = detect_stealer_family(tf, sample_text, "")

    sample_creds, pname = parse_text_with_parsers(
        sample_text, rel_name, victim_info=vinfo, parsers=parsers, update_match_stats=False,
        force_parser_name=force_parser_name,
    )

    conn = connect_db()
    total_found = 0
    total_new = 0
    t_start = time.time()
    try:
        start_count = int(conn.execute("SELECT COUNT(*) FROM cs_credentials").fetchone()[0])
        if not sample_creds and file_size <= _STREAM_THRESHOLD_BYTES:
            raise _FormatNotDetected()
        if not sample_creds:
            stored_unparsed = f"ephemeral://{rel_name}" if is_ephemeral else tf
            f2, _, unp2, parsers = _handle_unparsed_file(
                stored_unparsed,
                rel_name,
                source_type,
                source_name,
                sample_text,
                vinfo,
                parsers,
                settings,
                job_id=job_id,
            )
            if unp2 > 0:
                return 0, 0, unp2, parsers
            sample_creds, pname = parse_text_with_parsers(
                sample_text, rel_name, victim_info=vinfo, parsers=parsers, update_match_stats=False,
                force_parser_name=force_parser_name,
            )
            if not sample_creds:
                end_count = int(conn.execute("SELECT COUNT(*) FROM cs_credentials").fetchone()[0])
                return f2, max(0, end_count - start_count), 0, parsers

        # Lock onto the winning parser specification so we run ONLY 1 regex per chunk
        parser_spec = next((p for p in parsers if p.get("name") == pname), None)
        parser_id = int(parser_spec["id"]) if parser_spec else 0
        if pname == ORDER_AGNOSTIC_PARSER:
            parser_spec = None  # matched by _parse_order_agnostic_blocks, not by the listed regex
        is_block_mode = pname == ORDER_AGNOSTIC_PARSER or (parser_spec is not None and parser_spec.get("mode") == "block_regex")
        default_fam = vinfo.get("stealer_family") or (parser_spec.get("stealer_family") if parser_spec else "") or "Unknown"
        fallback_dom = _fallback_domain_from_filename(rel_name)
        rules = list_watchlist(conn)
        mb_total = max(1, (file_size + (1024 * 1024) - 1) // (1024 * 1024))

        if job_id:
            _job_update(
                job_id,
                log_msg=f"Streaming {rel_name} ({mb_total} MB) using parser '{pname}'...",
            )

        with open(tf, "rb") as fb:
            fb.seek(bom_len)
            chunk_idx = 0
            while True:
                buf = fb.read(_STREAM_CHUNK_BYTES)
                if not buf:
                    break
                tail = fb.readline()
                if tail:
                    buf += tail
                if enc == "utf-16-le" and (len(buf) % 2 == 1 or buf.endswith(b"\n")):
                    extra = fb.read(1)
                    if extra:
                        buf += extra

                # Align multi-line stealer blocks cleanly at blank line boundary
                if is_block_mode:
                    guard = 0
                    while guard < 32:
                        extra_ln = fb.readline()
                        if not extra_ln:
                            break
                        if enc == "utf-16-le" and len(extra_ln) % 2 == 1:
                            ex = fb.read(1)
                            if ex:
                                extra_ln += ex
                        buf += extra_ln
                        guard += 1
                        if not _decode_stream_bytes(extra_ln, enc).strip(" \t\r\n=-*_~#"):
                            break  # blank line or separator

                chunk_idx += 1
                chunk_text = _decode_stream_bytes(buf, enc)
                if not chunk_text.strip():
                    continue

                if parser_spec is not None:
                    chunk_creds = test_parser_pattern(
                        chunk_text,
                        parser_spec["pattern"],
                        parser_spec.get("mode", "block_regex"),
                        default_fam,
                    )["matches"]
                else:
                    chunk_creds = _parse_order_agnostic_blocks(chunk_text, default_fam)
                if not chunk_creds:  # the format changed part-way through the file
                    chunk_creds, _ = parse_text_with_parsers(chunk_text, rel_name, victim_info=vinfo, parsers=parsers, update_match_stats=False)

                if chunk_creds and fallback_dom:
                    fb_dom = fallback_dom.lower()
                    for item in chunk_creds:
                        if not item.get("domain"):
                            item["domain"] = fb_dom
                        if not item.get("url"):
                            item["url"] = fb_dom

                if chunk_creds:
                    f_cnt, _ = _upsert_credentials_accurate(
                        chunk_creds,
                        source_type,
                        source_name,
                        rel_name,
                        pname,
                        victim_info=vinfo,
                        conn=conn,
                        rules=rules,
                        measure_new=False,
                    )
                    total_found += f_cnt

                bytes_done = fb.tell()
                on_progress(min(1.0, bytes_done / file_size), total_found)
                if job_id and chunk_idx % 20 == 0:
                    _job_update(job_id, log_msg=f"{rel_name}: {_mb(bytes_done)} of {_mb(file_size)}, {total_found:,} parsed so far")

        end_count = int(conn.execute("SELECT COUNT(*) FROM cs_credentials").fetchone()[0])
        total_new = max(0, end_count - start_count)
        if total_found and parser_id:
            conn.execute("UPDATE cs_parsers SET matches_count = matches_count + ? WHERE id = ?", (total_found, parser_id))
            conn.commit()

        elapsed = max(0.01, time.time() - t_start)
        if job_id:
            _job_update(
                job_id,
                log_msg=f"Completed streaming {rel_name} ({mb_total} MB): {total_found:,} matches ({total_new:,} new) in {elapsed:.1f}s ({mb_total / elapsed:.1f} MB/s).",
            )
    finally:
        conn.close()

    return total_found, total_new, 0, parsers


def _file_size(path: str) -> int:
    """Bytes of evidence in a file. ZIP archives count unpacked, so they weigh what they cost to parse."""
    if path.lower().endswith(".zip"):
        try:
            with zipfile.ZipFile(path) as zf:
                return sum(i.file_size for i in zf.infolist() if i.filename.lower().endswith(TEXT_EXTS + ARCHIVE_EXTS))
        except (OSError, ValueError, zipfile.BadZipFile):
            pass
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _ingest_directory_files(
    root_dir: str,
    *,
    source_type: str,
    source_name: str,
    recursive: bool = True,
    job_id: Optional[str] = None,
    password_hints: Optional[List[str]] = None,
    is_ephemeral: bool = False,
    delete_after_parse: bool = False,
    on_progress: Optional[Callable[..., None]] = None,
    force_parser_name: Optional[str] = None,
    settings: Optional[Dict[str, Any]] = None,
    depth: int = 0,
) -> Dict[str, Any]:
    """Scans local text files and archives and parses credentials into the database."""
    parsers = list_parsers()
    settings = settings if settings is not None else get_settings()
    delete_after_parse = bool(delete_after_parse or settings.get("delete_after_parse", False)) and not is_ephemeral
    stats: Dict[str, Any] = {"files": 0, "found": 0, "new": 0, "unparsed": 0, "deleted": 0, "errors": []}
    text_files: List[str] = []
    archive_files: List[str] = []
    victim_dirs: Dict[str, Dict[str, str]] = {}
    processed = 0

    if job_id and on_progress is None:
        on_progress = _JobProgress(job_id)
    # Progress is measured in bytes of evidence, so one large file advances the bar as it is read.
    total_bytes = done_bytes = 0

    def report_progress(fraction: Optional[float], stage: str, name: str, detail: str = "", *,
                        size: int = 0, found: int = 0, new: int = 0, unparsed: int = 0) -> None:
        """`fraction` is the finished share of the current item, which is `size` bytes."""
        if on_progress is None:
            return
        overall = None if fraction is None else (done_bytes + fraction * size) / max(1, total_bytes)
        extra = {"files_processed": processed} if job_id else {}
        on_progress(overall, stage, name, detail, creds_found=stats["found"] + found,
                    creds_new=stats["new"] + new, unparsed_files=stats["unparsed"] + unparsed, **extra)

    def record_error(message: str) -> None:
        stats["errors"].append(message)
        if job_id:
            _job_update(job_id, log_msg=message)

    def delete_original(path: str, name: str) -> None:
        try:
            os.remove(path)
            stats["deleted"] += 1
            if job_id:
                _job_update(job_id, log_msg=f"Deleted after parsing: {name}")
        except OSError as exc:
            logger.warning("Could not delete a parsed evidence file: %s", exc)

    if os.path.isfile(root_dir):
        low = root_dir.lower()
        if low.endswith(ARCHIVE_EXTS):
            archive_files.append(root_dir)
        elif low.endswith(TEXT_EXTS):
            text_files.append(root_dir)
    else:
        candidates = []
        for dirpath, dirnames, filenames in os.walk(root_dir):
            # Prune non-cred directories from traversal in-place (autofills, cookies, discord, steam, etc.)
            dirnames[:] = [d for d in dirnames if d.lower() not in NON_CRED_DIRNAMES]
            for fn in filenames:
                full = os.path.join(dirpath, fn)
                low = fn.lower()
                if is_ephemeral and os.path.islink(full):
                    continue
                if low in SYSINFO_FILENAMES:
                    try:
                        victim_dirs[dirpath] = parse_victim_system_info(_read_text_file(full, max_bytes=200_000), low)
                    except OSError:
                        pass
                elif _is_non_cred_filename(low):
                    continue
                elif low.endswith(TEXT_EXTS):
                    candidates.append(os.path.relpath(full, root_dir))
                elif low.endswith(ARCHIVE_EXTS):
                    archive_files.append(full)
            if not recursive:
                break
        text_files = [os.path.join(root_dir, n) for n in _select_credential_files(candidates)]

    def victim_info_for(path: str) -> Dict[str, str]:
        """Telemetry from the nearest System.txt at or above the file."""
        folder = os.path.dirname(path)
        while True:
            if folder in victim_dirs:
                return dict(victim_dirs[folder])
            parent = os.path.dirname(folder)
            if folder == root_dir or parent == folder:
                return {}
            folder = parent

    total_items = len(text_files) + len(archive_files)
    sizes = {path: _file_size(path) for path in text_files + archive_files}
    total_bytes = sum(sizes.values())
    if job_id:
        _job_update(job_id, files_total=total_items, log_msg=f"Discovered {len(text_files)} text files and {len(archive_files)} archives in {source_name}")

    for index, tf in enumerate(text_files):
        rel_name = os.path.basename(tf)
        position = f"file {index + 1:,} of {total_items:,}" if total_items > 1 else ""
        if index:
            done_bytes += sizes[text_files[index - 1]]
        report_progress(0, STAGE_PARSE, rel_name, position)
        processed += 1
        stats["files"] += 1
        try:
            fsize = sizes[tf]
            if fsize == 0:
                continue
            vinfo = victim_info_for(tf)
            streamed = fsize > _STREAM_MIN_BYTES
            if streamed:
                def report_stream(fraction: float, found: int, name=rel_name, size=fsize, position=position) -> None:
                    read = f"{_mb(fraction * size)} of {_mb(size)}"
                    report_progress(fraction, STAGE_PARSE, name, f"{position} · {read}" if position else read, size=size, found=found)

                try:
                    found, new, unparsed, parsers = _ingest_large_text_file_stream(
                        tf,
                        source_type=source_type,
                        source_name=source_name,
                        rel_name=rel_name,
                        victim_info=vinfo,
                        parsers=parsers,
                        settings=settings,
                        job_id=job_id,
                        on_progress=report_stream,
                        force_parser_name=force_parser_name,
                        is_ephemeral=is_ephemeral,
                    )
                except _FormatNotDetected:
                    streamed = False
            if not streamed:
                content = _read_text_file(tf, max_bytes=_STREAM_THRESHOLD_BYTES)
                if not vinfo.get("stealer_family"):
                    vinfo["stealer_family"] = detect_stealer_family(tf, content, "")
                creds, pname = parse_text_with_parsers(content, rel_name, victim_info=vinfo, parsers=parsers, force_parser_name=force_parser_name)
                if creds:
                    found, new = _upsert_credentials_accurate(creds, source_type, source_name, rel_name, pname, victim_info=vinfo)
                    unparsed = 0
                else:
                    found, new, unparsed, parsers = _handle_unparsed_file(
                        f"ephemeral://{rel_name}" if is_ephemeral else tf,
                        rel_name, source_type, source_name, content, vinfo, parsers, settings, job_id=job_id,
                    )
        except (OSError, sqlite3.Error, RuntimeError) as exc:
            logger.warning("Evidence file could not be processed: %s", exc)
            record_error(f"{rel_name}: could not be processed ({type(exc).__name__})")
            continue
        stats["found"] += found
        stats["new"] += new
        stats["unparsed"] += unparsed
        # Never delete evidence that produced nothing or is waiting for a parser.
        if delete_after_parse and found and not unparsed:
            delete_original(tf, rel_name)

    # Process archives via temporary directory
    if text_files:
        done_bytes += sizes[text_files[-1]]
    for af in archive_files:
        stats["files"] += 1
        aname = os.path.basename(af)
        asize = sizes[af]

        # `name` is the file inside the archive.
        def report_archive(fraction, stage, name, detail="", creds_found=0, creds_new=0, unparsed_files=0, aname=aname, asize=asize) -> None:
            report_progress(fraction, stage, name, " · ".join(p for p in (f"in {aname}", detail) if p),
                            size=asize, found=creds_found, new=creds_new, unparsed=unparsed_files)

        def report_unpack(done: int, total: int, aname=aname) -> None:
            detail = f"{done * 100 // total}% unpacked, {_mb(done)} of {_mb(total)}" if total else f"{_mb(done)} unpacked"
            report_progress(None, STAGE_EXTRACT, aname, detail)

        report_progress(None, STAGE_EXTRACT, aname)
        tmp_ext = tempfile.mkdtemp(prefix="cs_archive_")
        try:
            if depth >= MAX_ARCHIVE_DEPTH:
                raise ArchiveLimitError(f"archives nested more than {MAX_ARCHIVE_DEPTH} levels deep are not opened")
            _extract_archive_to_dir(af, tmp_ext, password_candidates=password_hints, on_unpack=report_unpack)
            sub = _ingest_directory_files(
                tmp_ext,
                source_type=source_type,
                source_name=f"{source_name} / {aname}",
                password_hints=password_hints,
                is_ephemeral=True,
                on_progress=report_archive if on_progress else None,
                force_parser_name=force_parser_name,
                settings=settings,
                depth=depth + 1,
            )
            for key in ("files", "found", "new", "unparsed"):
                stats[key] += sub[key]
            for message in sub["errors"]:
                record_error(f"{aname} / {message}")
            if delete_after_parse and sub["found"] and not sub["unparsed"] and not sub["errors"]:
                delete_original(af, aname)
        except (ValueError, OSError, zipfile.BadZipFile) as exc:
            record_error(f"{aname}: {exc}")
        finally:
            shutil.rmtree(tmp_ext, ignore_errors=True)
            processed += 1
            done_bytes += asize
            if job_id:
                _job_update(
                    job_id, files_processed=processed, creds_found=stats["found"],
                    creds_new=stats["new"], unparsed_files=stats["unparsed"],
                )

    # Prune folders this run emptied
    if stats["deleted"] and os.path.isdir(root_dir):
        for dirpath, _, _ in os.walk(root_dir, topdown=False):
            if dirpath != root_dir:
                try:
                    os.rmdir(dirpath)  # only succeeds when empty
                except OSError:
                    pass

    if job_id:
        del_note = f", {stats['deleted']} deleted after parsing" if stats["deleted"] else ""
        _job_update(
            job_id,
            files_processed=total_items,
            creds_found=stats["found"],
            creds_new=stats["new"],
            unparsed_files=stats["unparsed"],
            log_msg=f"Scan finished: {stats['files']} files{del_note}, {stats['found']} parsed ({stats['new']} new).",
        )
    return stats


def _is_upload_record(source: Dict[str, Any]) -> bool:
    return str(source.get("folder_path") or "").startswith("upload://")


def _claim_local_source(source_id: int) -> bool:
    conn = connect_db()
    try:
        with conn:
            return conn.execute(
                "UPDATE cs_sources_local SET status = 'scanning' WHERE id = ? AND status != 'scanning'", (int(source_id),)
            ).rowcount > 0
    finally:
        conn.close()


def _scan_local_source(src: Dict[str, Any], job_id: str, settings: Dict[str, Any], *, delete_after_parse: bool,
                       parser_name: Optional[str] = None) -> Dict[str, Any]:
    """Scans one claimed source and records the outcome on it."""
    status, stats = "error", None
    try:
        if not os.path.exists(src["folder_path"]):
            raise ValueError(f"{src['label']}: the folder or file is not available")
        stats = _ingest_directory_files(
            src["folder_path"], source_type="local", source_name=src["label"] or src["folder_path"],
            recursive=bool(src.get("recursive", 1)), job_id=job_id, delete_after_parse=delete_after_parse,
            force_parser_name=parser_name, settings=settings,
        )
        status = "error" if _job_outcome(stats)[0] == "failed" else "ready"
        return stats
    finally:
        conn = connect_db()
        try:
            with conn:
                if stats is None:
                    conn.execute("UPDATE cs_sources_local SET status = ? WHERE id = ?", (status, src["id"]))
                else:
                    conn.execute(
                        """UPDATE cs_sources_local SET status = ?, last_scanned_at = ?, files_scanned = ?,
                                  total_creds = total_creds + ? WHERE id = ?""",
                        (status, now_iso(), stats["files"], stats["new"], src["id"]),
                    )
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Local Folder Picker & Local Ingestion API
# ---------------------------------------------------------------------------
def _run_windows_picker(dialog_setup: str, path_property: str) -> Dict[str, Any]:
    """Runs a native STA PowerShell WinForms file/folder picker dialog and returns the selected path."""
    try:
        if deployment_config.is_server_mode():
            return {
                "selected": False,
                "path": "",
                "error": "Native GUI file pickers are disabled in Server Mode. Use Web Upload or the Server Staging directory.",
            }
    except Exception:
        pass

    if os.name != "nt":
        return {"selected": False, "path": "", "error": "The picker requires a Windows desktop. Enter a path on the MANTIS host to scan it."}

    ps_script = f"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
Add-Type -AssemblyName System.Windows.Forms
if (-not [System.Windows.Forms.SystemInformation]::UserInteractive) {{
    throw 'Start MANTIS in your Windows desktop session, or enter the path manually.'
}}

{dialog_setup}
$owner = New-Object System.Windows.Forms.Form
$owner.ShowInTaskbar = $false
$owner.TopMost = $true
$owner.Opacity = 0
try {{
    $owner.Show()
    $owner.Activate()
    if ($dlg.ShowDialog($owner) -eq [System.Windows.Forms.DialogResult]::OK) {{
        [Console]::Out.Write($dlg.{path_property})
    }}
}} finally {{
    $dlg.Dispose()
    $owner.Dispose()
}}
"""
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Sta", "-Command", ps_script],
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=120,
        )
    except subprocess.TimeoutExpired:
        return {"selected": False, "path": "", "error": "The Windows picker timed out. Open it again or enter the path manually."}
    except OSError as exc:
        return {"selected": False, "path": "", "error": f"Could not launch the Windows picker: {exc}"}

    if proc.returncode:
        detail = proc.stderr.strip().splitlines()
        message = detail[0] if detail else f"PowerShell exited with code {proc.returncode}."
        return {"selected": False, "path": "", "error": f"Could not open the Windows picker: {message}"}
    if proc.stdout and not os.path.exists(proc.stdout):
        return {"selected": False, "path": "", "error": "The selected path is no longer accessible. Select it again or enter a different path."}
    return {"selected": bool(proc.stdout), "path": proc.stdout}


def browse_local_folder() -> Dict[str, Any]:
    """Opens native Windows folder picker dialog and returns the selected path."""
    return _run_windows_picker(
        "$dlg = New-Object System.Windows.Forms.FolderBrowserDialog; "
        "$dlg.Description = 'Select a Credential Stealer logs folder'; "
        "$dlg.ShowNewFolderButton = $false",
        "SelectedPath",
    )


def browse_local_file() -> Dict[str, Any]:
    """Opens native Windows file picker dialog for single/multi-GB .txt or archive files."""
    return _run_windows_picker(
        "$dlg = New-Object System.Windows.Forms.OpenFileDialog; "
        "$dlg.Title = 'Select a Credential Stealer log or archive'; "
        "$dlg.Filter = 'Stealer & Combo Files (*.txt;*.log;*.csv;*.zip;*.rar;*.7z)|*.txt;*.log;*.csv;*.zip;*.rar;*.7z|All Files (*.*)|*.*'",
        "FileName",
    )


def list_local_sources() -> List[Dict[str, Any]]:
    ensure_db()
    conn = connect_db()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM cs_sources_local ORDER BY id DESC").fetchall()]
    finally:
        conn.close()


def add_and_scan_local_folder(
    folder_path: str,
    label: str = "",
    recursive: bool = True,
    auto_weekly: bool = True,
    background: bool = True,
    delete_after_parse: bool = False,
    parser_name: Optional[str] = None,
) -> Dict[str, Any]:
    ensure_db()
    raw_path = (folder_path or "").strip().strip('"')
    if not raw_path:
        raise ValueError("Enter a folder or file path.")
    if raw_path.startswith("staging:"):
        raw_path = deployment_config.resolve_staging_ref(raw_path, "stealer_logs")
    clean_path = os.path.normpath(raw_path)
    if not os.path.exists(clean_path):
        raise ValueError(f"Path does not exist: {clean_path}")
    if os.path.isfile(clean_path) and not clean_path.lower().endswith(TEXT_EXTS + ARCHIVE_EXTS):
        raise ValueError(f"Unsupported file type. Use {', '.join(TEXT_EXTS + ARCHIVE_EXTS)}.")

    clean_label = (label or os.path.basename(clean_path) or clean_path)[:120]
    conn = connect_db()
    try:
        with conn:
            conn.execute(
                """
                INSERT INTO cs_sources_local(folder_path, label, recursive, auto_weekly, delete_after_parse, status, created_at)
                VALUES(?, ?, ?, ?, ?, 'ready', ?)
                ON CONFLICT(folder_path) DO UPDATE SET
                    label = excluded.label,
                    recursive = excluded.recursive,
                    auto_weekly = excluded.auto_weekly,
                    delete_after_parse = excluded.delete_after_parse
                """,
                (clean_path, clean_label, int(bool(recursive)), int(bool(auto_weekly)), int(bool(delete_after_parse)), now_iso()),
            )
        src_row = dict(conn.execute("SELECT * FROM cs_sources_local WHERE folder_path = ?", (clean_path,)).fetchone())
    finally:
        conn.close()
    if not _claim_local_source(src_row["id"]):
        raise DuplicateError("This source is already being scanned.")
    src_row["status"] = "scanning"

    job_id = _job_create("local_folder", clean_label)

    def _run() -> None:
        try:
            stats = _scan_local_source(src_row, job_id, get_settings(), delete_after_parse=delete_after_parse, parser_name=parser_name)
            status, message = _job_outcome(stats)
            _job_update(job_id, status=status, error_msg=message)
        except Exception as exc:
            logger.exception("Local evidence scan failed")
            _job_update(job_id, status="failed", error_msg=str(exc), log_msg=f"Scan failed: {exc}")

    if background:
        threading.Thread(target=_run, daemon=True, name=f"cs-local-{job_id}").start()
    else:
        _run()
    return {"source": src_row, "job_id": job_id}


def scan_local_source_by_id(
    source_id: int,
    background: bool = True,
    delete_after_parse: Optional[bool] = None,
    parser_name: Optional[str] = None,
) -> Dict[str, Any]:
    ensure_db()
    conn = connect_db()
    try:
        row = conn.execute("SELECT * FROM cs_sources_local WHERE id = ?", (int(source_id),)).fetchone()
    finally:
        conn.close()
    if not row:
        raise LookupError("Local folder source not found.")
    src = dict(row)
    if _is_upload_record(src):
        raise ValueError("Uploaded evidence is not kept on disk. Upload the file again to rescan it.")
    return add_and_scan_local_folder(
        src["folder_path"],
        src["label"],
        bool(src.get("recursive", 1)),
        bool(src.get("auto_weekly", 1)),
        background=background,
        delete_after_parse=bool(src.get("delete_after_parse", 0)) if delete_after_parse is None else bool(delete_after_parse),
        parser_name=parser_name,
    )


def delete_local_source(source_id: int) -> bool:
    ensure_db()
    conn = connect_db()
    try:
        cur = conn.execute("DELETE FROM cs_sources_local WHERE id = ?", (int(source_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def ingest_staged_files(
    staged_files: List[Tuple[str, str]],
    source_label: str = "Browser Upload",
    parser_name: Optional[str] = None,
    job_id: str = "",
) -> Dict[str, Any]:
    """Ingests files uploaded directly from the browser (already saved into a temp dir)."""
    job_id = _job_create("upload", source_label, files_total=len(staged_files), job_id=job_id)
    progress = _JobProgress(job_id)
    sizes = [_file_size(path) for _, path in staged_files]
    total_bytes = max(1, sum(sizes))
    totals: Dict[str, Any] = {"files": 0, "found": 0, "new": 0, "unparsed": 0, "errors": []}
    file_summaries: List[Dict[str, Any]] = []
    settings = {**get_settings(), "delete_after_parse": False}
    try:
        for idx, (fname, fpath) in enumerate(staged_files):
            _job_update(job_id, files_processed=idx, current_file=fname, stage_detail="")
            before = sum(sizes[:idx])
            if not fname.lower().endswith(TEXT_EXTS + ARCHIVE_EXTS):
                stats: Dict[str, Any] = {"files": 1, "found": 0, "new": 0, "unparsed": 0, "errors": [f"{fname}: unsupported file type"]}
            else:
                def on_progress(fraction, stage, name, detail="", creds_found=0, creds_new=0, unparsed_files=0, before=before, size=sizes[idx]) -> None:
                    overall = None if fraction is None else (before + fraction * size) / total_bytes
                    progress(overall, stage, name, detail, creds_found=totals["found"] + creds_found,
                             creds_new=totals["new"] + creds_new, unparsed_files=totals["unparsed"] + unparsed_files)

                stats = _ingest_directory_files(
                    fpath, source_type="upload", source_name=fname, is_ephemeral=True,
                    force_parser_name=parser_name, settings=settings, on_progress=on_progress,
                )
                if _job_outcome(stats)[0] != "failed":
                    _record_uploaded_source(fname, stats["files"], stats["found"], stats["unparsed"])
            for key in ("files", "found", "new", "unparsed"):
                totals[key] += stats[key]
            totals["errors"] += stats["errors"]
            for error in stats["errors"]:
                _job_update(job_id, log_msg=error)
            file_summaries.append({
                "file_name": fname,
                "creds_found": stats["found"],
                "creds_new": stats["new"],
                "unparsed": stats["unparsed"],
                "archive_errors": stats["errors"],
            })
        status, message = _job_outcome(totals)
        _job_update(
            job_id, status=status, error_msg=message, files_processed=len(staged_files), current_file="",
            creds_found=totals["found"], creds_new=totals["new"], unparsed_files=totals["unparsed"],
            log_msg=f"Import finished: {totals['found']} records parsed ({totals['new']} new), {totals['unparsed']} files not recognized.",
        )
    except ImportCancelled:
        job = get_job(job_id) or {}
        totals["found"], totals["new"] = job.get("creds_found", 0), job.get("creds_new", 0)
        status, message = "cancelled", "Import cancelled. Records parsed before the cancellation were kept."
        _job_update(job_id, status=status, error_msg=message, log_msg=message)
    except Exception as exc:
        logger.exception("Evidence upload failed")
        status, message = "failed", f"The import stopped unexpectedly ({type(exc).__name__})."
        _job_update(job_id, status=status, error_msg=message, log_msg=message)
    finally:
        _cancel_requests.discard(job_id)

    return {
        "job_id": job_id,
        "status": status,
        "error": message,
        "files_processed": len(file_summaries),
        "creds_found": totals["found"],
        "creds_new": totals["new"],
        "unparsed_files": totals["unparsed"],
        "file_summaries": file_summaries,
    }


def _eligible_sources(scheduled: bool) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """(local, telegram) sources a full synchronization would process."""
    local = [s for s in list_local_sources() if not _is_upload_record(s) and (s.get("auto_weekly", 1) or not scheduled)]
    return local, list_tg_sources()


def _claim_tg_source(channel_id: int) -> bool:
    conn = connect_db()
    try:
        with conn:
            return conn.execute(
                "UPDATE cs_sources_tg SET status='syncing' WHERE id=? AND status NOT IN ('syncing', 'stopping')", (int(channel_id),)
            ).rowcount > 0
    finally:
        conn.close()


def _run_tg_sync(channel: Dict[str, Any], job_id: str) -> Dict[str, Any]:
    """Runs a claimed channel sync. A failure is stored on the channel so it never stays 'syncing'."""
    try:
        return asyncio.run(_sync_tg_channel_coro(channel, job_id))
    except Exception as exc:
        message = str(getattr(exc, "detail", exc))
        conn = connect_db()
        try:
            with conn:
                conn.execute("UPDATE cs_sources_tg SET status = 'error', last_error = ? WHERE id = ?", (message[:400], channel["id"]))
        finally:
            conn.close()
        raise RuntimeError(message) from exc


# ---------------------------------------------------------------------------
# External Cloud Link Resolver (Pixeldrain, GoFile, MediaFire, Mega, Direct)
# ---------------------------------------------------------------------------
def _download_external_link(url: str, dest_dir: str, max_bytes: int, job_id: Optional[str] = None, remaining_files: int = 10, should_stop: Optional[Callable[[], bool]] = None, on_file: Optional[Callable[[str], None]] = None) -> List[str]:
    """External cloud-host scraping (GoFile/MediaFire/Pixeldrain/Mega) is disabled.
    Ingest authorized local stealer archives or uploads instead.
    """
    logger.info("Skipping external cloud-host link %s (external scrapers disabled; use local evidence ingestion).", str(url or "")[:120])
    return []


# ---------------------------------------------------------------------------
# Telegram Channel Harvester
# ---------------------------------------------------------------------------
def list_tg_sources() -> List[Dict[str, Any]]:
    ensure_db()
    conn = connect_db()
    try:
        return [dict(r) for r in conn.execute("SELECT * FROM cs_sources_tg ORDER BY id DESC").fetchall()]
    finally:
        conn.close()


def _tg_stop_requested(channel_id: int) -> bool:
    conn = connect_db()
    try:
        row = conn.execute("SELECT status FROM cs_sources_tg WHERE id=?", (channel_id,)).fetchone()
        return row is None or row["status"] == "stopping"
    finally:
        conn.close()


def stop_tg_source(channel_id: int) -> Dict[str, Any]:
    """Ask the running channel worker to stop at its next cancellation check."""
    ensure_db()
    conn = connect_db()
    try:
        row = conn.execute("SELECT username, status FROM cs_sources_tg WHERE id=?", (int(channel_id),)).fetchone()
        if not row:
            raise ValueError("Telegram channel source not found.")
        if row["status"] == "syncing":
            conn.execute("UPDATE cs_sources_tg SET status='stopping' WHERE id=?", (int(channel_id),))
            conn.commit()
        elif row["status"] != "stopping":
            raise ValueError("This Telegram channel is not syncing.")
        return {"channel": row["username"], "status": "stopping"}
    finally:
        conn.close()


def add_tg_source(username: str, title: str = "", download_mode: str = "all", max_messages: int = 0) -> Dict[str, Any]:
    ensure_db()
    clean_user = (username or "").strip()
    clean_user = re.sub(r"^https?://t\.me/", "", clean_user, flags=re.I).strip("/").lstrip("@")
    if not clean_user:
        raise ValueError("Telegram channel username is required.")
    mode = download_mode if download_mode in ("all", "archives", "links", "txt") else "all"
    requested = int(max_messages)
    limit = 0 if requested == 0 else max(5, min(100000, requested))

    conn = connect_db()
    ts = now_iso()
    try:
        conn.execute(
            """
            INSERT INTO cs_sources_tg(username, title, download_mode, max_messages, status, created_at)
            VALUES(?, ?, ?, ?, 'idle', ?)
            ON CONFLICT(username) DO UPDATE SET
                title = COALESCE(NULLIF(excluded.title, ''), cs_sources_tg.title),
                download_mode = excluded.download_mode,
                max_messages = excluded.max_messages
            """,
            (clean_user, (title or f"@{clean_user}")[:120], mode, limit, ts),
        )
        conn.commit()
        return dict(conn.execute("SELECT * FROM cs_sources_tg WHERE username = ?", (clean_user,)).fetchone())
    finally:
        conn.close()


def delete_tg_source(channel_id: int) -> bool:
    ensure_db()
    conn = connect_db()
    try:
        cur = conn.execute("DELETE FROM cs_sources_tg WHERE id = ?", (int(channel_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


async def _sync_tg_channel_coro(channel_row: Dict[str, Any], job_id: str) -> Dict[str, int]:
    from telethon import TelegramClient
    from telethon.sessions import StringSession
    import tg_mtproto

    session_str, api_id, api_hash = tg_mtproto.get_session()
    settings = get_settings()
    max_bytes = int(settings.get("max_archive_mb", 250)) * 1024 * 1024
    ephemeral = bool(settings.get("ephemeral_delete_archives", True))
    run_settings = {**settings, "delete_after_parse": False}

    client = TelegramClient(StringSession(session_str), api_id, api_hash)
    await client.connect()
    stats = {"files": 0, "found": 0, "new": 0, "unparsed": 0, "messages": 0,
             "skipped": 0, "remaining": 0, "last_id": int(channel_row.get("last_message_id") or 0),
             "status": "ready"}
    skip_reasons = {"extension not allowed": 0, "exceeds max_archive_mb": 0,
                    "external link": 0, "disk floor": 0}
    saved_files = saved_new = 0
    stop_reason = ""
    tmp_stage = tempfile.mkdtemp(prefix="cs_tg_")
    chan_title = channel_row.get("title") or channel_row["username"]
    entity = None

    def persist_cursor(status="syncing", error=""):
        nonlocal saved_files, saved_new
        conn = connect_db()
        try:
            conn.execute(
                """UPDATE cs_sources_tg SET title=?, last_message_id=?, last_synced_at=?,
                   files_downloaded=files_downloaded+?, total_creds=total_creds+?,
                   messages_read=messages_read+?, messages_remaining=?,
                   status=CASE WHEN status='stopping' AND ?='syncing' THEN status ELSE ? END,
                   last_error=? WHERE id=?""",
                (chan_title[:120], stats["last_id"], now_iso(), stats["files"] - saved_files,
                 stats["new"] - saved_new, stats["messages"] - persist_cursor.saved_messages,
                 stats["remaining"], status, status, error[:400], channel_row["id"]),
            )
            conn.commit()
            saved_files, saved_new = stats["files"], stats["new"]
            persist_cursor.saved_messages = stats["messages"]
        finally:
            conn.close()
    persist_cursor.saved_messages = 0

    def should_stop():
        return _tg_stop_requested(channel_row["id"])

    def check_progress(*_):
        if should_stop():
            raise TelegramSyncStopped()

    try:
        entity = await client.get_entity(channel_row["username"])
        chan_title = getattr(entity, "title", None) or chan_title
        mode = channel_row.get("download_mode", "all")
        message_limit = int(channel_row.get("max_messages") or 0)
        file_limit = int(settings.get("max_files_per_sync", 200))
        allowed_ext = (
            TEXT_EXTS if mode == "txt"
            else ARCHIVE_EXTS if mode == "archives"
            else TEXT_EXTS + ARCHIVE_EXTS  # only what the importer can read
        )
        _job_update(job_id, stage="Reading messages", progress=None, log_msg=f"Reading @{channel_row['username']} from message {stats['last_id'] + 1} onward")

        while True:
            if should_stop():
                stop_reason = "Stopped by analyst"
                break
            if shutil.disk_usage(tempfile.gettempdir()).free < DISK_FLOOR_BYTES:
                stop_reason = "Free disk space is below the 2 GiB safety floor"
                skip_reasons["disk floor"] += 1
                break
            if stats["files"] >= file_limit:
                stop_reason = f"Stopped after {stats['files']} files"
                break
            if message_limit and stats["messages"] >= message_limit:
                stop_reason = f"Stopped after {stats['messages']} messages"
                break
            batch_size = min(TG_BATCH_SIZE, message_limit - stats["messages"]) if message_limit else TG_BATCH_SIZE
            batch = [msg async for msg in client.iter_messages(entity, min_id=stats["last_id"],
                                                                reverse=True, limit=batch_size)]
            if not batch:
                break
            batch_cursor = stats["last_id"]
            try:
                for msg in batch:
                    if should_stop():
                        stop_reason = "Stopped by analyst"
                        break
                    if msg.id <= stats["last_id"]:
                        continue
                    # Message progress moves even for text-only or skipped attachments.
                    _job_update(job_id, files_processed=stats["messages"] + 1, current_file="",
                                stage_detail=f"{stats['messages'] + 1:,} messages read")
                    text = msg.message or ""
                    pwd_hints = _extract_passwords_from_text(text)
                    if text and len(text) > 20:
                        creds_inline, pname_inline = parse_text_with_parsers(text, f"tg_msg_{msg.id}.txt")
                        if creds_inline:
                            f_i, n_i = _upsert_credentials_accurate(
                                creds_inline, "telegram", f"@{channel_row['username']}", f"msg_{msg.id}", pname_inline
                            )
                            stats["found"] += f_i
                            stats["new"] += n_i

                    msg_dir = os.path.join(tmp_stage, f"msg_{msg.id}")
                    os.makedirs(msg_dir, exist_ok=True)
                    partial_message = False

                    def ingest_file(path):
                        stats["files"] += 1
                        _job_update(job_id, files_downloaded=stats["files"], current_file="")
                        s = _ingest_directory_files(
                            path, source_type="telegram", source_name=f"@{channel_row['username']}",
                            password_hints=pwd_hints, is_ephemeral=ephemeral, settings=run_settings,
                        )
                        for error in s["errors"]:
                            _job_update(job_id, log_msg=error)
                        stats["found"] += s["found"]
                        stats["new"] += s["new"]
                        stats["unparsed"] += s["unparsed"]
                        if ephemeral and os.path.isfile(path):
                            os.remove(path)

                    if msg.document and mode in ("all", "archives", "txt"):
                        fname = "attachment.bin"
                        for attr in getattr(msg.document, "attributes", []) or []:
                            if getattr(attr, "file_name", None):
                                fname = attr.file_name
                                break
                        fsize = getattr(msg.document, "size", 0) or 0
                        reason = ("extension not allowed" if not fname.lower().endswith(allowed_ext)
                                  else "exceeds max_archive_mb" if not 0 < fsize <= max_bytes else "")
                        if reason:
                            stats["skipped"] += 1
                            skip_reasons[reason] += 1
                            _job_update(job_id, files_skipped=stats["skipped"], log_msg=f"Skipped {fname}: {reason}")
                        elif stats["files"] >= file_limit:
                            partial_message = True
                        elif should_stop():
                            stop_reason = "Stopped by analyst"
                            partial_message = True
                        else:
                            if shutil.disk_usage(tempfile.gettempdir()).free < DISK_FLOOR_BYTES:
                                stop_reason = "Free disk space is below the 2 GiB safety floor"
                                skip_reasons["disk floor"] += 1
                                partial_message = True
                            else:
                                dest_file = os.path.join(msg_dir, re.sub(r'[<>:"/\\|?*]', "_", fname))
                                _job_update(job_id, current_file=fname)
                                try:
                                    await client.download_media(msg, file=dest_file, progress_callback=check_progress)
                                except TelegramSyncStopped:
                                    if os.path.isfile(dest_file):
                                        os.remove(dest_file)
                                    stop_reason = "Stopped by analyst"
                                    partial_message = True
                                else:
                                    ingest_file(dest_file)

                    if not partial_message and text and mode in ("all", "links"):
                        links = [u for u in URL_EXTRACT_RE.findall(text)
                                 if any(dom in u.lower() for dom in ("pixeldrain.com", "gofile.io", "mediafire.com", "mega.nz")) or
                                 urllib.parse.urlparse(u).path.lower().endswith(allowed_ext)]
                        if links:
                            stats["skipped"] += len(links)
                            skip_reasons["external link"] += len(links)
                            _job_update(job_id, files_skipped=stats["skipped"], log_msg=f"Message {msg.id}: skipped {len(links)} external links (not collected)")

                    if ephemeral:
                        shutil.rmtree(msg_dir, ignore_errors=True)
                    if partial_message:
                        stop_reason = stop_reason or f"Stopped after {stats['files']} files"
                        break
                    stats["last_id"] = batch_cursor = msg.id
                    stats["messages"] += 1
                persist_cursor()
            except Exception:
                # Keep every completed message, even when a later message in this batch fails.
                stats["last_id"] = batch_cursor
                persist_cursor(status="error")
                raise
            if stop_reason or len(batch) < batch_size:
                break

        if stop_reason and entity is not None:
            try:
                count = await client.get_messages(entity, limit=0, min_id=stats["last_id"])
                stats["remaining"] = int(count.total)
            except (AttributeError, TypeError):
                stats["remaining"] = sum(1 async for _ in client.iter_messages(entity, min_id=stats["last_id"], reverse=True))
        stats["status"] = "paused" if stop_reason and (stats["remaining"] or stop_reason == "Stopped by analyst") else "ready"
        message = (f"{stop_reason}. {stats['remaining']} messages still queued; the next sync resumes here."
                   if stats["status"] == "paused" else "")
        persist_cursor(status=stats["status"], error=message)
        reasons = ", ".join(f"{n} {reason}" for reason, n in skip_reasons.items() if n) or "none"
        _job_update(job_id, files_processed=stats["messages"],
                    files_total=stats["messages"] if stats["status"] == "ready" else 0,
                    files_downloaded=stats["files"], files_skipped=stats["skipped"],
                    messages_remaining=stats["remaining"], status=stats["status"] if stats["status"] == "paused" else None,
                    error_msg=message if stats["status"] == "paused" else "",
                    log_msg=f"{message + ' ' if message else ''}Messages scanned: {stats['messages']}; files downloaded: {stats['files']}; files skipped: {stats['skipped']}. Skip reasons: {reasons}.")
        return stats
    finally:
        await client.disconnect()
        if ephemeral:
            shutil.rmtree(tmp_stage, ignore_errors=True)


def sync_tg_source_async(channel_id: int) -> Dict[str, Any]:
    ensure_db()
    chan = next((c for c in list_tg_sources() if c["id"] == int(channel_id)), None)
    if not chan:
        raise ValueError("Telegram channel source not found.")
    if not _claim_tg_source(channel_id):
        raise ValueError("This Telegram channel is already syncing or stopping.")
    job_id = _job_create("tg_sync", f"@{chan['username']}")

    def _run() -> None:
        try:
            stats = _run_tg_sync(chan, job_id)
            paused = stats["status"] == "paused"
            _job_update(
                job_id,
                status="paused" if paused else "completed",
                files_processed=stats["messages"],
                files_downloaded=stats["files"],
                files_skipped=stats["skipped"],
                messages_remaining=stats["remaining"],
                creds_found=stats["found"],
                creds_new=stats["new"],
                unparsed_files=stats["unparsed"],
                log_msg=f"Telegram sync {'paused' if paused else 'finished'}: {stats['messages']} messages, {stats['files']} files, {stats['found']} records parsed ({stats['new']} new).",
            )
        except Exception as exc:
            _job_update(job_id, status="failed", error_msg=str(exc), log_msg=f"Telegram sync failed: {exc}")

    threading.Thread(target=_run, daemon=True, name=f"cs-tg-{job_id}").start()
    return {"job_id": job_id, "channel": chan["username"]}


def sync_all_async(job_type: str = "weekly_auto") -> Dict[str, Any]:
    ensure_db()
    scheduled = job_type == "weekly_auto"
    local_sources, tg_sources = _eligible_sources(scheduled)
    if scheduled:
        _set_setting("last_weekly_run", now_iso())
    if not local_sources and not tg_sources:
        if not scheduled:
            raise ValueError(NO_SOURCES_MESSAGE)
        job_id = _job_create(job_type, "Scheduled synchronization")
        _job_update(job_id, status="skipped", error_msg=NO_SOURCES_MESSAGE, log_msg=NO_SOURCES_MESSAGE)
        return {"job_id": job_id, "local_count": 0, "tg_count": 0}
    with _sync_all_lock:
        if any(j["job_type"] in ("weekly_auto", "manual_all") for j in list_jobs(200, status="running")):
            raise DuplicateError("A full synchronization is already running.")
        job_id = _job_create(job_type, f"Full synchronization ({len(local_sources)} local, {len(tg_sources)} Telegram)")

    def _run() -> None:
        totals: Dict[str, Any] = {"files": 0, "found": 0, "new": 0, "unparsed": 0, "messages": 0, "skipped": 0, "remaining": 0}
        errors: List[str] = []
        succeeded = 0
        settings = get_settings()
        try:
            for kind, src in [("local", s) for s in local_sources] + [("tg", c) for c in tg_sources]:
                name = src["label"] if kind == "local" else f"@{src['username']}"
                if not (_claim_local_source if kind == "local" else _claim_tg_source)(src["id"]):
                    _job_update(job_id, log_msg=f"Skipped {name}: it is already being synchronized")
                    continue
                _job_update(job_id, progress=None, stage="Synchronizing source", stage_detail=name, log_msg=f"Synchronizing {name}")
                try:
                    if kind == "local":
                        st = _scan_local_source(src, job_id, settings, delete_after_parse=bool(src.get("delete_after_parse", 0)))
                        errors += st["errors"]
                    else:
                        st = _run_tg_sync(src, job_id)
                    succeeded += 1
                    for key in totals:
                        totals[key] += st.get(key, 0)
                except Exception as exc:
                    logger.warning("Source synchronization failed: %s", exc)
                    errors.append(f"{name}: {exc}")
                    _job_update(job_id, log_msg=f"Failed {name}: {exc}")
            status = ("failed" if errors and not succeeded else "partial" if errors
                      else "paused" if totals["remaining"] else "completed" if succeeded else "skipped")
            _job_update(
                job_id,
                status=status,
                error_msg="; ".join(errors[:3]) if errors else ("" if succeeded else "Every source was already being synchronized."),
                files_processed=totals["messages"] if tg_sources else totals["files"],
                files_downloaded=totals["files"],
                files_skipped=totals["skipped"],
                messages_remaining=totals["remaining"],
                creds_found=totals["found"],
                creds_new=totals["new"],
                unparsed_files=totals["unparsed"],
                log_msg=f"Synchronization finished: {totals['files']} files, {totals['found']} parsed ({totals['new']} new), {len(errors)} errors.",
            )
        except Exception as exc:
            logger.exception("Full synchronization failed")
            _job_update(job_id, status="failed", error_msg=str(exc))

    threading.Thread(target=_run, daemon=True, name=f"cs-all-{job_id}").start()
    return {"job_id": job_id, "local_count": len(local_sources), "tg_count": len(tg_sources)}


# ---------------------------------------------------------------------------
# Search, Overview & Export APIs
# ---------------------------------------------------------------------------
def get_overview(*, scope_id: Optional[str] = None) -> Dict[str, Any]:
    schedule = get_schedule_status()
    conn = connect_db()
    try:
        def scalar(sql: str) -> int:
            return int(conn.execute(sql).fetchone()[0])

        since = (datetime.now(timezone.utc) - timedelta(days=29)).strftime("%Y-%m-%d")
        return {
            "metrics": {
                "total_credentials": scalar("SELECT COUNT(*) FROM cs_credentials"),
                "unique_domains": scalar("SELECT COUNT(DISTINCT domain) FROM cs_credentials WHERE domain != ''"),
                "watchlist_hits": scalar("SELECT COUNT(*) FROM cs_credentials WHERE matched_watchlist = 1"),
                "watchlist_assets": scalar("SELECT COUNT(*) FROM cs_watchlist"),
                "pending_unparsed": scalar("SELECT COUNT(*) FROM cs_unparsed_queue WHERE status = 'pending'"),
                "active_parsers": scalar("SELECT COUNT(*) FROM cs_parsers WHERE enabled = 1"),
                "active_sources": schedule["active_sources"],
                "local_sources": len([s for s in list_local_sources() if not _is_upload_record(s)]),
                "tg_sources": len(list_tg_sources()),
            },
            "families": list_families(),
            "top_domains": [
                {"domain": r[0], "count": r[1]}
                for r in conn.execute(
                    "SELECT domain, COUNT(*) AS cnt FROM cs_credentials WHERE domain != '' GROUP BY domain ORDER BY cnt DESC LIMIT 10"
                )
            ],
            # Import date, the only timestamp every record reliably has.
            "trend": [
                {"date": r[0], "count": r[1]}
                for r in conn.execute(
                    "SELECT substr(first_seen, 1, 10) AS d, COUNT(*) FROM cs_credentials WHERE first_seen >= ? GROUP BY d ORDER BY d", (since,)
                )
            ],
            "recent_watchlist_hits": [
                dict(r) for r in conn.execute(
                    "SELECT id, domain, first_seen FROM cs_credentials WHERE matched_watchlist = 1 ORDER BY id DESC LIMIT 5"
                )
            ],
            "settings": get_settings(),
            "schedule": schedule,
            "ai_status": get_mantis_ai_status(scope_id=scope_id),
        }
    finally:
        conn.close()




_CRED_ENC_PREFIX_V1 = "enc:v1:"
_CRED_ENC_PREFIX = "enc:v2:"
CS_KEY_PATH = os.environ.get("MANTIS_CS_KEY_FILE") or os.path.join(DATA_DIR, "credential_stealer.key")
_CS_DATA_KEY_LOCK = threading.Lock()
_CS_KEY_CACHE: Dict[str, Any] = {}


def _legacy_v1_cipher_key() -> Optional[bytes]:
    """Legacy v1 key derived from auth_service.SECRET_KEY (read-only fallback for v1 records)."""
    try:
        import auth_service
        secret = getattr(auth_service, "SECRET_KEY", None)
        if isinstance(secret, bytes) and secret:
            return hashlib.sha256(b"mantis-credential-stealer-v1:" + secret).digest()
    except Exception:
        pass
    env_secret = (os.environ.get("MANTIS_SECRET_KEY") or "").encode("utf-8")
    if env_secret:
        return hashlib.sha256(b"mantis-credential-stealer-v1:" + env_secret).digest()
    return None


def _cred_cipher_key_with_source() -> Tuple[Optional[bytes], str]:
    """Return a dedicated 256-bit data-encryption key independent of MANTIS_SECRET_KEY.

    Priority:
      1. MANTIS_CS_DATA_KEY env var (portable across backup/restore & secret rotation).
      2. Dedicated key file CS_KEY_PATH (auto-generated with 0600 permissions on POSIX).
    An unreadable or damaged key file is an error: replacing it would make stored records unrecoverable.
    """
    env_key = (os.environ.get("MANTIS_CS_DATA_KEY") or "").strip()
    if env_key:
        return hashlib.sha256(b"mantis-cs-data-key-v2:" + env_key.encode("utf-8")).digest(), "env:MANTIS_CS_DATA_KEY"
    key_path = CS_KEY_PATH
    source = f"file:{os.path.basename(key_path)}"
    with _CS_DATA_KEY_LOCK:
        try:
            if not os.path.exists(key_path):
                os.makedirs(os.path.dirname(key_path) or ".", exist_ok=True)
                try:
                    with open(key_path, "xb") as fh:
                        fh.write(os.urandom(32).hex().encode("ascii"))
                    os.chmod(key_path, 0o600)
                except FileExistsError:
                    pass  # another process created it first
            st = os.stat(key_path)
            stamp = (key_path, st.st_mtime_ns, st.st_size)
            if _CS_KEY_CACHE.get("stamp") != stamp:
                with open(key_path, "rb") as fh:
                    raw = fh.read().strip()
                if len(raw) < 32:
                    raise ValueError("key file is damaged")
                _CS_KEY_CACHE.update(stamp=stamp, key=hashlib.sha256(b"mantis-cs-data-key-v2:" + raw).digest())
            return _CS_KEY_CACHE["key"], source
        except (OSError, ValueError) as exc:
            logger.error("Stealer Intelligence encryption key is unavailable: %s", exc)
            return None, "unavailable"


def _cred_cipher_key() -> Optional[bytes]:
    key, _ = _cred_cipher_key_with_source()
    return key


def _encrypt_password_for_storage(pw: str, key: Optional[bytes] = None) -> str:
    """Encrypt with AES-256-GCM (v2 dedicated key). Raises instead of ever storing plaintext.

    Bulk imports pass `key` so the key file is checked once per batch, not once per record."""
    if not pw or pw.startswith(_CRED_ENC_PREFIX):
        return pw
    if pw.startswith(_CRED_ENC_PREFIX_V1):
        pw = _decrypt_password_from_storage(pw)
        if not pw:
            return ""
    key = key or _cred_cipher_key()
    if not key:
        raise RuntimeError("The Stealer Intelligence encryption key is unavailable, so evidence was not stored.")
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    import base64
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, pw.encode("utf-8", "replace"), None)
    return (
        _CRED_ENC_PREFIX
        + base64.urlsafe_b64encode(nonce).decode("ascii")
        + ":"
        + base64.urlsafe_b64encode(ct).decode("ascii")
    )


def _keyed_fingerprint(sha256_hex: str, key: Optional[bytes] = None) -> str:
    """Keyed form of a password hash. A bare SHA-256 beside the encrypted value could be cracked offline."""
    key = key or _cred_cipher_key()
    if not key:
        raise RuntimeError("The Stealer Intelligence encryption key is unavailable, so evidence was not stored.")
    return "h2:" + hmac.new(key, sha256_hex.encode("ascii"), hashlib.sha256).hexdigest()


def _credential_filters(q: str, family: str, source_type: str, watchlist_only: bool, source_name: str,
                        date_from: str, date_to: str, use_fts: bool) -> Tuple[str, List[Any]]:
    clauses: List[str] = ["1=1"]
    params: List[Any] = []
    # Every term must match. The trigram index needs three characters; shorter terms use LIKE.
    terms = [t for t in (raw.strip("\"' ,;:") for raw in (q or "").split()) if t][:12]
    indexed = [t for t in terms if use_fts and len(t) >= 3]
    if indexed:
        clauses.append("id IN (SELECT rowid FROM cs_credentials_fts WHERE cs_credentials_fts MATCH ?)")
        params.append(" AND ".join('"' + t.replace('"', '""') + '"' for t in indexed))
    for t in terms:
        if t in indexed:
            continue
        columns = ("domain", "url", "username", "email", "victim_ip", "source_name")
        clauses.append("(" + " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in columns) + ")")
        params += [f"%{_like_escape(t)}%"] * len(columns)
    for column, value in (("stealer_family", family), ("source_type", source_type)):
        value = (value or "").strip()
        if value and value.lower() != "all":
            clauses.append(f"{column} = ?")
            params.append(value)
    if (source_name or "").strip():
        clauses.append(_SOURCE_GROUP_SQL)
        params += _source_group_args(source_name.strip())
    if watchlist_only:
        clauses.append("matched_watchlist = 1")
    for value, op, suffix in ((date_from, ">=", ""), (date_to, "<=", "T23:59:59Z")):
        value = (value or "").strip()
        if value:
            try:
                datetime.strptime(value, "%Y-%m-%d")
            except ValueError:
                raise ValueError("Dates must use the format YYYY-MM-DD.") from None
            clauses.append(f"last_seen {op} ?")
            params.append(value + suffix)
    return " AND ".join(clauses), params


# A source and everything unpacked from it ("archive.zip", "archive.zip / inner.zip").
_SOURCE_GROUP_SQL = "(source_name = ? OR substr(source_name, 1, ?) = ?)"


def _source_group_args(key: str) -> List[Any]:
    return [key, len(key) + 3, key + " / "]


def _mask_account(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    at = text.rfind("@")
    local = text[:at] if at > 0 else text
    prefix = local[:2] if len(local) > 3 else local[:1]
    return f"{prefix}•••{text[at:] if at > 0 else ''}"


def _mask_ip(value: Any) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    if "." in text:
        parts = text.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.x.x"
    if ":" in text:
        parts = text.split(":")
        return ":".join(parts[:2]) + ":xxxx"
    return "masked"


def _public_record(row: sqlite3.Row, include_plaintext: bool) -> Dict[str, Any]:
    item = dict(row)
    item.pop("password_hash", None)
    stored = str(item.get("password_plain") or "")
    item["password_encrypted_at_rest"] = stored.startswith(_CRED_ENC_PREFIX)
    item["password_masked"] = not include_plaintext
    item["account_masked"] = not include_plaintext
    item["is_malware_family"] = is_malware_family(item.get("stealer_family"))
    # The mask is constant: it reveals neither characters nor length.
    item["password_plain"] = _decrypt_password_from_storage(stored) if include_plaintext else (PASSWORD_MASK if stored else "")
    if not include_plaintext:
        item["username"] = _mask_account(item.get("username"))
        item["email"] = _mask_account(item.get("email"))
        item["victim_ip"] = _mask_ip(item.get("victim_ip"))
    return item


def _with_search_filters(run: Callable[[str, List[Any]], Any], **filters: Any) -> Any:
    """Runs a query with the text index, or without it when this SQLite build lacks trigram FTS5."""
    try:
        return run(*_credential_filters(use_fts=True, **filters))
    except sqlite3.OperationalError as exc:
        if "fts" not in str(exc).lower():
            raise
        logger.warning("Text index unavailable, using a slower search: %s", exc)
        return run(*_credential_filters(use_fts=False, **filters))


def _decrypt_password_from_storage(stored: str) -> str:
    """Transparently decrypt enc:v2 / enc:v1 stored values while preserving legacy plaintext rows."""
    if not stored:
        return ""
    if stored.startswith(_CRED_ENC_PREFIX):
        prefix = _CRED_ENC_PREFIX
        key = _cred_cipher_key()
    elif stored.startswith(_CRED_ENC_PREFIX_V1):
        prefix = _CRED_ENC_PREFIX_V1
        key = _legacy_v1_cipher_key()
    else:
        return stored
    if not key:
        return ""
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        import base64
        body = stored[len(prefix):]
        nonce_b64, ct_b64 = body.split(":", 1)
        nonce = base64.urlsafe_b64decode(nonce_b64)
        ct = base64.urlsafe_b64decode(ct_b64)
        return AESGCM(key).decrypt(nonce, ct, None).decode("utf-8", errors="replace")
    except Exception:
        return ""


def migrate_credential_encryption(batch_size: int = 1000) -> Dict[str, Any]:
    """Non-destructively migrate legacy plaintext and enc:v1 rows to dedicated-key enc:v2."""
    ensure_db()
    key, key_source = _cred_cipher_key_with_source()
    if not key:
        return {"ok": False, "migrated": 0, "remaining": 0, "key_source": "unavailable"}
    conn = connect_db()
    migrated = 0
    try:
        rows = conn.execute(
            "SELECT id, password_plain FROM cs_credentials WHERE password_plain != '' AND password_plain NOT LIKE 'enc:v2:%' LIMIT ?",
            (max(1, int(batch_size or 1000)),),
        ).fetchall()
        for r in rows:
            raw = str(r["password_plain"] or "")
            plain = _decrypt_password_from_storage(raw) if raw.startswith(_CRED_ENC_PREFIX_V1) else raw
            if not plain:
                continue
            enc = _encrypt_password_for_storage(plain)
            if enc.startswith(_CRED_ENC_PREFIX):
                conn.execute("UPDATE cs_credentials SET password_plain = ? WHERE id = ?", (enc, r["id"]))
                migrated += 1
        conn.commit()
        remaining = conn.execute(
            "SELECT COUNT(*) FROM cs_credentials WHERE password_plain != '' AND password_plain NOT LIKE 'enc:v2:%'"
        ).fetchone()[0]
        return {"ok": True, "migrated": migrated, "remaining": int(remaining or 0), "key_source": key_source}
    finally:
        conn.close()


def encrypt_legacy_plaintext_credentials(batch_size: int = 1000) -> int:
    """Backward-compatible wrapper returning migrated row count."""
    return int(migrate_credential_encryption(batch_size=batch_size).get("migrated", 0))




_CRED_SORT_SQL = {
    "last_seen_desc": "COALESCE(NULLIF(last_seen, ''), first_seen) DESC, id DESC",
    "first_seen_desc": "COALESCE(NULLIF(first_seen, ''), last_seen) DESC, id DESC",
    "sightings_desc": "COALESCE(sightings, 1) DESC, id DESC",
    "domain_asc": "LOWER(COALESCE(domain, '')) ASC, id DESC",
    "family_asc": "LOWER(COALESCE(stealer_family, '')) ASC, id DESC",
    "newest": "id DESC",
}


def search_credentials(
    q: str = "",
    family: str = "",
    source_type: str = "",
    watchlist_only: bool = False,
    limit: int = 100,
    offset: int = 0,
    include_plaintext: bool = False,
    source_name: str = "",
    date_from: str = "",
    date_to: str = "",
    sort: str = "last_seen_desc",
) -> Dict[str, Any]:
    ensure_db()
    lim = max(1, min(500, int(limit or 100)))
    off = max(0, int(offset or 0))
    order_sql = _CRED_SORT_SQL.get(str(sort or "").strip().lower(), _CRED_SORT_SQL["last_seen_desc"])
    conn = connect_db()

    def run(where: str, params: List[Any]) -> Tuple[int, List[sqlite3.Row]]:
        total = conn.execute(f"SELECT COUNT(*) FROM cs_credentials WHERE {where}", params).fetchone()[0]
        return total, conn.execute(
            f"SELECT * FROM cs_credentials WHERE {where} ORDER BY {order_sql} LIMIT ? OFFSET ?", params + [lim, off]
        ).fetchall()

    try:
        total, rows = _with_search_filters(
            run, q=q, family=family, source_type=source_type, watchlist_only=watchlist_only,
            source_name=source_name, date_from=date_from, date_to=date_to,
        )
        return {
            "total": total,
            "limit": lim,
            "offset": off,
            "sort": str(sort or "last_seen_desc"),
            "plaintext_included": bool(include_plaintext),
            "items": [_public_record(r, include_plaintext) for r in rows],
        }
    finally:
        conn.close()


def organization_references(domains: List[str], limit: int = 2000) -> Dict[str, Any]:
    """Which records concern the domains of an organization, newest first. Holds no account, password or address of a device.

    `account_domain` is set when the account has an address at one of the domains. `host` is the site of the login when it lies below one."""
    ensure_db()
    rules = [{"id": n, "target_type": kind, "value": d} for n, (kind, d) in enumerate((k, d) for d in domains for k in ("email_domain", "domain"))]
    conn, found = connect_db(), {}
    try:
        for domain in domains:
            def run(where: str, params: List[Any]) -> List[sqlite3.Row]:
                return conn.execute(f"SELECT id, domain, url, username, email, stealer_family, source_name, first_seen, last_seen, sightings FROM cs_credentials WHERE {where} ORDER BY last_seen DESC LIMIT ?", params + [limit + 1]).fetchall()
            for row in _with_search_filters(run, q=domain, family="", source_type="", watchlist_only=False, source_name="", date_from="", date_to=""):
                hits = [rules[i] for i in _matching_rules(row["domain"], row["url"], row["username"], row["email"], rules)]
                if hits:
                    site = str(row["domain"] or "").lower()
                    if not any(site == d or site.endswith("." + d) for d in domains):
                        site = extract_domain(str(row["url"] or "").lower())
                    own_site = any(r["target_type"] == "domain" for r in hits)
                    found[row["id"]] = {"id": row["id"], "account_domain": next((r["value"] for r in hits if r["target_type"] == "email_domain"), ""), "host": site if own_site else "",
                                        **{k: row[k] for k in ("stealer_family", "source_name", "first_seen", "last_seen", "sightings")}}
        total = conn.execute("SELECT COUNT(*) FROM cs_credentials").fetchone()[0]
    finally:
        conn.close()
    items = sorted(found.values(), key=lambda r: r["last_seen"], reverse=True)
    return {"items": items[:limit], "more": len(items) > limit, "records": total}


def cleanup_expired_credentials(retention_days: Optional[int] = None, dry_run: bool = True) -> Dict[str, Any]:
    """Preview or delete credential records older than retention_days based on last_seen/first_seen. Disabled when 0."""
    ensure_db()
    days = get_settings().get("retention_days", 0) if retention_days is None else int(retention_days)
    if days < 1:
        return {"enabled": False, "retention_days": 0, "cutoff": "", "affected_count": 0, "deleted_count": 0, "dry_run": bool(dry_run)}
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    conn = connect_db()
    try:
        where = "COALESCE(NULLIF(last_seen, ''), first_seen) != '' AND COALESCE(NULLIF(last_seen, ''), first_seen) < ?"
        affected = int(conn.execute(f"SELECT COUNT(*) FROM cs_credentials WHERE {where}", (cutoff,)).fetchone()[0] or 0)
        deleted = 0
        if not dry_run and affected > 0:
            with conn:
                conn.execute(
                    f"DELETE FROM cs_watchlist_matches WHERE credential_id IN (SELECT id FROM cs_credentials WHERE {where})",
                    (cutoff,),
                )
                deleted = conn.execute(f"DELETE FROM cs_credentials WHERE {where}", (cutoff,)).rowcount
        return {
            "enabled": True, "retention_days": days, "cutoff": cutoff,
            "affected_count": affected, "deleted_count": deleted, "dry_run": bool(dry_run),
        }
    finally:
        conn.close()


def get_credential(cred_id: int, include_plaintext: bool = False) -> Optional[Dict[str, Any]]:
    """One record with the watchlist assets it matches."""
    ensure_db()
    conn = connect_db()
    try:
        row = conn.execute("SELECT * FROM cs_credentials WHERE id = ?", (int(cred_id),)).fetchone()
        if not row:
            return None
        item = _public_record(row, include_plaintext)
        item["watchlist"] = [dict(r) for r in conn.execute(
            """SELECT w.id, w.target_type, w.value, w.description FROM cs_watchlist w
               JOIN cs_watchlist_matches m ON m.watchlist_id = w.id WHERE m.credential_id = ? ORDER BY w.value""",
            (int(cred_id),),
        )]
        return item
    finally:
        conn.close()


def delete_credential(cred_id: int) -> bool:
    ensure_db()
    conn = connect_db()
    try:
        cur = conn.execute("DELETE FROM cs_credentials WHERE id = ?", (int(cred_id),))
        conn.commit()
        return cur.rowcount > 0
    finally:
        conn.close()


def delete_all_credentials() -> int:
    ensure_db()
    conn = connect_db()
    try:
        with conn:
            conn.execute("DELETE FROM cs_watchlist_matches")
            return conn.execute("DELETE FROM cs_credentials").rowcount
    finally:
        conn.close()


# Labels that describe how a file is laid out. They say nothing about the malware that collected the records.
_FORMAT_LABELS = {"", "unknown", "generic", "stealer log", "ulp combo", "email combo", "account combo", "kv inline"}


def is_malware_family(label: Any) -> bool:
    text = str(label or "").strip().lower()
    return text not in _FORMAT_LABELS and not text.startswith(("custom", "ai custom"))


def list_families() -> List[Dict[str, Any]]:
    ensure_db()
    conn = connect_db()
    try:
        return [
            {"family": r[0] or "Unknown", "count": r[1], "identified": is_malware_family(r[0])}
            for r in conn.execute("SELECT stealer_family, COUNT(*) AS cnt FROM cs_credentials GROUP BY stealer_family ORDER BY cnt DESC")
        ]
    finally:
        conn.close()


def get_credential_sources_stats() -> List[Dict[str, Any]]:
    """Return aggregated stats for all distinct sources/archives in cs_credentials."""
    ensure_db()
    conn = connect_db()
    try:
        cur = conn.execute(
            "SELECT source_type, source_name, count(id) FROM cs_credentials GROUP BY source_type, source_name"
        )
        rows = cur.fetchall()
        groups: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for st, sn, cnt in rows:
            st = (st or "unknown").lower()
            sn_raw = sn or "Unknown"
            parts = [p.strip() for p in sn_raw.split(" / ")]
            if len(parts) > 1 and parts[0] == "files":
                group_key = f"{parts[0]} / {parts[1]}"
                display_name = parts[1]
            elif len(parts) > 1:
                group_key = parts[0]
                display_name = parts[0]
            else:
                group_key = sn_raw
                display_name = sn_raw

            key = (st, group_key)
            if key not in groups:
                group_id = hashlib.md5(f"{st}:{group_key}".encode("utf-8")).hexdigest()[:16]
                groups[key] = {
                    "id": group_id,
                    "source_type": st,
                    "group_key": group_key,
                    "display_name": display_name,
                    "count": 0,
                    "raw_sources": [],
                }
            groups[key]["count"] += cnt
            groups[key]["raw_sources"].append(sn_raw)

        result = list(groups.values())
        result.sort(key=lambda x: x["count"], reverse=True)
        return result
    finally:
        conn.close()


def delete_credentials_by_sources(
    source_keys: Optional[List[str]] = None,
    raw_sources: Optional[List[str]] = None,
    delete_all: bool = False,
) -> int:
    """Delete credentials belonging to selected sources or all."""
    ensure_db()
    if delete_all:
        return delete_all_credentials()
    conn = connect_db()
    try:
        deleted = 0
        with conn:
            for key in {(k or "").strip() for k in source_keys or []} - {""}:
                deleted += conn.execute(f"DELETE FROM cs_credentials WHERE {_SOURCE_GROUP_SQL}", _source_group_args(key)).rowcount
            for name in set(raw_sources or []):
                deleted += conn.execute("DELETE FROM cs_credentials WHERE source_name = ?", (name,)).rowcount
        return deleted
    finally:
        conn.close()


def _csv_safe(value: Any) -> Any:
    """Evidence is attacker-controlled: stop spreadsheets from running it as a formula."""
    return "'" + value if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


def iter_credentials_csv(
    q: str = "",
    family: str = "",
    source_type: str = "",
    watchlist_only: bool = False,
    include_plaintext: bool = False,
    source_name: str = "",
    date_from: str = "",
    date_to: str = "",
) -> Iterator[str]:
    """Yields every matching record as CSV, a page at a time."""
    ensure_db()
    columns = ["id", "domain", "url", "username", "email", "password_plain", "stealer_family", "victim_ip", "victim_country",
               "victim_os", "source_type", "source_name", "file_name", "parser_name", "matched_watchlist", "last_seen"]
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow([("password_masked" if c == "password_plain" and not include_plaintext else c) for c in columns])
    before = None
    while True:
        def run(where: str, params: List[Any]) -> List[sqlite3.Row]:
            conn = connect_db()
            try:
                return conn.execute(
                    f"SELECT * FROM cs_credentials WHERE {where} AND (? IS NULL OR id < ?) ORDER BY id DESC LIMIT 2000",
                    params + [before, before],
                ).fetchall()
            finally:
                conn.close()

        rows = _with_search_filters(
            run, q=q, family=family, source_type=source_type, watchlist_only=watchlist_only,
            source_name=source_name, date_from=date_from, date_to=date_to,
        )
        for row in rows:
            item = _public_record(row, include_plaintext)
            writer.writerow([_csv_safe(item[c]) for c in columns])
        yield buf.getvalue()
        buf.seek(0)
        buf.truncate()
        if len(rows) < 2000:
            return
        before = rows[-1]["id"]



def export_credentials_csv(**filters: Any) -> str:
    return "".join(iter_credentials_csv(**filters))


def _last_occurrence(now: datetime, settings: Dict[str, Any]) -> datetime:
    """Most recent scheduled time at or before `now` (UTC)."""
    days = (now.weekday() - WEEKDAYS.index(settings["weekly_day"])) % 7
    slot = (now - timedelta(days=days)).replace(hour=settings["weekly_hour_utc"], minute=0, second=0, microsecond=0)
    return slot if slot <= now else slot - timedelta(days=7)


def _parse_iso(value: str) -> Optional[datetime]:
    try:
        return datetime.fromisoformat((value or "").replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _weekly_run_due(settings: Dict[str, Any], now: datetime) -> bool:
    """True when the latest slot has not run. A slot missed while MANTIS was off is caught up once."""
    if not settings.get("weekly_enabled"):
        return False
    slot = _last_occurrence(now, settings)
    since = [t for t in (_parse_iso(settings.get("last_weekly_run", "")), _parse_iso(settings.get("schedule_changed_at", ""))) if t]
    return max(since) < slot if since else slot.date() == now.date()


def get_schedule_status() -> Dict[str, Any]:
    """Actual state of the weekly scheduler, not just its configuration."""
    s = get_settings()
    local, tg = _eligible_sources(scheduled=True)
    active = len(local) + len(tg)
    last_job = next(iter(list_jobs(1, job_type="weekly_auto")), None)
    alive = _scheduler_thread is not None and _scheduler_thread.is_alive()
    if not s["weekly_enabled"]:
        state, message = "disabled", "Scheduled synchronization is turned off."
    elif not active:
        state, message = "inactive", NO_SOURCES_MESSAGE
    elif not alive:
        state, message = "stopped", "The scheduler is not running. Restart MANTIS."
    elif last_job and last_job["status"] == "running":
        state, message = "running", "Scheduled synchronization is running now."
    elif last_job and last_job["status"] in ("failed", "partial"):
        state, message = "attention", f"The last scheduled run ended as {last_job['status']}. See Jobs for details."
    else:
        state, message = "healthy", "The scheduler is running."
    now = datetime.now(timezone.utc)
    next_run = ""
    if state not in ("disabled", "inactive", "stopped"):
        next_run = "due" if _weekly_run_due(s, now) else (_last_occurrence(now, s) + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "enabled": s["weekly_enabled"], "day": s["weekly_day"], "hour": s["weekly_hour_utc"], "timezone": "UTC",
        "state": state, "message": message, "active_sources": active,
        "last_run": s["last_weekly_run"], "last_status": last_job["status"] if last_job else "", "next_run": next_run,
    }


# ---------------------------------------------------------------------------
# Weekly Scheduler Daemon
# ---------------------------------------------------------------------------
def _weekly_scheduler_loop() -> None:
    while True:
        try:
            time.sleep(300)
            if _weekly_run_due(get_settings(), datetime.now(timezone.utc)):
                logger.info("Triggering scheduled weekly Stealer Intelligence sync...")
                sync_all_async(job_type="weekly_auto")
        except DuplicateError:
            logger.info("Scheduled sync skipped: a full synchronization is already running")
        except Exception:
            logger.exception("Stealer Intelligence weekly scheduler tick failed")


def start_weekly_scheduler() -> None:
    global _scheduler_thread
    with _scheduler_lock:
        if _scheduler_thread is not None and _scheduler_thread.is_alive():
            return
        ensure_db()
        _scheduler_thread = threading.Thread(target=_weekly_scheduler_loop, daemon=True, name="cs-weekly-scheduler")
        _scheduler_thread.start()
