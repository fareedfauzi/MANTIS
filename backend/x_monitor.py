"""X Monitor: local watchlist, normalized post storage, and optional collection.

The monitor is intentionally split from the X/Twitter provider. The UI reads
local SQLite state; collection can be swapped later without changing the view.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from html import unescape
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from country_names import COUNTRY_NAMES
from data_safety import ensure_backup
from local_dataset import dataset
from x_providers import DEFAULT_PROVIDER, PROVIDER_LABELS, fetch_timeline_page, normalize_provider, provider_requires_key

logger = logging.getLogger("mantis.x_monitor")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
DB_PATH = os.environ.get("MANTIS_X_MONITOR_DB") or os.path.join(DATA_DIR, "x_monitor.db")
SEED_PATH = os.path.join(DATA_DIR, "x_monitor_accounts_seed.txt")

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{1,15}$")
COLLECTION_LOCK = threading.Lock()
LOCAL_MEDIA_DIR = Path(DATA_DIR) / "state" / "x_media"
_RASTER_TYPES = {".jpg": "image/jpeg", ".png": "image/png", ".webp": "image/webp"}
_POST_IMAGE = re.compile(r"post-[a-z0-9]{1,32}")
_AVATAR_IMAGE = re.compile(r"avatar-[a-z0-9_]{1,15}")


def local_image(name: str) -> tuple[Path, str] | None:
    """A picture that the operator placed in LOCAL_MEDIA_DIR: post-<post ID> or avatar-<username>. MANTIS never downloads one."""
    if not (_POST_IMAGE.fullmatch(name) or _AVATAR_IMAGE.fullmatch(name)):
        return None
    root = LOCAL_MEDIA_DIR.resolve()
    for suffix, media_type in _RASTER_TYPES.items():
        path = root / (name + suffix)
        try:
            if path.resolve() != path or not path.is_file() or not 0 < path.stat().st_size <= 5 * 1024 * 1024:
                continue
            return path, media_type
        except OSError:
            continue
    return None


def _local_image_url(name: str) -> str:
    return f"/api/x-monitor/media/{name}" if local_image(name) else ""

SCHEMA = """
CREATE TABLE IF NOT EXISTS x_accounts (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL DEFAULT '',
    profile_url TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    tags TEXT NOT NULL DEFAULT '[]',
    enabled INTEGER NOT NULL DEFAULT 1,
    interval_minutes INTEGER NOT NULL DEFAULT 60,
    created_at TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    last_checked_at TEXT NOT NULL DEFAULT '',
    last_successful_check_at TEXT NOT NULL DEFAULT '',
    last_seen_post_id TEXT NOT NULL DEFAULT '',
    last_seen_published_at TEXT NOT NULL DEFAULT '',
    last_result_count INTEGER NOT NULL DEFAULT 0,
    collection_status TEXT NOT NULL DEFAULT 'pending',
    collection_error TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_x_accounts_enabled ON x_accounts(enabled);
CREATE TABLE IF NOT EXISTS x_account_deletions (
    username TEXT PRIMARY KEY,
    deleted_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS x_posts (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL DEFAULT 'x',
    source_post_id TEXT NOT NULL DEFAULT '',
    account_id TEXT NOT NULL DEFAULT '',
    author_username TEXT NOT NULL DEFAULT '',
    author_display_name TEXT NOT NULL DEFAULT '',
    author_avatar TEXT NOT NULL DEFAULT '',
    published_at TEXT NOT NULL DEFAULT '',
    collected_at TEXT NOT NULL DEFAULT '',
    text TEXT NOT NULL DEFAULT '',
    urls TEXT NOT NULL DEFAULT '[]',
    hashtags TEXT NOT NULL DEFAULT '[]',
    mentions TEXT NOT NULL DEFAULT '[]',
    media TEXT NOT NULL DEFAULT '[]',
    post_url TEXT NOT NULL DEFAULT '',
    is_reply INTEGER NOT NULL DEFAULT 0,
    is_repost INTEGER NOT NULL DEFAULT 0,
    is_quote INTEGER NOT NULL DEFAULT 0,
    reply_to TEXT NOT NULL DEFAULT '',
    quoted_post_id TEXT NOT NULL DEFAULT '',
    raw_metadata TEXT NOT NULL DEFAULT '{}',
    categories TEXT NOT NULL DEFAULT '[]',
    UNIQUE(source, source_post_id)
);
CREATE INDEX IF NOT EXISTS idx_x_posts_author ON x_posts(author_username);
CREATE INDEX IF NOT EXISTS idx_x_posts_account ON x_posts(account_id);
CREATE INDEX IF NOT EXISTS idx_x_posts_published ON x_posts(published_at);
CREATE VIRTUAL TABLE IF NOT EXISTS x_posts_fts USING fts5(
    post_id UNINDEXED, author_username, author_display_name, text, urls, hashtags,
    tokenize='porter unicode61 remove_diacritics 2');
CREATE TABLE IF NOT EXISTS x_post_entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT '',
    value TEXT NOT NULL DEFAULT '',
    observed_value TEXT NOT NULL DEFAULT '',
    UNIQUE(post_id, kind, value)
);
CREATE INDEX IF NOT EXISTS idx_x_entities_kind_value ON x_post_entities(kind, value);
CREATE INDEX IF NOT EXISTS idx_x_entities_post ON x_post_entities(post_id);
CREATE TABLE IF NOT EXISTS x_monitor_state (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL DEFAULT '{}'
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def connect(path: str = "") -> sqlite3.Connection:
    db_path = path or DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=120000")
    except sqlite3.Error:
        pass
    return conn


_INIT_LOCK = threading.Lock()
_INITIALIZED_DB_PATHS: set[str] = set()


def init_db(path: str = "", *, force: bool = False) -> str:
    db_path = os.path.abspath(path or DB_PATH)
    if not force and db_path in _INITIALIZED_DB_PATHS and os.path.exists(db_path):
        return db_path
    with _INIT_LOCK:
        if not force and db_path in _INITIALIZED_DB_PATHS and os.path.exists(db_path):
            return db_path
        conn = connect(db_path)
        try:
            conn.executescript(SCHEMA)
            migrate_schema(conn)
            purge_tweetfeed_observations(conn)
            release_provider_refusals(conn)
            stamp_empty_store(conn)
            normalize_transient_collection_statuses(conn)
            normalize_stale_collecting_statuses(conn, running=COLLECTION_LOCK.locked())
            conn.commit()
            seed_accounts(conn)
            conn.commit()
            _INITIALIZED_DB_PATHS.add(db_path)
        finally:
            conn.close()
    return db_path


def migrate_schema(conn: sqlite3.Connection) -> None:
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(x_accounts)").fetchall()}
    migrations = {
        "last_seen_published_at": "ALTER TABLE x_accounts ADD COLUMN last_seen_published_at TEXT NOT NULL DEFAULT ''",
        "last_result_count": "ALTER TABLE x_accounts ADD COLUMN last_result_count INTEGER NOT NULL DEFAULT 0",
    }
    for name, sql in migrations.items():
        if name not in columns:
            conn.execute(sql)


def normalize_username(value: str) -> str:
    raw = (value or "").strip().lstrip("@")
    if not USERNAME_RE.fullmatch(raw):
        raise ValueError("Invalid X username. Use 1-15 letters, numbers, or underscore.")
    return raw.lower()


def _account_id(username: str) -> str:
    return hashlib.sha256(f"x:{username.lower()}".encode("utf-8")).hexdigest()[:18]


def _json(value: Any, fallback: Any = None) -> str:
    return json.dumps(value if value is not None else (fallback if fallback is not None else []), ensure_ascii=False)


def _loads(value: Any, fallback: Any = None) -> Any:
    if fallback is None:
        fallback = []
    try:
        return json.loads(value) if value else fallback
    except Exception:
        return fallback


def _row_account(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "username": row["username"],
        "handle": f"@{row['username']}",
        "display_name": row["display_name"] or row["username"],
        "profile_url": row["profile_url"] or f"https://x.com/{row['username']}",
        "notes": row["notes"] or "",
        "tags": _loads(row["tags"], []),
        "enabled": bool(row["enabled"]),
        "interval_minutes": int(row["interval_minutes"] or 60),
        "created_at": row["created_at"] or "",
        "updated_at": row["updated_at"] or "",
        "last_checked_at": row["last_checked_at"] or "",
        "last_successful_check_at": row["last_successful_check_at"] or "",
        "last_seen_post_id": row["last_seen_post_id"] or "",
        "last_seen_published_at": row["last_seen_published_at"] or "",
        "last_result_count": int(row["last_result_count"] or 0),
        "collection_status": row["collection_status"] or "pending",
        "collection_error": row["collection_error"] or "",
    }


def seed_accounts(conn: sqlite3.Connection | None = None) -> int:
    owns_conn = conn is None
    conn = conn or connect()
    added = 0
    try:
        path = os.environ.get("MANTIS_X_MONITOR_SEED") or SEED_PATH
        if not os.path.exists(path):
            return 0
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            usernames = []
            for line in fh:
                line = line.strip()
                if not line or line.lower().startswith("these are"):
                    continue
                try:
                    usernames.append(normalize_username(line))
                except ValueError:
                    continue
        ts = now_iso()
        deleted = {
            row["username"]
            for row in conn.execute("SELECT username FROM x_account_deletions").fetchall()
        }
        for username in dict.fromkeys(usernames):
            if username in deleted:
                continue
            aid = _account_id(username)
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO x_accounts
                (id, username, display_name, profile_url, tags, enabled, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 1, ?, ?)
                """,
                (aid, username, username, f"https://x.com/{username}", "[]", ts, ts),
            )
            added += int(cur.rowcount or 0)
        if owns_conn:
            conn.commit()
        return added
    finally:
        if owns_conn:
            conn.close()


def list_accounts() -> dict:
    init_db()
    conn = connect()
    try:
        rows = conn.execute("SELECT * FROM x_accounts ORDER BY enabled DESC, username ASC").fetchall()
        accounts = [_row_account(r) for r in rows]
        stats = {
            "monitored": len(accounts),
            "active": sum(1 for a in accounts if a["enabled"]),
            "paused": sum(1 for a in accounts if not a["enabled"]),
            "failing": sum(1 for a in accounts if a["collection_status"] in {"provider_error", "unavailable", "private", "renamed"}),
            "last_successful_collection": max([a["last_successful_check_at"] for a in accounts if a["last_successful_check_at"]] or [""]),
        }
        return {"accounts": accounts, "stats": stats}
    finally:
        conn.close()


def add_account(payload: dict) -> dict:
    init_db()
    username = normalize_username(payload.get("username", ""))
    tags = _normalize_tags(payload.get("tags"))
    ts = now_iso()
    account = {
        "id": _account_id(username),
        "username": username,
        "display_name": (payload.get("display_name") or username).strip()[:120],
        "profile_url": f"https://x.com/{username}",
        "notes": (payload.get("notes") or "").strip()[:2000],
        "tags": tags,
        "enabled": bool(payload.get("enabled", True)),
        "interval_minutes": max(15, min(int(payload.get("interval_minutes") or 60), 1440)),
    }
    conn = connect()
    try:
        conn.execute("DELETE FROM x_account_deletions WHERE username = ?", (username,))
        conn.execute(
            """
            INSERT INTO x_accounts
            (id, username, display_name, profile_url, notes, tags, enabled, interval_minutes, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                account["id"], account["username"], account["display_name"], account["profile_url"],
                account["notes"], _json(tags), 1 if account["enabled"] else 0, account["interval_minutes"], ts, ts,
            ),
        )
        conn.commit()
        return get_account(account["id"])
    except sqlite3.IntegrityError:
        raise ValueError(f"@{username} is already monitored.")
    finally:
        conn.close()


def purge_tweetfeed_observations(conn: sqlite3.Connection | None = None) -> int:
    owns_conn = conn is None
    conn = conn or connect()
    try:
        rows = conn.execute(
            """
            SELECT id FROM x_posts
            WHERE raw_metadata LIKE '%"tweetfeed"%'
               OR text LIKE 'TweetFeed observed %'
            """
        ).fetchall()
        post_ids = [r["id"] for r in rows]
        if not post_ids:
            return 0
        conn.executemany("DELETE FROM x_post_entities WHERE post_id = ?", [(pid,) for pid in post_ids])
        conn.executemany("DELETE FROM x_posts_fts WHERE post_id = ?", [(pid,) for pid in post_ids])
        conn.executemany("DELETE FROM x_posts WHERE id = ?", [(pid,) for pid in post_ids])
        if owns_conn:
            conn.commit()
        return len(post_ids)
    finally:
        if owns_conn:
            conn.close()


def normalize_transient_collection_statuses(conn: sqlite3.Connection | None = None) -> int:
    owns_conn = conn is None
    conn = conn or connect()
    try:
        cur = conn.execute(
            """
            UPDATE x_accounts
            SET collection_status = 'timeout'
            WHERE (collection_status = 'error' AND LOWER(collection_error) LIKE '%timeout%')
               OR collection_status = 'retry'
            """
        )
        conn.execute(
            """
            UPDATE x_accounts
            SET collection_error = 'TwitterAPI.io plan or credit limit reached (HTTP 402)'
            WHERE collection_error = 'TwitterAPI.io request failed (HTTP 402)'
            """
        )
        if owns_conn:
            conn.commit()
        return int(cur.rowcount or 0)
    finally:
        if owns_conn:
            conn.close()


def normalize_stale_collecting_statuses(conn: sqlite3.Connection, *, running: bool = False) -> int:
    """Clears 'collecting' left behind by an interrupted run. The caller holds the collection lock, or passes `running`."""
    if running:
        return 0
    return int(conn.execute(
        """
        UPDATE x_accounts
        SET collection_status = 'timeout',
            collection_error = 'The previous check was interrupted before it finished.'
        WHERE collection_status = 'collecting'
        """).rowcount or 0)


def release_provider_refusals(conn: sqlite3.Connection) -> int:
    """Earlier versions filed a refused key or an empty credit balance as an error of each account.

    Those accounts were never checked. The refusal moves to the provider's state and the accounts become due again.
    """
    rows = [r for r in conn.execute(
        "SELECT id, collection_error, last_checked_at FROM x_accounts WHERE collection_status = 'provider_error'").fetchall()
        if error_kind(r["collection_error"]) in PROVIDER_WIDE]
    if not rows:
        return 0
    latest = max(rows, key=lambda r: r["last_checked_at"])
    provider = "x_official" if latest["collection_error"].startswith("X API") else "twitterapi"
    if not _load_state(conn, f"provider:{provider}"):
        _save_state(conn, f"provider:{provider}", {"state": error_kind(latest["collection_error"]), "message": latest["collection_error"], "at": latest["last_checked_at"]})
    conn.executemany(
        """
        UPDATE x_accounts
        SET last_checked_at = last_successful_check_at, collection_error = '',
            collection_status = CASE WHEN last_successful_check_at = '' THEN 'pending' ELSE 'active' END
        WHERE id = ?
        """, [(r["id"],) for r in rows])
    return len(rows)


# Raise this when extract_entities or _classify changes. Stored labels then stay as they are until an administrator updates them.
ENTITY_VERSION = 3


def labels_outdated(conn: sqlite3.Connection) -> bool:
    return conn.execute("PRAGMA user_version").fetchone()[0] < ENTITY_VERSION


def stamp_empty_store(conn: sqlite3.Connection) -> None:
    if labels_outdated(conn) and not conn.execute("SELECT 1 FROM x_posts LIMIT 1").fetchone():
        conn.execute(f"PRAGMA user_version = {ENTITY_VERSION}")


def update_labels() -> dict:
    """Applies the present rules to stored posts, after a backup. Only an administrator starts this."""
    init_db()
    if not COLLECTION_LOCK.acquire(blocking=False):
        raise ValueError("A collection is running. Try again when it has finished.")
    conn = connect()
    try:
        conn.execute("BEGIN IMMEDIATE")
        if not labels_outdated(conn):
            return {"updated": 0, "backup": ""}
        backup = ensure_backup(DB_PATH, f"labels-v{ENTITY_VERSION}")
        updated = refresh_stored_entities(conn)
        conn.commit()
        return {"updated": updated, "backup": os.path.basename(backup)}
    finally:
        conn.rollback()
        conn.close()
        COLLECTION_LOCK.release()


def refresh_stored_entities(conn: sqlite3.Connection) -> int:
    """Extracts the indicators of stored posts again. The posts themselves are not modified."""
    rows = conn.execute("SELECT id, text, urls, hashtags, mentions FROM x_posts").fetchall()
    for row in rows:
        entities = extract_entities(row["text"], _loads(row["urls"]), _loads(row["hashtags"]), _loads(row["mentions"]))
        conn.execute("DELETE FROM x_post_entities WHERE post_id = ?", (row["id"],))
        _store_entities(conn, row["id"], entities)
        conn.execute("UPDATE x_posts SET categories = ? WHERE id = ?", (_json(_classify(row["text"], entities)), row["id"]))
    conn.execute(f"PRAGMA user_version = {ENTITY_VERSION}")
    return len(rows)


def _load_state(conn: sqlite3.Connection, key: str) -> dict:
    row = conn.execute("SELECT value FROM x_monitor_state WHERE key = ?", (key,)).fetchone()
    return _loads(row["value"], {}) if row else {}


def _save_state(conn: sqlite3.Connection, key: str, value: dict) -> None:
    conn.execute("INSERT INTO x_monitor_state (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                 (key, json.dumps(value, ensure_ascii=False)))


def get_account(account_id: str) -> dict:
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM x_accounts WHERE id = ?", (account_id,)).fetchone()
        if not row:
            raise KeyError("Account not found.")
        return _row_account(row)
    finally:
        conn.close()


def update_account(account_id: str, payload: dict) -> dict:
    init_db()
    current = get_account(account_id)
    username = normalize_username(payload.get("username") or current["username"])
    tags = _normalize_tags(payload.get("tags", current["tags"]))
    ts = now_iso()
    new_id = _account_id(username)
    conn = connect()
    try:
        conn.execute(
            """
            UPDATE x_accounts
            SET id = ?, username = ?, display_name = ?, profile_url = ?, notes = ?, tags = ?,
                enabled = ?, interval_minutes = ?, updated_at = ?, collection_status = CASE
                    WHEN username != ? THEN 'pending' ELSE collection_status END,
                collection_error = CASE WHEN username != ? THEN '' ELSE collection_error END,
                last_seen_post_id = CASE WHEN username != ? THEN '' ELSE last_seen_post_id END,
                last_seen_published_at = CASE WHEN username != ? THEN '' ELSE last_seen_published_at END,
                last_result_count = CASE WHEN username != ? THEN 0 ELSE last_result_count END,
                last_checked_at = CASE WHEN username != ? THEN '' ELSE last_checked_at END,
                last_successful_check_at = CASE WHEN username != ? THEN '' ELSE last_successful_check_at END
            WHERE id = ?
            """,
            (
                new_id,
                username,
                (payload.get("display_name") or current["display_name"] or username).strip()[:120],
                f"https://x.com/{username}",
                (payload.get("notes") if payload.get("notes") is not None else current["notes"]).strip()[:2000],
                _json(tags),
                1 if bool(payload.get("enabled", current["enabled"])) else 0,
                max(15, min(int(payload.get("interval_minutes") or current["interval_minutes"] or 60), 1440)),
                ts,
                *[username] * 7, account_id,
            ),
        )
        if new_id != account_id:
            conn.execute("UPDATE x_posts SET account_id = ? WHERE account_id = ?", (new_id, account_id))
        conn.commit()
        return get_account(new_id)
    except sqlite3.IntegrityError:
        raise ValueError(f"@{username} is already monitored.")
    finally:
        conn.close()


def delete_account(account_id: str, delete_posts: bool = False) -> dict:
    init_db()
    conn = connect()
    try:
        account = conn.execute("SELECT username FROM x_accounts WHERE id = ?", (account_id,)).fetchone()
        if not account:
            return {"ok": True, "deleted": False}
        if delete_posts:
            post_ids = [r["id"] for r in conn.execute("SELECT id FROM x_posts WHERE account_id = ?", (account_id,)).fetchall()]
            conn.executemany("DELETE FROM x_post_entities WHERE post_id = ?", [(pid,) for pid in post_ids])
            conn.executemany("DELETE FROM x_posts_fts WHERE post_id = ?", [(pid,) for pid in post_ids])
            conn.execute("DELETE FROM x_posts WHERE account_id = ?", (account_id,))
        conn.execute(
            """
            INSERT INTO x_account_deletions (username, deleted_at)
            VALUES (?, ?)
            ON CONFLICT(username) DO UPDATE SET deleted_at = excluded.deleted_at
            """,
            (account["username"], now_iso()),
        )
        conn.execute("DELETE FROM x_accounts WHERE id = ?", (account_id,))
        conn.commit()
        return {"ok": True, "deleted": True, "username": account["username"], "posts_deleted": bool(delete_posts)}
    finally:
        conn.close()


def _normalize_tags(value: Any) -> list[str]:
    if isinstance(value, str):
        raw = re.split(r"[,;\n]", value)
    elif isinstance(value, list):
        raw = value
    else:
        raw = []
    out = []
    for item in raw:
        tag = str(item or "").strip().lower()
        if tag and tag not in out:
            out.append(tag[:40])
    return out[:20]


def _parse_time(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        return datetime.fromisoformat(raw.replace("Z", "+00:00")).astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except Exception:
        pass
    for fmt in ("%a %b %d %H:%M:%S %z %Y", "%Y-%m-%d %H:%M:%S"):
        try:
            return datetime.strptime(raw, fmt).astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        except Exception:
            continue
    return ""


# "192.0.2/.1" is a common way to defang an address on X.
_SPLIT_IP = re.compile(r"\b((?:\d{1,3}\.){2}\d{1,3})/\.(\d{1,3})\b")


def _defang_to_plain(text: str) -> str:
    plain = str(text or "")
    replacements = {
        "hxxps://": "https://",
        "hxxp://": "http://",
        "[.]": ".",
        "(.)": ".",
        "{.}": ".",
        "[://]": "://",
        "[:]": ":",
    }
    for src, dst in replacements.items():
        plain = plain.replace(src, dst).replace(src.upper(), dst)
    return _SPLIT_IP.sub(r"\1.\2", plain)


_WEB_LINK = re.compile(r"https?://[^\s)\"'<>]+", re.I)
_INDICATOR_LINK_LABEL = re.compile(r"(?:\biocs?|\bc2|\bcommand[- ]and[- ]control|\bphishing url|\bmalware url)\s*[:=]\s*$", re.I)


def _url_host(url: str) -> str:
    try:
        parsed = urlparse(url)
        if parsed.scheme in {"http", "https"} and not (parsed.username or parsed.password):
            return parsed.hostname or ""
    except ValueError:
        pass
    return ""


def extract_entities(text: str, urls: list[str] | None = None, hashtags: list[str] | None = None, mentions: list[Any] | None = None) -> dict[str, list[str]]:
    original = unescape(str(text or ""))
    plain = _defang_to_plain(original)
    found = {"urls": [], "domains": [], "ips": [], "hashes": [], "cves": [], "hashtags": [], "mentions": []}
    for url in (urls or []):
        if isinstance(url, str) and _url_host(url.strip()):
            found["urls"].append(_defang_to_plain(url.strip()))
    for match in _WEB_LINK.finditer(plain):
        found["urls"].append(match.group(0).rstrip(".,;:!?"))
    # Remove ordinary navigation URLs before scanning prose. Preserve explicit IOC labels and defanged hosts.
    for match in _WEB_LINK.finditer(original):
        if _INDICATOR_LINK_LABEL.search(original[max(0, match.start() - 40):match.start()]):
            _add_host_entity(found, _url_host(_defang_to_plain(match.group(0))))
    prose = _WEB_LINK.sub(lambda m: m.group(0) if "[.]" in m.group(0) or _SPLIT_IP.search(m.group(0)) else " ", original)
    bare = _defang_to_plain(prose)
    for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", bare):
        _add_host_entity(found, match.group(0))
    for match in re.finditer(r"(?<![@\w.-])[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\b", bare, re.IGNORECASE):
        domain = match.group(0).lower().strip(".")
        tld = domain.rsplit(".", 1)[-1]
        # A defanged name is a deliberate indicator. Other text needs a known ending, or "setup.exe" would count.
        if (tld in KNOWN_TLDS and tld not in _SCRIPT_SUFFIXES) or domain not in prose.lower():
            _add_host_entity(found, domain)
    for match in re.finditer(r"\bCVE-\d{4}-\d{4,7}\b", plain, re.IGNORECASE):
        found["cves"].append(match.group(0).upper())
    for match in re.finditer(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b", plain):
        found["hashes"].append(match.group(0).lower())
    for tag in hashtags or []:
        if isinstance(tag, str) and tag.strip():
            found["hashtags"].append(tag.strip() if tag.strip().startswith("#") else f"#{tag.strip()}")
    for match in re.finditer(r"(?<!\w)#([A-Za-z0-9_]{2,80})", plain):
        found["hashtags"].append(f"#{match.group(1)}")
    for mention in mentions or []:
        if isinstance(mention, dict):
            mention = mention.get("username")
        if isinstance(mention, str) and mention.strip():
            found["mentions"].append(mention.strip() if mention.strip().startswith("@") else f"@{mention.strip()}")
    for key in found:
        found[key] = list(dict.fromkeys([x for x in found[key] if x]))[:50]
    return found


KNOWN_TLDS = {code.lower() for code in COUNTRY_NAMES if len(code) == 2} | set(
    "com net org info biz edu gov mil int arpa eu uk su app dev xyz top site online store shop club live pro vip icu cloud tech "
    "space website fun link click work world today news blog wiki page art run digital agency center company email group host "
    "hosting life ltd media mobi name network one press services software solutions support systems team tools zone cyou sbs "
    "cfd bond rest quest monster lol buzz win bid loan men date download review stream trade party science security onion".split())
_SCRIPT_SUFFIXES = {"py", "sh", "rs", "pl", "md", "so", "ps"}
_X_HOSTS = ("twitter.com", "x.com", "t.co")


def _add_host_entity(found: dict[str, list[str]], host: str) -> None:
    host = (host or "").lower().strip("[]().,;:!?")
    if not host:
        return
    try:
        found["ips"].append(str(ipaddress.ip_address(host)))
    except ValueError:
        if any(host == known or host.endswith("." + known) for known in _X_HOSTS):
            return
        if "." in host and re.fullmatch(r"[a-z]{2,24}|xn--[a-z0-9-]+", host.rsplit(".", 1)[-1]):
            found["domains"].append(host)


_TOPICS = {
    "malware": r"\b(?:malware|info-?stealers?|credential stealers?|skimmers?|web ?shells?|backdoors?|trojans?|botnets?|lumma|plugx|malware loader|remote access trojan)\b",
    "vulnerabilities": r"\b(?:zero[- ]day|0day|vulnerabilit(?:y|ies)|security advisory|remote code execution|rce|exploit(?:ed|ing|ation|s)?)\b",
    "infrastructure": r"\b(?:c2|c&c|botnet infrastructure|phishing (?:site|domain|server)|command[- ]and[- ]control|malicious infrastructure)\b",
    "campaigns": r"\b(?:apt ?\d*|clickfix|threat actors?|intrusion set|phishing campaign|malware campaign|espionage campaign|intrusion campaign)\b",
    "ransomware": r"\b(?:ransomware|data extortion|ransomware leak site)\b",
}
_TOPICS = {name: re.compile(pattern, re.I) for name, pattern in _TOPICS.items()}
_PROMOTIONAL = re.compile(r"\bsave \$\d|\b(?:register (?:now|today|for)|sign up|use (?:promo|discount) code|early[- ]bird|limited[- ]time offer|sponsored|buy tickets|join (?:our|us for)|product launch|book a demo)\b", re.I)
_OFFER_LINK = re.compile(r"https?://[^\s/]+/(?:[^\s?]*/)?(?:deals|offers?|coupons?)/", re.I)
_REPORT = re.compile(r"\b(?:in the wild|hack(?:s|ed|ers|ing)|data breach|breach(?:es|ed)? (?:affecting|exposed)|under attack|steal(?:s|ing)? (?:passwords?|credentials|data)|defaced|cyber actors?|opendir|has disclosed|we (?:observed|detected|identified|confirmed)|actively exploited|technical advisory)\b", re.I)


def _classify(text: str, entities: dict[str, list[str]]) -> list[str]:
    prose = _WEB_LINK.sub(" ", unescape(text))
    categories = [name for name, pattern in _TOPICS.items() if pattern.search(prose)]
    if entities.get("cves") and "vulnerabilities" not in categories:
        categories.append("vulnerabilities")
    if any(_OFFER_LINK.match(url) for url in entities.get("urls") or []):
        return ["promotional"]
    if _PROMOTIONAL.search(prose) and not (entities.get("cves") or entities.get("hashes") or _REPORT.search(prose)):
        return ["promotional"]
    if categories or entities.get("hashes") or entities.get("ips") or _REPORT.search(prose):
        return ["threat-intel", *categories]
    return ["news"]


_REPOST = re.compile(r"^RT @(\w{1,15}):\s*")
_SIGHTING = {"#suspicious", "#opendir", "#phishing", "#c2", "#malware", "#scam", "#ioc", "#iocs"}
_TRACKING = re.compile(r"^(?:utm_\w+|fbclid|gclid|ref_src|ref_url)$", re.I)


def _is_x_host(host: str, names: tuple[str, ...] = _X_HOSTS) -> bool:
    return any(host == name or host.endswith("." + name) for name in names)


def presentation(text: str, urls: list[str], entities: dict[str, list[str]], has_media: bool) -> dict:
    """Text and links of a post for the page. The stored post is not changed.

    X writes every link as t.co and repeats the target separately. The page gets each target once.
    Addresses that the post reports are returned apart, so that no page offers them as a link.
    """
    body = unescape(str(text or ""))
    repost = _REPOST.match(body)
    body = body[repost.end():] if repost else body
    named = {v.lower() for kind in ("domain", "ip") for v in entities.get(kind, [])}
    sighting = bool(_SIGHTING & {tag.lower() for tag in entities.get("hashtag", [])})
    links, reported, short, seen = [], [], [], set()
    for url in urls:
        plain = _defang_to_plain(str(url))
        host = _url_host(plain).lower()
        if not host:
            continue
        if _is_x_host(host, ("t.co",)):
            short.append(plain)
            continue
        parts = urlparse(plain)
        query = "&".join(p for p in parts.query.split("&") if p and not _TRACKING.match(p.split("=")[0]))
        key = (host.removeprefix("www."), parts.path.rstrip("/"), query)
        if key in seen or (_is_x_host(host) and re.search(r"/(?:photo|video)/\d+$", parts.path)):
            continue
        seen.add(key)
        is_ip = bool(re.fullmatch(r"[\d.]+|.*:.*", host))
        well_known = any(host == h or host.endswith("." + h) for h in _REFERENCE_HOSTS)
        if is_ip or host in named or (sighting and not well_known and not _is_x_host(host)):
            reported.append(plain)
        else:
            links.append({"url": urlunparse((parts.scheme, parts.netloc, parts.path, "", query, parts.fragment)), "host": host.removeprefix("www.")})
    if not links and not reported and not has_media:
        links = [{"url": url, "host": "t.co"} for url in dict.fromkeys(short)][:2]
    shown = {link["url"] for link in links}
    body = _WEB_LINK.sub(lambda m: "" if m.group(0).rstrip(".,;:!?") in shown or _is_x_host(_url_host(m.group(0)).lower(), ("t.co",)) else m.group(0), body)
    body = re.sub(r"[ \t]+(?=\n|$)", "", re.sub(r"[ \t]{2,}", " ", body))
    return {"display_text": re.sub(r"\n{3,}", "\n\n", body).strip(), "links": links[:8], "reported_links": reported[:20],
            "repost_of": repost.group(1) if repost else ""}


# Pages about malware, not malware pages. They stay links in a post that reports a sighting.
_REFERENCE_HOSTS = ("abuse.ch", "virustotal.com", "any.run", "tria.ge", "github.com", "urlscan.io", "hybrid-analysis.com", "joesandbox.com")


def normalize_post(tweet: dict, account: dict | sqlite3.Row | None = None) -> dict:
    author = tweet.get("author") if isinstance(tweet.get("author"), dict) else {}
    username = normalize_username(author.get("username") or (account or {}).get("username") or "")
    published_at = _parse_time(tweet.get("created_at") or tweet.get("createdAt") or tweet.get("published_at") or "")
    if not published_at:
        raise ValueError("Tweet missing a valid published timestamp")
    entities_raw = tweet.get("entities") if isinstance(tweet.get("entities"), dict) else {}
    urls = [str(x) for x in entities_raw.get("urls", []) or [] if x]
    hashtags = [str(x) for x in entities_raw.get("hashtags", []) or [] if x]
    mentions = entities_raw.get("mentions", []) or []
    entities = extract_entities(tweet.get("text") or "", urls, hashtags, mentions)
    source_post_id = str(tweet.get("id") or "")
    if not source_post_id:
        source_post_id = hashlib.sha256(f"{username}:{tweet.get('created_at')}:{tweet.get('text')}".encode("utf-8")).hexdigest()[:24]
    post_url = tweet.get("url") or f"https://x.com/{username}/status/{source_post_id}"
    return {
        "id": hashlib.sha256(f"x:{source_post_id}".encode("utf-8")).hexdigest()[:24],
        "source": "x",
        "source_post_id": source_post_id,
        "account_id": (account or {}).get("id") or _account_id(username),
        "author_username": username,
        "author_display_name": author.get("name") or (account or {}).get("display_name") or username,
        "author_avatar": author.get("profile_picture") or "",
        "published_at": published_at,
        "collected_at": now_iso(),
        "text": str(tweet.get("text") or ""),
        "urls": entities["urls"],
        "hashtags": entities["hashtags"],
        "mentions": entities["mentions"],
        "media": tweet.get("media") if isinstance(tweet.get("media"), list) else [],
        "post_url": post_url,
        "is_reply": bool(tweet.get("reply_to") or tweet.get("reply_to_user")),
        "is_repost": bool(tweet.get("retweeted_tweet")),
        "is_quote": bool(tweet.get("quoted_tweet")),
        "reply_to": str(tweet.get("reply_to") or ""),
        "quoted_post_id": str((tweet.get("quoted_tweet") or {}).get("id") or ""),
        "raw_metadata": tweet,
        "entities": entities,
        "categories": _classify(str(tweet.get("text") or ""), entities),
    }


_ENTITY_KINDS = {"urls": "url", "domains": "domain", "ips": "ip", "hashes": "hash", "cves": "cve", "hashtags": "hashtag", "mentions": "mention"}


def _store_entities(conn: sqlite3.Connection, post_id: str, entities: dict[str, list[str]]) -> None:
    conn.executemany(
        "INSERT OR IGNORE INTO x_post_entities (post_id, kind, value, observed_value) VALUES (?, ?, ?, ?)",
        [(post_id, _ENTITY_KINDS.get(kind, kind), value if kind in {"cves", "hashtags", "mentions"} else value.lower(), value)
         for kind, values in entities.items() for value in values])


def store_posts(posts: list[dict], conn: sqlite3.Connection | None = None) -> dict:
    owns_conn = conn is None
    conn = conn or connect()
    inserted = 0
    duplicates = 0
    try:
        for post in posts:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO x_posts
                (id, source, source_post_id, account_id, author_username, author_display_name, author_avatar,
                 published_at, collected_at, text, urls, hashtags, mentions, media, post_url, is_reply,
                 is_repost, is_quote, reply_to, quoted_post_id, raw_metadata, categories)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    post["id"], post["source"], post["source_post_id"], post["account_id"], post["author_username"],
                    post["author_display_name"], post["author_avatar"], post["published_at"], post["collected_at"],
                    post["text"], _json(post["urls"]), _json(post["hashtags"]), _json(post["mentions"]),
                    _json(post["media"]), post["post_url"], 1 if post["is_reply"] else 0,
                    1 if post["is_repost"] else 0, 1 if post["is_quote"] else 0, post["reply_to"],
                    post["quoted_post_id"], _json(post["raw_metadata"], {}), _json(post["categories"]),
                ),
            )
            if cur.rowcount:
                inserted += 1
                conn.execute(
                    "INSERT INTO x_posts_fts (post_id, author_username, author_display_name, text, urls, hashtags) VALUES (?, ?, ?, ?, ?, ?)",
                    (post["id"], post["author_username"], post["author_display_name"], post["text"], " ".join(post["urls"]), " ".join(post["hashtags"])),
                )
                _store_entities(conn, post["id"], post.get("entities") or {})
            else:
                duplicates += 1
        if owns_conn:
            conn.commit()
        return {"inserted": inserted, "duplicates": duplicates}
    finally:
        if owns_conn:
            conn.close()


def _backfill_page_cap(payload: dict, start: str, end: str) -> int:
    range_name = str(payload.get("range") or "7d").lower()
    if range_name in {"today", "24h", "24hours"}:
        return 2
    if range_name in {"30d", "30days"}:
        return 8
    if range_name == "custom":
        try:
            start_dt = datetime.fromisoformat(start.replace("Z", "+00:00"))
            end_dt = datetime.fromisoformat(end.replace("Z", "+00:00"))
            days = max(1, (end_dt - start_dt).days + 1)
            return max(2, min(8, (days // 2) + 1))
        except Exception:
            return 5
    return 5


def _post_exists(conn: sqlite3.Connection, source_post_id: str) -> bool:
    if not source_post_id:
        return False
    return bool(conn.execute(
        "SELECT 1 FROM x_posts WHERE source = 'x' AND source_post_id = ? LIMIT 1",
        (source_post_id,),
    ).fetchone())


def _is_original_tweet(tweet: dict) -> bool:
    if tweet.get("retweeted_tweet"):
        return False
    text = str(tweet.get("text") or "").lstrip()
    if text.upper().startswith("RT @"):
        return False
    return True


def _classify_account_status(result: dict) -> str:
    if int(result.get("inserted") or 0) or int(result.get("in_window_posts") or 0):
        return "active"
    if int(result.get("provider_tweets") or 0) == 0:
        return "empty"
    if result.get("stop_reason") == "older_than_window":
        return "inactive"
    return "active"


# Refusals that concern the key or plan. Every other account would fail the same way.
PROVIDER_WIDE = {"auth", "credits", "rate_limited"}
MAX_CONSECUTIVE_FAILURES = 3


def error_kind(message: str) -> str:
    low = (message or "").lower()
    if "timeout" in low or "timed out" in low:
        return "timeout"
    if "402" in low or "credit" in low:
        return "credits"
    if "429" in low or "rate limit" in low:
        return "rate_limited"
    if "401" in low or "403" in low or "authentication" in low:
        return "auth"
    if "private" in low or "protected" in low:
        return "private"
    if "404" in low or "not found" in low or "suspended" in low:
        return "unavailable"
    return "provider_error"


def _query_timeline_with_retry(username: str, credential: str, cursor: str, max_retries: int, force_refresh: bool, provider: str = DEFAULT_PROVIDER) -> dict:
    attempt = 0
    while True:
        data = fetch_timeline_page(provider, username, credential, cursor=cursor, force_refresh=force_refresh)
        if not (isinstance(data, dict) and data.get("error") and "timeout" in str(data.get("error")).lower()):
            return data
        if attempt >= max_retries:
            return data
        attempt += 1
        time.sleep(min(0.25 * (2 ** (attempt - 1)), 1.0))


def collect_account_timeline(row: sqlite3.Row, twitter_key: str, conn: sqlite3.Connection, start: str, end: str, max_pages: int, mode: str = "monitor", provider: str = DEFAULT_PROVIDER) -> dict:
    normalized: list[dict] = []
    cursor = ""
    seen_cursors: set[str] = set()
    pages = 0
    stop_reason = "max_pages"
    account = _row_account(row)
    provider_tweets = 0
    canonical_tweets = 0
    rejected = 0
    api_requests = 0
    newest_timestamp = ""
    oldest_timestamp = ""
    max_retries = 1
    historical = mode == "backfill"
    while pages < max_pages:
        data = _query_timeline_with_retry(row["username"], twitter_key, cursor, max_retries, force_refresh=True, provider=provider)
        api_requests += 1
        if isinstance(data, dict) and data.get("error"):
            if "timeout" in str(data.get("error")).lower():
                stop_reason = "timeout"
            else:
                stop_reason = "provider_error"
            raise RuntimeError(str(data.get("error"))[:240])
        diag = data.get("diagnostics") if isinstance(data, dict) and isinstance(data.get("diagnostics"), dict) else {}
        page_provider_tweets = int(diag.get("provider_tweets") or 0)
        provider_tweets += page_provider_tweets
        raw_tweets = data.get("tweets") if isinstance(data, dict) else []
        tweets = [tweet for tweet in (raw_tweets or []) if _is_original_tweet(tweet)]
        canonical_tweets += len(tweets)
        pages += 1
        if page_provider_tweets == 0:
            stop_reason = "no_tweets"
            break
        page_posts = []
        for tweet in tweets or []:
            try:
                page_posts.append(normalize_post(tweet, account))
            except Exception as exc:
                rejected += 1
                logger.warning("X Monitor rejected @%s tweet during normalization: %s", row["username"], str(exc)[:180])
        page_times = [p["published_at"] for p in page_posts if p.get("published_at")]
        if page_times:
            page_newest = max(page_times)
            page_oldest = min(page_times)
            newest_timestamp = max([newest_timestamp, page_newest]) if newest_timestamp else page_newest
            oldest_timestamp = min([oldest_timestamp, page_oldest]) if oldest_timestamp else page_oldest
            if page_newest < start:
                stop_reason = "older_than_window"
                break
        in_window = [p for p in page_posts if start <= p["published_at"] < end]
        if historical:
            normalized.extend(in_window)
        else:
            # A pinned post is listed first although it is old, so a known post never hides the newer ones after it.
            fresh = [p for p in in_window if not _post_exists(conn, p["source_post_id"])]
            normalized.extend(fresh)
            if len(fresh) < len(page_posts):
                stop_reason = "incremental_boundary"
                break
        pagination = data.get("pagination") if isinstance(data, dict) and isinstance(data.get("pagination"), dict) else {}
        has_next_page = bool(pagination.get("has_next_page"))
        next_cursor = str(pagination.get("next_cursor") or "")
        if not has_next_page:
            stop_reason = "no_next_page"
            break
        if not next_cursor:
            stop_reason = "no_cursor"
            break
        if next_cursor == cursor or next_cursor in seen_cursors:
            stop_reason = "repeated_cursor"
            break
        seen_cursors.add(next_cursor)
        cursor = next_cursor
    result = store_posts(normalized, conn)
    newest = max(normalized, key=lambda p: p["published_at"], default=None)
    latest, latest_published = row["last_seen_post_id"], row["last_seen_published_at"]
    if newest and newest["published_at"] >= latest_published:
        latest, latest_published = newest["source_post_id"], newest["published_at"]
    logger.info(
        "X Monitor @%s diagnostics provider=%d canonical=%d rejected=%d in_window=%d newest=%s oldest=%s inserted=%d duplicates=%d pages=%d stop_reason=%s",
        row["username"],
        provider_tweets,
        canonical_tweets,
        rejected,
        len(normalized),
        newest_timestamp or "-",
        oldest_timestamp or "-",
        result["inserted"],
        result["duplicates"],
        pages,
        stop_reason,
    )
    return {
        "collected": len(normalized),
        "latest": latest,
        "latest_published": latest_published,
        "pages": pages,
        "stop_reason": stop_reason,
        "newest_timestamp": newest_timestamp,
        "oldest_timestamp": oldest_timestamp,
        "provider_tweets": provider_tweets,
        "normalized_posts": canonical_tweets,
        "rejected_posts": rejected,
        "in_window_posts": len(normalized),
        "api_requests": api_requests,
        **result,
    }


def collect(payload: dict) -> dict:
    init_db()
    started_at = time.time()
    provider = normalize_provider(payload.get("provider") or os.environ.get("MANTIS_X_PROVIDER"))
    if not provider:
        return {"ok": False, "reason": "Unknown X collector provider. Use twitterapi or x_official.",
                "checked": 0, "collected": 0, "inserted": 0, "duplicates": 0, "errors": []}
    if provider == "x_official":
        twitter_key = (payload.get("x_official_key") or "").strip()
    else:
        twitter_key = (payload.get("twitter_key") or "").strip()
    if provider_requires_key(provider) and not twitter_key:
        label = PROVIDER_LABELS[provider]
        return {
            "ok": False,
            "reason": f"{label} credential is required for X Monitor account timeline collection.",
            "checked": 0,
            "collected": 0,
            "inserted": 0,
            "duplicates": 0,
            "errors": [],
        }
    start, end = _date_range({**payload, "range": "30d"} if payload.get("range") == "all" else payload)
    mode = "backfill" if str(payload.get("mode") or "").lower() == "backfill" else "monitor"
    max_accounts = max(1, min(int(payload.get("accounts_per_batch") or payload.get("max_accounts") or 12), 50))
    account_id = (payload.get("account_id") or "").strip()
    if not COLLECTION_LOCK.acquire(blocking=False):
        return {"ok": False, "reason": "A collection is already running.", "checked": 0, "inserted": 0, "duplicates": 0}
    conn = connect()
    totals = dict.fromkeys(("checked", "succeeded", "failed", "timed_out", "with_new_posts", "provider_posts", "rejected_posts",
                            "collected", "inserted", "duplicates", "api_requests"), 0)
    errors: list[dict] = []
    stop: dict = {}
    failures_in_row = 0
    try:
        normalize_stale_collecting_statuses(conn)
        conn.commit()
        if account_id:
            rows = conn.execute("SELECT * FROM x_accounts WHERE id = ? AND enabled = 1", (account_id,)).fetchall()
            due = len(rows)
        else:
            due_rows = _due_accounts(conn)
            due, rows = len(due_rows), due_rows[:max_accounts]
        _run.clear()
        _run.update(done=0, total=len(rows), username="", inserted=0, started_at=now_iso())
        for row in rows:
            _run["username"] = row["username"]
            totals["checked"] += 1
            conn.execute("UPDATE x_accounts SET last_checked_at = ?, collection_status = 'collecting', collection_error = '' WHERE id = ?", (now_iso(), row["id"]))
            conn.commit()
            # Catching up on an account seen before may need more than one page; a first check reads one.
            max_pages = _backfill_page_cap(payload, start, end) if mode == "backfill" else 3 if row["last_seen_post_id"] else 1
            try:
                result = collect_account_timeline(row, twitter_key, conn, start, end, max_pages, mode=mode, provider=provider)
            except Exception as exc:
                message = str(exc)[:240] or type(exc).__name__
                if not isinstance(exc, RuntimeError):
                    logger.exception("X Monitoring could not process @%s", row["username"])
                    message = "The response could not be processed. See the server log."
                conn.rollback()
                kind = error_kind(message)
                errors.append({"username": row["username"], "error": message})
                totals["timed_out" if kind == "timeout" else "failed"] += 1
                failures_in_row = failures_in_row + 1 if kind in {"timeout", "provider_error"} else 0
                if kind in PROVIDER_WIDE:
                    # The account was not checked, so it keeps its previous state and stays due.
                    conn.execute("UPDATE x_accounts SET last_checked_at = ?, collection_status = ?, collection_error = ? WHERE id = ?",
                                 (row["last_checked_at"], row["collection_status"] if row["collection_status"] != "collecting" else "pending", row["collection_error"], row["id"]))
                    totals["checked"] -= 1
                else:
                    conn.execute("UPDATE x_accounts SET collection_status = ?, collection_error = ? WHERE id = ?", (kind, message, row["id"]))
                conn.commit()
                if kind in PROVIDER_WIDE or failures_in_row >= MAX_CONSECUTIVE_FAILURES:
                    stop = {"state": kind, "message": message, "at": now_iso()}
                    break
                continue
            finally:
                _run["done"] += 1
            failures_in_row = 0
            totals["succeeded"] += 1
            totals["with_new_posts"] += bool(result["inserted"])
            totals["provider_posts"] += result["provider_tweets"]
            for key in ("rejected_posts", "collected", "inserted", "duplicates", "api_requests"):
                totals[key] += result[key]
            _run["inserted"] = totals["inserted"]
            conn.execute(
                """
                UPDATE x_accounts
                SET last_successful_check_at = ?, last_seen_post_id = ?, last_seen_published_at = ?, last_result_count = ?,
                    collection_status = ?, collection_error = ''
                WHERE id = ?
                """,
                (now_iso(), result["latest"], result["latest_published"], result["inserted"], _classify_account_status(result), row["id"]),
            )
            conn.commit()
        if stop:
            _save_state(conn, f"provider:{provider}", stop)
        elif totals["succeeded"]:
            _save_state(conn, f"provider:{provider}", {"state": "ok", "message": "", "at": now_iso()})
        if rows:
            _save_state(conn, "last_run", {**totals, "selected": len(rows), "due": due, "provider": provider, "started_at": _run["started_at"], "finished_at": now_iso()})
        conn.commit()
        reason = "" if rows else "This account is paused or no longer monitored." if account_id else "Every active account was already checked within its interval."
        if stop:
            reason = PROVIDER_ADVICE.get(stop["state"], "").format(label=PROVIDER_LABELS[provider]) or stop["message"]
        return {
            "ok": not stop and not totals["failed"], "reason": reason, "stopped": bool(stop), "mode": mode, **totals,
            "selected": len(rows), "due": due, "remaining": max(0, due - totals["checked"]), "errors": errors,
            "duration_ms": int((time.time() - started_at) * 1000), "range_start": start, "range_end": end,
        }
    finally:
        _run.clear()
        conn.close()
        COLLECTION_LOCK.release()


_run: dict = {}
PROVIDER_ADVICE = {
    "auth": "{label} rejected the key. Check it in Settings.",
    "credits": "{label} reports that the plan or credit limit is reached. Add credits or choose another provider in Settings.",
    "rate_limited": "{label} is limiting requests. Wait a few minutes before the next refresh.",
    "timeout": "{label} did not respond in time.",
    "provider_error": "{label} returned errors for several accounts in a row.",
}


def _due_accounts(conn: sqlite3.Connection) -> list[sqlite3.Row]:
    """Active accounts whose interval has passed since the last successful check, longest waiting first."""
    now = datetime.now(timezone.utc)
    rows = conn.execute("SELECT * FROM x_accounts WHERE enabled = 1 ORDER BY last_checked_at ASC, username ASC").fetchall()

    def due(row: sqlite3.Row) -> bool:
        checked = _parse_time(row["last_successful_check_at"])
        if not checked:
            return True
        age = now - datetime.fromisoformat(checked.replace("Z", "+00:00"))
        return age >= timedelta(minutes=int(row["interval_minutes"] or 60))
    return [row for row in rows if due(row)]


def collection_run() -> dict:
    """Progress of the running collection, or an empty dict."""
    return dict(_run) if COLLECTION_LOCK.locked() else {}


def _date_range(filters: dict) -> tuple[str, str]:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    range_name = str(filters.get("range") or "7d").lower()
    if range_name == "all":
        return "0000", "9999"
    if range_name == "today":
        start = now.replace(hour=0, minute=0, second=0)
    elif range_name in {"24h", "24hours"}:
        start = now - timedelta(hours=24)
    elif range_name in {"30d", "30days"}:
        start = now - timedelta(days=30)
    elif range_name == "custom":
        start_raw = str(filters.get("start_date") or "").strip()
        end_raw = str(filters.get("end_date") or "").strip()
        try:
            start = datetime.fromisoformat(start_raw).replace(tzinfo=timezone.utc) if start_raw else now - timedelta(days=7)
            datetime.fromisoformat(end_raw or "2000-01-01")
        except ValueError:
            raise ValueError("Enter dates as YYYY-MM-DD.") from None
        end = datetime.fromisoformat(end_raw).replace(tzinfo=timezone.utc) + timedelta(days=1) if end_raw else now + timedelta(seconds=1)
        if end <= start:
            raise ValueError("The end date is before the start date.")
        return start.isoformat().replace("+00:00", "Z"), end.isoformat().replace("+00:00", "Z")
    else:
        start = now - timedelta(days=7)
    return start.isoformat().replace("+00:00", "Z"), (now + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")


_ORDER = {
    "newest": "published_at DESC",
    "oldest": "published_at ASC",
    "relevance": "CASE WHEN categories LIKE '%\"threat-intel\"%' THEN 0 WHEN categories LIKE '%\"promotional\"%' THEN 2 ELSE 1 END, published_at DESC",
    "indicators": "(SELECT COUNT(*) FROM x_post_entities e WHERE e.post_id = x_posts.id AND e.kind IN ('domain', 'ip', 'hash', 'cve')) DESC, published_at DESC",
}


def dashboard(filters: dict | None = None) -> dict:
    init_db()
    filters = filters or {}
    page = max(1, int(filters.get("page") or 1))
    page_size = max(12, min(int(filters.get("page_size") or 36), 100))
    start, end = _date_range(filters)
    where = ["published_at >= ?", "published_at < ?"]
    args: list[Any] = [start, end]
    account = (filters.get("account") or "").strip().lstrip("@").lower()
    if account:
        where.append("author_username = ?")
        args.append(account)
    entity = (filters.get("entity") or "").strip().lower()
    if entity == "media":
        where.append("media != '[]'")
    elif entity:
        where.append("id IN (SELECT post_id FROM x_post_entities WHERE kind = ?)")
        args.append(entity)
    q = (filters.get("q") or "").strip()
    tokens = re.findall(r"\w+", q)
    if tokens:
        # Each word matches as a prefix. Punctuation separates words in the index too, so "evil.com" is a phrase.
        phrases = [re.findall(r"\w+", word) for word in q.split()[:8]]
        where.append("id IN (SELECT post_id FROM x_posts_fts WHERE x_posts_fts MATCH ?)")
        args.append(" AND ".join('"' + " ".join(words) + '"*' for words in phrases if words))
    category = (filters.get("category") or "").strip().lower()
    where_all, args_all = " AND ".join(where), list(args)
    if category and category != "all":
        where.append("categories LIKE ?")
        args.append(f'%"{category}"%')
    where_sql = " AND ".join(where)
    order = _ORDER.get(str(filters.get("sort") or "newest").lower(), _ORDER["newest"])
    conn = connect()
    try:
        total = conn.execute(f"SELECT COUNT(*) AS c FROM x_posts WHERE {where_sql}", args).fetchone()["c"]
        rows = conn.execute(
            f"SELECT * FROM x_posts WHERE {where_sql} ORDER BY {order}, id LIMIT ? OFFSET ?",
            args + [page_size, (page - 1) * page_size],
        ).fetchall()
        accounts = [_row_account(r) for r in conn.execute("SELECT * FROM x_accounts ORDER BY enabled DESC, username ASC").fetchall()]
        stats = _stats(conn, start, end)
        entities_by_post = _batch_post_entities(conn, [r["id"] for r in rows])
        posts = [_row_post(r, conn, preloaded_entities=entities_by_post.get(r["id"], {})) for r in rows]
        categories = _category_counts(conn, where_all, args_all)
        return {
            "filters": {**filters, "range_start": start, "range_end": end},
            "stats": stats,
            "accounts": accounts,
            "categories": categories,
            "posts": posts,
            "pagination": {"page": page, "page_size": page_size, "total": total, "pages": max(1, (int(total) + page_size - 1) // page_size)},
            "collection": _collection_status(conn, accounts),
        }
    finally:
        conn.close()


STALE_HOURS = 48


def lookup(value: str, limit: int = 100) -> dict:
    """Stored posts that name a value, for IOC Search. It reads the local database and collects nothing.

    match is "exact" when the value was extracted from the post as an indicator, tag or account, and "text" when only the words occur in it.
    """
    init_db()
    raw = _defang_to_plain(str(value or "").strip())
    conn = connect()
    try:
        about = conn.execute("SELECT COUNT(*) AS n, MIN(published_at) AS first, MAX(published_at) AS last, MAX(collected_at) AS collected FROM x_posts").fetchone()
        accounts = conn.execute("SELECT COUNT(*) AS n, SUM(enabled) AS active, MAX(last_successful_check_at) AS checked FROM x_accounts").fetchone()
        exact: dict[str, list[dict]] = {}
        text: list[str] = []
        if raw:
            spellings = list(dict.fromkeys([raw, raw.lower(), raw.upper(), raw.rstrip("/"), f"#{raw}", f"#{raw.lower()}", f"@{raw}", f"@{raw.lower()}"]))
            for row in conn.execute(f"SELECT post_id, kind, value FROM x_post_entities WHERE value IN ({','.join('?' * len(spellings))})", spellings):
                exact.setdefault(row["post_id"], []).append({"kind": row["kind"], "value": row["value"]})
            words = [w for word in raw.split()[:8] if (w := " ".join(re.findall(r"\w+", word)))]
            if words:
                try:
                    text = [r[0] for r in conn.execute("SELECT post_id FROM x_posts_fts WHERE x_posts_fts MATCH ?", (" AND ".join(f'"{w}"' for w in words),)) if r[0] not in exact]
                except sqlite3.Error:
                    text = []
        ids, rows = [*exact, *text], []
        for at in range(0, len(ids), 500):
            part = ids[at:at + 500]
            rows += conn.execute(f"SELECT id, source_post_id, author_username, author_display_name, published_at, collected_at, text, media, post_url, is_reply, is_repost, is_quote, categories FROM x_posts WHERE id IN ({','.join('?' * len(part))})", part).fetchall()
        rows.sort(key=lambda r: (r["id"] in exact, r["published_at"]), reverse=True)
        shown = rows[:limit]
        entities = _batch_post_entities(conn, [r["id"] for r in shown])
        posts = [{"id": r["id"], "source_post_id": r["source_post_id"], "author_username": r["author_username"], "author_display_name": r["author_display_name"] or r["author_username"],
                  "published_at": r["published_at"], "collected_at": r["collected_at"], "text": r["text"], "post_url": r["post_url"], "media_count": len(_loads(r["media"], []) or []),
                  "is_reply": bool(r["is_reply"]), "is_repost": bool(r["is_repost"]), "is_quote": bool(r["is_quote"]), "categories": _loads(r["categories"], []),
                  "entities": entities.get(r["id"], {}), "match": "exact" if r["id"] in exact else "text", "matched": exact.get(r["id"], [])} for r in shown]
        checked = max(accounts["checked"] or "", about["collected"] or "")
        run = _load_state(conn, "last_run")
        return {"query": value, "posts": posts, "total": len(rows), "exact_total": len(exact), "pagination": {"total": len(rows), "page": 1, "page_size": limit},
                "collection": {"running": collection_run(), "last_run": {k: run[k] for k in ("status", "finished_at", "error") if run.get(k)}},
                "dataset": dataset(checked, about["n"], STALE_HOURS, first_post=about["first"], last_post=about["last"], accounts=accounts["n"], accounts_active=accounts["active"])}
    finally:
        conn.close()


def _batch_post_entities(conn: sqlite3.Connection, post_ids: list[str]) -> dict[str, dict[str, list[str]]]:
    if not post_ids:
        return {}
    placeholders = ",".join("?" for _ in post_ids)
    out: dict[str, dict[str, list[str]]] = {}
    for e in conn.execute(
        f"SELECT post_id, kind, observed_value FROM x_post_entities WHERE post_id IN ({placeholders}) ORDER BY kind, observed_value",
        post_ids,
    ).fetchall():
        out.setdefault(e["post_id"], {}).setdefault(e["kind"], []).append(e["observed_value"])
    return out


def _row_post(row: sqlite3.Row, conn: sqlite3.Connection, preloaded_entities: dict[str, list[str]] | None = None) -> dict:
    if preloaded_entities is not None:
        entities = preloaded_entities
    else:
        entities = {}
        for e in conn.execute("SELECT kind, observed_value FROM x_post_entities WHERE post_id = ? ORDER BY kind, observed_value", (row["id"],)).fetchall():
            entities.setdefault(e["kind"], []).append(e["observed_value"])
    raw_metadata = _loads(row["raw_metadata"], {})
    media = _loads(row["media"], [])
    if not media:
        media = _media_from_raw_metadata(raw_metadata)
    else:
        media = _dedupe_media_items(media)
    urls = _loads(row["urls"], [])
    shown = presentation(row["text"], urls, entities, bool(media))
    quoted_raw = raw_metadata.get("quoted_tweet") if isinstance(raw_metadata.get("quoted_tweet"), dict) else None
    quoted_post = None
    if quoted_raw:
        q_author = quoted_raw.get("author") if isinstance(quoted_raw.get("author"), dict) else {}
        q_user = str(quoted_raw.get("author_username") or q_author.get("userName") or q_author.get("username") or "").lstrip("@")
        q_text = str(quoted_raw.get("text") or "")
        q_id = str(quoted_raw.get("id") or row["quoted_post_id"] or "")
        if q_user or q_text or q_id:
            quoted_post = {"id": q_id, "author_username": q_user, "text": q_text[:1000]}
    conversation_id = str(raw_metadata.get("conversation_id") or raw_metadata.get("conversationId") or "")
    return {
        **shown,
        "local_image": _local_image_url(f"post-{row['source_post_id']}"),
        "local_avatar": _local_image_url(f"avatar-{row['author_username'].lower()}"),
        "id": row["id"],
        "source": row["source"],
        "source_post_id": row["source_post_id"],
        "account_id": row["account_id"],
        "author_username": row["author_username"],
        "author_display_name": row["author_display_name"] or row["author_username"],
        "author_avatar": row["author_avatar"],
        "published_at": row["published_at"],
        "collected_at": row["collected_at"],
        "text": row["text"],
        "urls": urls,
        "hashtags": _loads(row["hashtags"], []),
        "mentions": _loads(row["mentions"], []),
        "media": media,
        "post_url": row["post_url"],
        "is_reply": bool(row["is_reply"]),
        "is_repost": bool(row["is_repost"] or shown["repost_of"]),
        "is_quote": bool(row["is_quote"]),
        "reply_to": str(row["reply_to"] or ""),
        "quoted_post_id": str(row["quoted_post_id"] or ""),
        "quoted_post": quoted_post,
        "conversation_id": conversation_id,
        "metrics": raw_metadata.get("metrics") if isinstance(raw_metadata.get("metrics"), dict) else {},
        "categories": _loads(row["categories"], []),
        "entities": entities,
    }


def _media_dedup_key(url: Any) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urlparse(raw)
    except Exception:
        return raw
    host = parsed.netloc.lower()
    path = parsed.path or ""
    if host == "pbs.twimg.com" and (path.startswith("/media/") or path.startswith("/card_img/")):
        return f"{host}{path}"
    return urlunparse((
        parsed.scheme.lower(),
        host,
        path.rstrip("/") if path != "/" else path,
        "",
        parsed.query,
        "",
    )) or raw


def _media_dimensions(item: dict) -> tuple[int, int]:
    width = item.get("width") if isinstance(item, dict) else 0
    height = item.get("height") if isinstance(item, dict) else 0
    return (
        int(width or 0) if str(width or "").isdigit() else 0,
        int(height or 0) if str(height or "").isdigit() else 0,
    )


def _dedupe_media_items(media: Any) -> list[dict]:
    if not isinstance(media, list):
        return []
    out: list[dict] = []
    seen: dict[str, int] = {}
    for item in media:
        if not isinstance(item, dict):
            continue
        preview = str(item.get("preview") or item.get("url") or "").strip()
        url = str(item.get("url") or preview or "").strip()
        if preview.startswith(("https://t.co/", "http://t.co/")):
            preview = ""
        if url.startswith(("https://t.co/", "http://t.co/")) and preview:
            url = preview
        if not preview and not url:
            continue
        width, height = _media_dimensions(item)
        normalized = {
            "type": item.get("type") or "photo",
            "url": url,
            "preview": preview,
            "width": width,
            "height": height,
        }
        key = _media_dedup_key(preview or url)
        if key in seen:
            existing = out[seen[key]]
            existing_area = int(existing.get("width") or 0) * int(existing.get("height") or 0)
            new_area = width * height
            if new_area > existing_area:
                out[seen[key]] = normalized
            continue
        seen[key] = len(out)
        out.append(normalized)
    return out[:12]


def _media_from_raw_metadata(raw_metadata: dict) -> list[dict]:
    if not isinstance(raw_metadata, dict):
        return []
    media = raw_metadata.get("media")
    if isinstance(media, list) and media:
        return _dedupe_media_items(media)
    provider = raw_metadata.get("raw_provider_data") if isinstance(raw_metadata.get("raw_provider_data"), dict) else {}
    out: list[dict] = []
    seen: dict[str, int] = {}

    def add(url: str, media_type: str = "photo", width: Any = 0, height: Any = 0) -> None:
        if not url:
            return
        key = _media_dedup_key(url)
        item = {
            "type": media_type,
            "url": str(url),
            "preview": str(url),
            "width": int(width or 0) if str(width or "").isdigit() else 0,
            "height": int(height or 0) if str(height or "").isdigit() else 0,
        }
        if key in seen:
            existing = out[seen[key]]
            existing_area = int(existing.get("width") or 0) * int(existing.get("height") or 0)
            new_area = item["width"] * item["height"]
            if new_area > existing_area:
                out[seen[key]] = item
            return
        seen[key] = len(out)
        out.append(item)

    for item in provider.get("media") or []:
        if not isinstance(item, dict):
            continue
        add(
            item.get("media_url_https") or item.get("mediaUrlHttps") or item.get("url") or item.get("preview_image_url") or item.get("previewImageUrl") or "",
            item.get("type") or item.get("mediaType") or "",
            item.get("width"),
            item.get("height"),
        )
    card = provider.get("card") if isinstance(provider.get("card"), dict) else {}
    for binding in card.get("binding_values") or []:
        value = binding.get("value") if isinstance(binding, dict) else {}
        image = value.get("image_value") if isinstance(value, dict) else {}
        if isinstance(image, dict):
            add(image.get("url") or "", "photo", image.get("width"), image.get("height"))
    return out[:12]


def _stats(conn: sqlite3.Connection, start: str, end: str) -> dict:
    total_accounts = conn.execute("SELECT COUNT(*) AS c FROM x_accounts").fetchone()["c"]
    active_accounts = conn.execute("SELECT COUNT(*) AS c FROM x_accounts WHERE enabled = 1").fetchone()["c"]
    total_posts = conn.execute("SELECT COUNT(*) AS c FROM x_posts").fetchone()["c"]
    posts_range = conn.execute("SELECT COUNT(*) AS c FROM x_posts WHERE published_at >= ? AND published_at < ?", (start, end)).fetchone()["c"]
    today_start = datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0).isoformat().replace("+00:00", "Z")
    posts_today = conn.execute("SELECT COUNT(*) AS c FROM x_posts WHERE published_at >= ?", (today_start,)).fetchone()["c"]
    def count_kind(kind: str) -> int:
        return conn.execute(
            "SELECT COUNT(DISTINCT value) AS c FROM x_post_entities WHERE kind = ? AND post_id IN (SELECT id FROM x_posts WHERE published_at >= ? AND published_at < ?)",
            (kind, start, end),
        ).fetchone()["c"]
    kinds = {name: count_kind(kind) for name, kind in (("urls", "url"), ("domains", "domain"), ("ips", "ip"), ("hashes", "hash"), ("cves", "cve"))}
    return {
        "monitored_accounts": total_accounts,
        "active_accounts": active_accounts,
        "posts_today": posts_today,
        "total_posts": total_posts,
        "range_posts": posts_range,
        **kinds,
        "indicators": sum(kinds[name] for name in ("domains", "ips", "hashes", "cves")),
    }


def _category_counts(conn: sqlite3.Connection, where_sql: str, args: list[Any]) -> list[dict]:
    rows = conn.execute(f"SELECT categories FROM x_posts WHERE {where_sql}", args).fetchall()
    counts: dict[str, int] = {"all": len(rows)}
    for row in rows:
        for cat in _loads(row["categories"], []):
            counts[cat] = counts.get(cat, 0) + 1
    order = ["all", "threat-intel", "malware", "vulnerabilities", "infrastructure", "campaigns", "ransomware", "news", "promotional"]
    return [{"id": key, "label": _category_label(key), "count": int(counts.get(key, 0))} for key in order]


def _category_label(key: str) -> str:
    return {
        "all": "All Posts",
        "threat-intel": "Threat Intel",
        "malware": "Malware",
        "vulnerabilities": "Vulnerabilities",
        "infrastructure": "Infrastructure",
        "campaigns": "Campaigns",
        "ransomware": "Ransomware",
        "news": "Other",
        "promotional": "Promotional",
    }.get(key, key.title())


def _recent(at: str) -> bool:
    """An older outcome says nothing about the provider or the accounts today."""
    checked = _parse_time(at)
    return bool(checked) and datetime.now(timezone.utc) - datetime.fromisoformat(checked.replace("Z", "+00:00")) < timedelta(hours=STALE_HOURS)


def _collection_status(conn: sqlite3.Connection, accounts: list[dict]) -> dict:
    """What the collector really did. Whether a key is configured is known only to the browser."""
    active = [a for a in accounts if a["enabled"]]
    successes = [a["last_successful_check_at"] for a in accounts if a["last_successful_check_at"]]
    problems = [a for a in active if a["collection_status"] in {"provider_error", "unavailable", "private", "timeout"}]
    providers = {}
    for provider, label in PROVIDER_LABELS.items():
        state = _load_state(conn, f"provider:{provider}")
        if not state and provider == DEFAULT_PROVIDER and successes:
            state = {"state": "ok", "message": "", "at": max(successes)}
        kind = state.get("state") or "untested"
        providers[provider] = {"label": label, "state": kind, "checked_at": state.get("at", ""), "current": _recent(state.get("at", "")),
                               "message": PROVIDER_ADVICE.get(kind, "").format(label=label)}
    last_success = max(successes, default="")
    running = collection_run()
    return {
        "activity": "running" if running else "never" if not last_success else "recent" if _recent(last_success) else "historical",
        "newest_post_at": conn.execute("SELECT MAX(published_at) FROM x_posts").fetchone()[0] or "",
        "labels_outdated": labels_outdated(conn),
        "providers": providers,
        "default_provider": normalize_provider(os.environ.get("MANTIS_X_PROVIDER")) or DEFAULT_PROVIDER,
        "accounts": {"active": len(active), "paused": len(accounts) - len(active), "due": len(_due_accounts(conn)),
                     "checked": sum(1 for a in active if a["last_successful_check_at"]),
                     "never_checked": sum(1 for a in active if not a["last_successful_check_at"]), "failing": len(problems)},
        "last_success_at": last_success,
        "last_attempt_at": max([a["last_checked_at"] for a in accounts] + [p["checked_at"] for p in providers.values()], default=""),
        "last_run": _load_state(conn, "last_run"),
        "running": running,
        "problems": [{"username": a["username"], "status": a["collection_status"], "error": a["collection_error"], "checked_at": a["last_checked_at"]} for a in problems[:20]],
    }
