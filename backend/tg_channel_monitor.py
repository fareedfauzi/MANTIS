"""Telegram Channel Monitoring & Threat Intelligence utilities.

Features:
- On-demand Telethon MTProto history sync for accessible channels and groups.
- Multi-category channel monitoring: threat_actor_public, hacktivism, ransomware_leaks,
  stealer_logs, malware_distribution, cti_research.
- Ephemeral File Extraction: downloads attached archives (.zip, .rar, .7z, .txt), parses
  in temporary scope, and IMMEDIATELY deletes original archive and temp files (0MB disk leak).
- Target alerts: flags messages that mention a watched domain, email domain or keyword.

Credential exposure is handled by Stealer Intelligence (credential_stealer.py), which has its own Telegram sources.
"""
import json
import logging
import os
import re
import shutil
import sqlite3
import tempfile
import threading
import time
import zipfile
from typing import List, Dict, Any, Optional

logger = logging.getLogger("mantis.tg.monitor")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
TG_DB_PATH = os.path.join(DATA_DIR, "telegram_intel.db")
TEMP_DOWNLOAD_DIR = os.path.join(DATA_DIR, "temp_tg_downloads")
CHANNEL_CATEGORIES = {
    "threat_actor_public", "hacktivism", "ransomware_leaks",
    "stealer_logs", "malware_distribution", "cti_research",
}
TARGET_TYPES = {"domain", "email_domain", "keyword"}

# ---------------------------------------------------------------------------
# Strict Regex Extraction Patterns
# ---------------------------------------------------------------------------
BOT_TOKEN_RE = re.compile(r"\b(\d{6,12}):([A-Za-z0-9_-]{35})\b")
URL_RE = re.compile(r"https?://[^\s/$.?#].[^\s]*", re.IGNORECASE)
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
CRYPTO_BTC_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b|\bbc1[qz257edm4k08424d382sc24628v6884x009e8f][a-zA-Z0-9]{25,39}\b")
CRYPTO_ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")


SCHEMA_ADDITIONS = """
CREATE TABLE IF NOT EXISTS tg_monitored_channels (
    id TEXT PRIMARY KEY,
    telegram_id INTEGER UNIQUE,
    username TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT 'threat_actor_public',
    access_hash INTEGER DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    auto_download_files INTEGER DEFAULT 1,
    file_max_mb INTEGER DEFAULT 50,
    total_messages INTEGER DEFAULT 0,
    last_message_id INTEGER DEFAULT 0,
    last_fetched_at TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tg_channel_messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id TEXT NOT NULL,
    message_id INTEGER NOT NULL,
    timestamp TEXT NOT NULL,
    sender TEXT DEFAULT '',
    text TEXT DEFAULT '',
    has_media INTEGER DEFAULT 0,
    media_type TEXT DEFAULT '',
    file_name TEXT DEFAULT '',
    file_size INTEGER DEFAULT 0,
    extracted_iocs TEXT DEFAULT '[]',
    raw TEXT DEFAULT '{}',
    UNIQUE(channel_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_tg_chan_msg_chan ON tg_channel_messages(channel_id);
CREATE INDEX IF NOT EXISTS idx_tg_chan_msg_time ON tg_channel_messages(timestamp);

-- No longer written. Kept so that existing records stay available.
CREATE TABLE IF NOT EXISTS tg_stealer_exposures (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id INTEGER NOT NULL,
    channel_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    url TEXT DEFAULT '',
    username TEXT DEFAULT '',
    password_masked TEXT DEFAULT '',
    password_hash TEXT DEFAULT '',
    ip_address TEXT DEFAULT '',
    stealer_family TEXT DEFAULT 'unknown',
    matched_asset TEXT DEFAULT '',
    observed_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_tg_exp_domain ON tg_stealer_exposures(domain);
CREATE INDEX IF NOT EXISTS idx_tg_exp_family ON tg_stealer_exposures(stealer_family);

CREATE TABLE IF NOT EXISTS tg_target_assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    target_type TEXT NOT NULL DEFAULT 'domain',
    value TEXT NOT NULL UNIQUE,
    description TEXT DEFAULT '',
    alert_enabled INTEGER DEFAULT 1,
    created_at TEXT NOT NULL
);
"""

def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())

def connect_db() -> sqlite3.Connection:
    os.makedirs(DATA_DIR, exist_ok=True)
    conn = sqlite3.connect(TG_DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=120000")
    except sqlite3.Error:
        pass
    return conn

def _ensure_column(conn: sqlite3.Connection, table: str, column: str, col_def: str) -> None:
    cols = {r[1] for r in conn.execute(f"PRAGMA table_info({table})").fetchall()}
    if column not in cols:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {col_def}")


def init_monitor_db():
    conn = connect_db()
    try:
        conn.executescript(SCHEMA_ADDITIONS)
        _ensure_column(conn, "tg_monitored_channels", "sync_status", "TEXT NOT NULL DEFAULT 'never'")
        _ensure_column(conn, "tg_monitored_channels", "last_error", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "tg_monitored_channels", "last_attempt_at", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "tg_channel_messages", "forwarded_from", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "tg_channel_messages", "forward_date", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "tg_channel_messages", "edited_at", "TEXT NOT NULL DEFAULT ''")
        _ensure_column(conn, "tg_channel_messages", "collected_at", "TEXT NOT NULL DEFAULT ''")
        conn.commit()
    finally:
        conn.close()


def record_channel_sync_result(channel_id: str, sync_status: str, last_error: str = "", attempt_at: str = "") -> None:
    """Record sync status and sanitized error for a monitored channel without removing stored messages."""
    from social_redaction import redact_text
    init_monitor_db()
    allowed = {"never", "ok", "empty", "error", "rate_limited", "disabled", "incomplete"}
    status_val = sync_status if sync_status in allowed else "error"
    err_clean = redact_text(last_error or "").replace("\n", " ").strip()[:300]
    ts = attempt_at or now_iso()
    conn = connect_db()
    try:
        conn.execute(
            "UPDATE tg_monitored_channels SET sync_status = ?, last_error = ?, last_attempt_at = ? WHERE id = ?",
            (status_val, err_clean, ts, channel_id),
        )
        conn.commit()
    finally:
        conn.close()

# ---------------------------------------------------------------------------
# Modular Multi-Format Parser Engine
# ---------------------------------------------------------------------------
def extract_iocs_from_text(text: str) -> Dict[str, List[str]]:
    text = text or ""
    iocs = {
        "bot_tokens": list(set(BOT_TOKEN_RE.findall(text))),
        "urls": list(set(URL_RE.findall(text)))[:20],
        "domains": list(set(DOMAIN_RE.findall(text)))[:20],
        "emails": list(set(EMAIL_RE.findall(text)))[:20],
        "ipv4": list(set(IPV4_RE.findall(text)))[:20],
        "cves": list(set(CVE_RE.findall(text))),
        "crypto_btc": list(set(CRYPTO_BTC_RE.findall(text))),
        "crypto_eth": list(set(CRYPTO_ETH_RE.findall(text)))
    }
    # Flatten bot tokens if tuple
    tokens = []
    for t in iocs["bot_tokens"]:
        if isinstance(t, tuple):
            tokens.append(f"{t[0]}:{t[1]}")
        else:
            tokens.append(str(t))
    iocs["bot_tokens"] = list(set(tokens))
    return iocs

def extract_domain(url_or_domain: str) -> str:
    url_or_domain = (url_or_domain or "").strip()
    if not url_or_domain:
        return ""
    if url_or_domain.startswith(("http://", "https://")):
        try:
            from urllib.parse import urlparse
            return (urlparse(url_or_domain).netloc or "").split(":")[0].lower()
        except Exception:
            pass
    m = DOMAIN_RE.search(url_or_domain)
    return m.group(0).lower() if m else ""

def get_target_assets(conn=None) -> List[Dict[str, Any]]:
    own = conn is None
    if own:
        conn = connect_db()
    try:
        rows = conn.execute("SELECT * FROM tg_target_assets WHERE alert_enabled = 1").fetchall()
        return [dict(r) for r in rows]
    finally:
        if own:
            conn.close()

def match_targets(text: str, targets: List[Dict[str, Any]]) -> List[str]:
    """Watched values that a text mentions. A domain also matches its subdomains, but not longer names that contain it."""
    low = (text or "").lower()
    found = []
    for target in targets:
        value = str(target.get("value") or "").lower().strip()
        if not value or value not in low:
            continue
        before = {"domain": r"(?<![\w-])", "email_domain": r"(?<=[\w+-])"}.get(target.get("target_type"), "")
        after = r"(?![\w-])(?!\.[a-z0-9])" if before else ""
        if re.search(before + re.escape(value) + after, low):
            found.append(value)
    return found


def _message_targets(row: Any, targets: List[Dict[str, Any]]) -> List[str]:
    return match_targets(f"{row['text'] or ''}\n{row['file_name'] or ''}\n{row['extracted_iocs'] or ''}", targets)

# ---------------------------------------------------------------------------
# Strict Ephemeral Archive & File Ingestion Pipeline
# ---------------------------------------------------------------------------
def process_and_cleanup_archive(file_path: str, max_files: int = 200, max_size_mb: int = 50) -> Dict[str, List[str]]:
    """Reads the text files of a downloaded attachment, returns their indicators

    and immediately deletes both the original file and the temporary folder.
    """
    iocs = {
        "bot_tokens": [], "urls": [], "domains": [], "emails": [],
        "ipv4": [], "cves": [], "crypto_btc": [], "crypto_eth": []
    }
    extracted_temp_dir = None

    try:
        if not os.path.exists(file_path):
            return iocs

        file_size_mb = os.path.getsize(file_path) / (1024 * 1024)
        if file_size_mb > max_size_mb:
            logger.warning(f"File {file_path} size {file_size_mb:.1f}MB exceeds limit {max_size_mb}MB. Skipping.")
            return iocs

        extracted_temp_dir = tempfile.mkdtemp(prefix="tg_ext_")

        # Handle Zip archive
        if file_path.lower().endswith(".zip") and zipfile.is_zipfile(file_path):
            with zipfile.ZipFile(file_path, "r") as zf:
                count = 0
                processed_bytes = 0
                max_bytes = max_size_mb * 1024 * 1024
                for info in zf.infolist():
                    if count >= max_files:
                        break
                    # Skip non-text/large files
                    if info.file_size > 5 * 1024 * 1024:
                        continue
                    fname = info.filename.lower()
                    if fname.endswith((".txt", ".log", ".json", ".csv", ".dat")):
                        if processed_bytes + info.file_size > max_bytes:
                            break
                        try:
                            content = zf.read(info.filename).decode("utf-8", errors="ignore")
                            processed_bytes += info.file_size
                            file_iocs = extract_iocs_from_text(content)
                            merge_iocs(iocs, file_iocs)
                            count += 1
                        except Exception:
                            pass
        elif file_path.lower().endswith((".txt", ".log", ".json", ".csv")):
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    content = f.read(5 * 1024 * 1024)
                merge_iocs(iocs, extract_iocs_from_text(content))
            except Exception:
                pass

    except Exception as e:
        logger.error(f"Error processing archive {file_path}: {e}")
    finally:
        # STRICT EPHEMERAL DISK HYGIENE: Unlink original download & temp files
        try:
            if os.path.exists(file_path):
                os.unlink(file_path)
                logger.info(f"Unlinked original file: {file_path}")
        except Exception as e:
            logger.error(f"Failed to delete download file {file_path}: {e}")
        try:
            if extracted_temp_dir and os.path.exists(extracted_temp_dir):
                shutil.rmtree(extracted_temp_dir, ignore_errors=True)
        except Exception:
            pass

    return iocs

def merge_iocs(target: Dict[str, List[str]], source: Dict[str, List[str]]):
    for k, v in source.items():
        if k in target:
            target[k] = list(set(target[k] + v))[:50]

# ---------------------------------------------------------------------------
# Database CRUD Operations for Channel Monitoring
# ---------------------------------------------------------------------------
def list_monitored_channels() -> List[Dict[str, Any]]:
    init_monitor_db()
    conn = connect_db()
    try:
        rows = conn.execute("SELECT * FROM tg_monitored_channels ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def add_monitored_channel(username_or_link: str, category: str = "threat_actor_public",
                          auto_download: bool = True) -> Dict[str, Any]:
    init_monitor_db()
    clean_name = (username_or_link or "").strip()
    if not clean_name:
        return {"error": "Channel username or invite link is required"}
    category = (category or "").strip()
    if category not in CHANNEL_CATEGORIES:
        return {"error": "Unsupported channel category"}
    link_match = re.search(r"(?:https?://)?t\.me/(.+)", clean_name, re.IGNORECASE)
    if link_match:
        path = link_match.group(1).split("?", 1)[0].strip("/")
        if path.startswith("+") or path.startswith("joinchat/"):
            clean_name = f"https://t.me/{path}"
        else:
            clean_name = "@" + path.split("/", 1)[0].lstrip("@").lower()
    elif not clean_name.startswith("@"):
        clean_name = "@" + clean_name.lstrip("/").lower()
    else:
        clean_name = "@" + clean_name.lstrip("@").lower()
    if clean_name.startswith("@") and not re.fullmatch(r"@[A-Za-z0-9_]{5,32}", clean_name):
        return {"error": "Telegram channel usernames must be 5-32 letters, numbers, or underscores"}

    conn = connect_db()
    try:
        dup = conn.execute("SELECT * FROM tg_monitored_channels WHERE username = ?", (clean_name,)).fetchone()
        if dup:
            return {"error": "Channel already monitored", "channel": dict(dup)}

        import uuid
        cid = f"chan_{uuid.uuid4().hex[:12]}"
        ts = now_iso()
        conn.execute(
            "INSERT INTO tg_monitored_channels (id, username, title, category, status, auto_download_files, created_at)"
            " VALUES (?, ?, ?, ?, 'active', ?, ?)",
            (cid, clean_name, clean_name, category, 1 if auto_download else 0, ts)
        )
        conn.commit()
        row = conn.execute("SELECT * FROM tg_monitored_channels WHERE id = ?", (cid,)).fetchone()
        return {"ok": True, "channel": dict(row)}
    finally:
        conn.close()

def delete_monitored_channel(channel_id: str) -> Dict[str, Any]:
    init_monitor_db()
    conn = connect_db()
    try:
        exists = conn.execute("SELECT 1 FROM tg_monitored_channels WHERE id = ?", (channel_id,)).fetchone()
        if not exists:
            return {"error": "Monitored channel not found"}
        conn.execute("DELETE FROM tg_channel_messages WHERE channel_id = ?", (channel_id,))
        conn.execute("DELETE FROM tg_monitored_channels WHERE id = ?", (channel_id,))
        conn.commit()
        return {"ok": True}
    finally:
        conn.close()

MAX_TARGET_MATCHES = 5000


def _matching_message_ids(conn: sqlite3.Connection, targets: List[Dict[str, Any]]) -> List[int]:
    """Newest messages that mention a watched value."""
    values = [str(t["value"]).lower() for t in targets if t["value"]]
    if not values:
        return []
    rows = conn.execute(
        "SELECT m.id, m.text, m.file_name, m.extracted_iocs FROM tg_channel_messages m JOIN tg_monitored_channels c ON c.id = m.channel_id WHERE "
        + " OR ".join(["instr(lower(m.text || ' ' || m.file_name || ' ' || m.extracted_iocs), ?)"] * len(values)) + " ORDER BY m.id DESC", values)
    return [row["id"] for row in rows if _message_targets(row, targets)][:MAX_TARGET_MATCHES]


def get_live_messages(page: int = 1, page_size: int = 20, limit: Optional[int] = None, category: str = "",
                      targets_only: bool = False, since: str = "", until: str = "", q: str = "",
                      channel_id: str = "") -> Dict[str, Any]:
    from social_redaction import redact_obj, redact_text
    init_monitor_db()
    conn = connect_db()
    try:
        clauses, params = [], []
        if category:
            clauses.append("c.category = ?")
            params.append(category)
        if channel_id:
            clauses.append("m.channel_id = ?")
            params.append(channel_id)
        if since:
            clauses.append("m.timestamp >= ?")
            params.append(since)
        if until:
            clauses.append("m.timestamp <= ?")
            params.append(until)
        q_clean = (q or "").strip().lower()
        if q_clean:
            clauses.append("(instr(lower(m.text), ?) > 0 OR instr(lower(m.sender), ?) > 0 OR instr(lower(m.file_name), ?) > 0 OR instr(lower(m.extracted_iocs), ?) > 0 OR instr(lower(c.username), ?) > 0 OR instr(lower(c.title), ?) > 0)")
            params.extend([q_clean] * 6)
        targets = get_target_assets(conn=conn)
        if targets_only:
            matching = _matching_message_ids(conn, targets)
            clauses.append(f"m.id IN ({','.join('?' * len(matching))})")
            params.extend(matching)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        if limit is not None:
            page_size = max(1, min(limit, 200))
        
        page = max(1, page)
        page_size = max(1, min(page_size, 100))
        offset = (page - 1) * page_size

        count_sql = f"SELECT COUNT(*) FROM tg_channel_messages m JOIN tg_monitored_channels c ON c.id = m.channel_id {where}"
        total = conn.execute(count_sql, params).fetchone()[0]

        sql = f"""
            SELECT m.*, c.username as channel_username, c.title as channel_title, c.category as channel_category,
                   c.sync_status as channel_sync_status
            FROM tg_channel_messages m
            JOIN tg_monitored_channels c ON c.id = m.channel_id
            {where}
            ORDER BY m.id DESC LIMIT ? OFFSET ?
        """
        query_params = list(params) + [page_size, offset]
        rows = conn.execute(sql, query_params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            try:
                parsed_iocs = json.loads(d.get("extracted_iocs") or "{}")
            except Exception:
                parsed_iocs = {}
            d["extracted_iocs"] = redact_obj(parsed_iocs)
            d["text"] = redact_text(d.get("text") or "")
            d["raw"] = "{}"
            d["forwarded_from"] = str(d.get("forwarded_from") or "")
            d["forward_date"] = str(d.get("forward_date") or "")
            d["edited_at"] = str(d.get("edited_at") or "")
            d["collected_at"] = str(d.get("collected_at") or "")
            d["matched_targets"] = _message_targets(r, targets)
            out.append(d)

        pages = (total + page_size - 1) // page_size if total > 0 else 1
        return {
            "messages": out,
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total": total,
                "pages": pages
            }
        }
    finally:
        conn.close()

def add_target_asset(value: str, target_type: str = "domain", description: str = "") -> Dict[str, Any]:
    init_monitor_db()
    conn = connect_db()
    try:
        val = (value or "").strip().lower()
        target_type = (target_type or "").strip().lower()
        if not val:
            return {"error": "Target asset value is required"}
        if target_type not in TARGET_TYPES:
            return {"error": "Unsupported target asset type"}
        if target_type == "domain" and extract_domain(val) != val:
            return {"error": "Enter a valid domain such as company.com"}
        if target_type == "email_domain" and not re.fullmatch(r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", val):
            return {"error": "Enter an email domain such as @company.com"}
        conn.execute(
            "INSERT INTO tg_target_assets (target_type, value, description, created_at)"
            " VALUES (?, ?, ?, ?)",
            (target_type, val, description, now_iso())
        )
        conn.commit()
        return {"ok": True, "value": val}
    except sqlite3.IntegrityError:
        return {"error": "Target asset already exists"}
    finally:
        conn.close()

def list_target_assets() -> List[Dict[str, Any]]:
    init_monitor_db()
    conn = connect_db()
    try:
        rows = conn.execute("SELECT * FROM tg_target_assets ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()

def delete_target_asset(target_id: int) -> Dict[str, Any]:
    init_monitor_db()
    conn = connect_db()
    try:
        cursor = conn.execute("DELETE FROM tg_target_assets WHERE id = ?", (target_id,))
        if cursor.rowcount == 0:
            return {"error": "Target asset not found"}
        conn.commit()
        return {"ok": True}
    finally:
        conn.close()

def get_monitor_stats() -> Dict[str, Any]:
    init_monitor_db()
    conn = connect_db()
    try:
        chans = conn.execute("SELECT COUNT(*) FROM tg_monitored_channels").fetchone()[0]
        msgs = conn.execute("SELECT COUNT(*) FROM tg_channel_messages").fetchone()[0]
        alerts = len(_matching_message_ids(conn, get_target_assets(conn=conn)))
        targets = conn.execute("SELECT COUNT(*) FROM tg_target_assets").fetchone()[0]
        return {
            "monitored_channels": chans,
            "total_messages": msgs,
            "alert_matches": alerts,
            "target_assets": targets
        }
    finally:
        conn.close()
