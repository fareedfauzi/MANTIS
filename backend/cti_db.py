"""CTI Articles: local SQLite repository (data/cti_articles.db).



Tables: sources (feed registry), articles, article_indicators,

articles_fts (FTS5 full-text index, synced manually on write).

One connection per call (WAL mode); no file-per-article storage.

"""

import hashlib

import logging

import os

import re

import shutil

import sqlite3

import threading

import time

import urllib.parse

from typing import Dict, List, Tuple



import cti_config as cfg
import cti_quality as quality



logger = logging.getLogger("mantis.cti.db")

_INIT_DB_LOCK = threading.RLock()

_INITIALIZED_DB_PATHS: set[str] = set()

_CORRUPT_DB_MARKERS = (

    "database disk image is malformed",

    "file is not a database",


    "malformed database schema",

)



TRACKING_PARAMS = {

    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",

    "utm_id", "fbclid", "gclid", "msclkid", "mc_cid", "mc_eid",

    "igshid", "_hsenc", "_hsmi", "vero_conv", "vero_id",

}



SCHEMA = """

CREATE TABLE IF NOT EXISTS sources (

    id TEXT PRIMARY KEY,

    name TEXT NOT NULL DEFAULT '',

    domain TEXT NOT NULL DEFAULT '',

    feed_url TEXT NOT NULL DEFAULT '',

    feed_type TEXT NOT NULL DEFAULT '',

    enabled INTEGER NOT NULL DEFAULT 1,

    discovery TEXT NOT NULL DEFAULT '',

    upstream TEXT NOT NULL DEFAULT '',

    last_attempt TEXT DEFAULT '',

    last_success TEXT DEFAULT '',

    last_new_article TEXT DEFAULT '',

    article_count INTEGER NOT NULL DEFAULT 0,

    last_error TEXT DEFAULT '',
    custom_name INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS articles (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    source_id TEXT NOT NULL DEFAULT '',

    title TEXT NOT NULL DEFAULT '',

    url TEXT NOT NULL DEFAULT '',

    canonical_url TEXT NOT NULL DEFAULT '',

    url_norm TEXT NOT NULL DEFAULT '',

    author TEXT NOT NULL DEFAULT '',

    published_at TEXT DEFAULT '',

    modified_at TEXT DEFAULT '',

    fetched_at TEXT NOT NULL DEFAULT '',

    content_text TEXT NOT NULL DEFAULT '',

    content_html TEXT NOT NULL DEFAULT '',

    excerpt TEXT NOT NULL DEFAULT '',

    content_hash TEXT NOT NULL DEFAULT '',

    image_url TEXT NOT NULL DEFAULT '',
    image_checked TEXT NOT NULL DEFAULT '',
    relevance TEXT NOT NULL DEFAULT '',
    publisher TEXT NOT NULL DEFAULT '',
    duplicate_of INTEGER NOT NULL DEFAULT 0
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_articles_url_norm ON articles(url_norm);

CREATE INDEX IF NOT EXISTS idx_articles_source ON articles(source_id);

CREATE INDEX IF NOT EXISTS idx_articles_published ON articles(published_at);

CREATE TABLE IF NOT EXISTS article_indicators (

    id INTEGER PRIMARY KEY AUTOINCREMENT,

    article_id INTEGER NOT NULL,

    type TEXT NOT NULL DEFAULT '',

    value TEXT NOT NULL DEFAULT '',

    observed_value TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT '',

    UNIQUE(article_id, type, value)

);

CREATE INDEX IF NOT EXISTS idx_indicators_value ON article_indicators(type, value);

CREATE INDEX IF NOT EXISTS idx_indicators_article ON article_indicators(article_id);

CREATE VIRTUAL TABLE IF NOT EXISTS articles_fts USING fts5(

    article_id UNINDEXED, title, content_text, author, source_name,

    tokenize='porter unicode61 remove_diacritics 2');

CREATE TABLE IF NOT EXISTS malpedia_families (

    uuid TEXT PRIMARY KEY,

    name TEXT NOT NULL,

    common_name TEXT NOT NULL,

    description TEXT NOT NULL DEFAULT '',

    alt_names TEXT NOT NULL DEFAULT '',

    attribution TEXT NOT NULL DEFAULT '',

    urls TEXT NOT NULL DEFAULT '',

    updated TEXT NOT NULL DEFAULT ''

);

CREATE TABLE IF NOT EXISTS malpedia_actors (

    uuid TEXT PRIMARY KEY,

    name TEXT NOT NULL,

    country TEXT NOT NULL DEFAULT '',

    description TEXT NOT NULL DEFAULT '',

    refs TEXT NOT NULL DEFAULT ''

);

CREATE TABLE IF NOT EXISTS cti_categories (

    name TEXT PRIMARY KEY

);

CREATE TABLE IF NOT EXISTS article_bookmarks (

    owner_id TEXT NOT NULL,

    article_id INTEGER NOT NULL,

    saved_at TEXT NOT NULL DEFAULT '',

    PRIMARY KEY (owner_id, article_id)

);

CREATE INDEX IF NOT EXISTS idx_bookmarks_owner ON article_bookmarks(owner_id, saved_at);

"""





def connect(path: str = "") -> sqlite3.Connection:

    db_path = path or init_db()  # a page can be the first to open the database after an update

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





def is_corruption_error(exc: Exception) -> bool:

    """True for SQLite errors that mean the local CTI cache must be rebuilt."""

    text = str(exc).lower()

    return isinstance(exc, sqlite3.DatabaseError) and any(m in text for m in _CORRUPT_DB_MARKERS)





def _sidecar_paths(db_path: str) -> list[str]:

    return [db_path + suffix for suffix in ("-wal", "-shm", "-journal")]





def _archive_path(path: str, timestamp: str) -> str:

    directory = os.path.dirname(os.path.abspath(path))

    base = os.path.basename(path)

    return os.path.join(directory, f"{base}.malformed-{timestamp}.bak")





def _quarantine_file(path: str, timestamp: str) -> str:

    """Move a malformed SQLite file aside, keeping a copy if move is blocked."""

    if not os.path.exists(path):

        return ""

    archive = _archive_path(path, timestamp)

    try:

        os.replace(path, archive)

        return archive

    except OSError:

        shutil.copy2(path, archive)

        return archive





def _recover_rows(conn: sqlite3.Connection, damaged: str) -> dict:
    """Copies every row that is still readable from the damaged database into the new one."""
    import cti_intel_extract
    import intel_reports
    recovered = {}
    cti_intel_extract.ensure_tables(conn)
    intel_reports.ensure_tables(conn)
    try:
        old = sqlite3.connect(damaged, timeout=30)
    except sqlite3.Error:
        return recovered
    try:
        # Analyst decisions live in tables that other modules create. They cannot be collected again.
        for table in (*expected_columns(), *cti_intel_extract.RECOVERABLE_TABLES):
            try:
                wanted = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
                columns = [row[1] for row in old.execute(f"PRAGMA table_info({table})") if row[1] in wanted]
                if not columns:
                    continue
                insert = f"INSERT OR IGNORE INTO {table} ({','.join(columns)}) VALUES ({','.join('?' * len(columns))})"
                count = 0
                try:
                    for row in old.execute(f"SELECT {','.join(columns)} FROM {table}"):
                        conn.execute(insert, row)
                        count += 1
                finally:
                    recovered[table] = count
            except sqlite3.DatabaseError as exc:
                logger.warning("Only part of %s could be recovered: %s", table, exc)
        # A number of a deleted article must not go to a new one: decisions about the old article still name it.
        try:
            last = old.execute("SELECT seq FROM sqlite_sequence WHERE name = 'articles'").fetchone()
            if last:
                conn.execute("DELETE FROM sqlite_sequence WHERE name = 'articles'")
                conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES ('articles', MAX(?, (SELECT COALESCE(MAX(id), 0) FROM articles)))", (last[0],))
        except sqlite3.DatabaseError as exc:
            logger.warning("The last article number could not be recovered: %s", exc)
        conn.execute("INSERT INTO articles_fts (article_id, title, content_text, author, source_name) "
                     "SELECT a.id, a.title, a.content_text, a.author, COALESCE(s.name, '') FROM articles a LEFT JOIN sources s ON s.id = a.source_id")
    finally:
        old.close()
    return recovered


def rebuild_database(path: str = "", reason: str = "") -> dict:

    """Quarantine the malformed CTI cache and recreate an empty healthy DB."""

    db_path = os.path.abspath(path or cfg.CTI_DB_PATH)

    os.makedirs(os.path.dirname(db_path), exist_ok=True)

    timestamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())

    archived = []



    with _INIT_DB_LOCK:

        _INITIALIZED_DB_PATHS.discard(db_path)

        for candidate in [db_path] + _sidecar_paths(db_path):

            archived_path = _quarantine_file(candidate, timestamp)

            if archived_path:

                archived.append(archived_path)



        if os.path.exists(db_path):

            raise sqlite3.DatabaseError(

                f"CTI database is still locked after backup; archived copy at {archived[0] if archived else 'n/a'}"

            )



        conn = connect(db_path)

        try:

            conn.executescript(SCHEMA)

            try:

                conn.execute("ALTER TABLE articles ADD COLUMN image_url TEXT NOT NULL DEFAULT ''")

            except sqlite3.OperationalError:

                pass

            recovered = _recover_rows(conn, archived[0]) if archived else {}

            conn.commit()

            _INITIALIZED_DB_PATHS.add(db_path)

        finally:

            conn.close()



    logger.warning("Rebuilt CTI article database after corruption (%s). Backups: %s",

                   reason or "unknown reason", ", ".join(archived) or "none")

    return {"rebuilt": True, "path": db_path, "backups": archived, "reason": reason, "recovered": recovered}





def ensure_healthy(path: str = "", repair: bool = False) -> dict:

    """Run a quick SQLite integrity check, optionally rebuilding on failure."""

    db_path = os.path.abspath(path or cfg.CTI_DB_PATH)

    if not os.path.exists(db_path):

        init_db(db_path)

        return {"ok": True, "path": db_path, "created": True}

    try:

        conn = sqlite3.connect(db_path, timeout=30)

        try:

            row = conn.execute("PRAGMA quick_check").fetchone()

            result = row[0] if row else ""

        finally:

            conn.close()

    except sqlite3.DatabaseError as e:

        if repair and is_corruption_error(e):

            return rebuild_database(db_path, reason=str(e))

        raise

    if result == "ok":

        return {"ok": True, "path": db_path}

    if repair:

        return rebuild_database(db_path, reason=f"quick_check: {result}")

    raise sqlite3.DatabaseError(f"CTI database quick_check failed: {result}")





_BUSY_RETRIES = 5





def _is_busy_error(e: Exception) -> bool:

    return isinstance(e, sqlite3.OperationalError) and "locked" in str(e).lower()





def with_busy_retry(fn, *args, **kwargs):

    """Retry idempotent writes when another process holds the DB briefly."""

    delay = 0.5

    for attempt in range(_BUSY_RETRIES):

        try:

            return fn(*args, **kwargs)

        except Exception as e:

            if not _is_busy_error(e) or attempt == _BUSY_RETRIES - 1:

                raise

            logger.info("CTI database busy, retrying (%d/%d)", attempt + 1, _BUSY_RETRIES)

            time.sleep(delay)

            delay *= 2





_CREATE_TABLE_RE = re.compile(
    r"CREATE TABLE IF NOT EXISTS\s+(\w+)\s*\((.*?)\n\);", re.S)
_COLUMN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s+(.+)$")
_CONSTRAINT_PREFIXES = ("UNIQUE", "PRIMARY", "FOREIGN", "CHECK", "CONSTRAINT")


def expected_columns() -> Dict[str, List[Tuple[str, str]]]:
    """({table: [(name, declaration), ...]}) derived from SCHEMA itself.

    Deriving this from SCHEMA rather than keeping a second hand-written list
    means a column added to SCHEMA is automatically added to older databases.
    """
    tables: Dict[str, List[Tuple[str, str]]] = {}
    for table, body in _CREATE_TABLE_RE.findall(SCHEMA):
        columns: List[Tuple[str, str]] = []
        for raw in body.split("\n"):
            line = raw.strip().rstrip(",").strip()
            if not line or line.upper().startswith(_CONSTRAINT_PREFIXES):
                continue
            match = _COLUMN_RE.match(line)
            if match:
                columns.append((match.group(1), match.group(2).strip()))
        if columns:
            tables[table] = columns
    return tables


def ensure_columns(conn) -> List[str]:
    """Additive migration: add columns SCHEMA declares but a database lacks.

    CREATE TABLE IF NOT EXISTS silently leaves an existing, older table alone,
    so a column later added to SCHEMA never reached databases created before
    it. That is how `SELECT ... a.image_url` started failing with
    "no such column: a.image_url" on every install old enough to predate it.
    Only ADD COLUMN is used: no data is rewritten and nothing is dropped, so it
    is safe to run on every startup.
    """
    added: List[str] = []
    for table, columns in expected_columns().items():
        try:
            present = {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}
        except sqlite3.Error as e:
            logger.warning("CTI schema check could not read %s: %s", table, e)
            continue
        if not present:
            continue  # table does not exist yet; executescript(SCHEMA) creates it
        for name, declaration in columns:
            if name in present:
                continue
            try:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {declaration}")
                added.append(f"{table}.{name}")
            except sqlite3.Error as e:
                # e.g. NOT NULL without a default: log, never fail the startup.
                logger.warning("CTI schema could not add %s.%s: %s", table, name, e)
    if added:
        logger.info("CTI schema migrated: added %s", ", ".join(added))
    return added


def init_db(path: str = "") -> str:

    db_path = os.path.abspath(path or cfg.CTI_DB_PATH)

    if db_path in _INITIALIZED_DB_PATHS and os.path.exists(db_path):

        return db_path



    with _INIT_DB_LOCK:

        if db_path in _INITIALIZED_DB_PATHS and os.path.exists(db_path):

            return db_path



        if os.path.exists(db_path):

            try:

                conn = sqlite3.connect(db_path, timeout=30)

                try:

                    row = conn.execute("PRAGMA quick_check").fetchone()

                    result = row[0] if row else ""

                finally:

                    conn.close()

                if result != "ok":

                    raise sqlite3.DatabaseError(f"CTI database quick_check failed: {result}")

            except sqlite3.DatabaseError as e:

                if is_corruption_error(e) or "quick_check failed" in str(e):

                    return rebuild_database(db_path, reason=str(e))["path"]

                raise



        conn = connect(db_path)

        try:

            ensure_columns(conn)

            conn.executescript(SCHEMA)

            conn.commit()

            _INITIALIZED_DB_PATHS.add(db_path)

        finally:

            conn.close()

    return db_path





def now_iso() -> str:

    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())





def normalize_url(url: str) -> str:

    """Canonical URL for dedup: lower scheme/host, drop tracking params + fragment."""

    url = (url or "").strip()

    if not url:

        return ""

    try:

        parts = urllib.parse.urlsplit(url)

    except ValueError:

        return url.lower()

    if parts.scheme not in ("http", "https"):

        return url.lower()

    host = (parts.hostname or "").lower()

    if not host:

        return url.lower()

    netloc = host

    if parts.port and parts.port not in (80, 443):

        netloc = f"{host}:{parts.port}"

    try:

        pairs = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)

    except ValueError:

        pairs = []

    kept = [(k, v) for k, v in pairs if k.lower() not in TRACKING_PARAMS]

    query = urllib.parse.urlencode(kept)

    path = parts.path or "/"

    return urllib.parse.urlunsplit((parts.scheme.lower(), netloc, path, query, ""))





def content_hash(text: str) -> str:

    norm = " ".join((text or "").split())

    return hashlib.sha256(norm.encode("utf-8", errors="ignore")).hexdigest()





def source_id_for(feed_url: str, domain: str) -> str:

    base = (feed_url or "").strip() or (domain or "").strip().lower()

    return hashlib.sha1(base.encode("utf-8", errors="ignore")).hexdigest()[:16]





def is_media_feed(source: dict) -> bool:

    """Podcast/video feeds never yield articles: skip before any fetching.



    The upstream category travels in the registry `upstream` column

    ("Category | description ...").

    """

    if not isinstance(source, dict):

        return False

    url = (source.get("feed_url") or "").lower()

    if "youtube.com" in url or "youtu.be" in url or url.endswith((".mp3", ".mp4", ".m4a")):

        return True

    cat = ((source.get("upstream") or "").split("|")[0] or "").strip().lower()

    return ("podcast" in cat) or ("youtube" in cat) or (cat == "video")





# --------------------------------------------------------------------------

# Sources (feed registry)

# --------------------------------------------------------------------------

def upsert_source(feed: dict, conn: sqlite3.Connection = None,

                  keep_name: bool = False) -> str:

    return with_busy_retry(_upsert_source, feed, conn, keep_name)





def _upsert_source(feed: dict, conn: sqlite3.Connection = None,

                   keep_name: bool = False) -> str:

    feed_url = (feed.get("feed_url") or "").strip()

    domain = (feed.get("domain") or "").strip().lower()

    sid = source_id_for(feed_url, domain)

    name = (feed.get("title") or "").strip() or domain or feed_url

    upstream = (feed.get("category") or "").strip()

    if feed.get("description"):

        upstream = (upstream + " | " + feed["description"].strip())[:500] if upstream else feed["description"].strip()[:500]

    own = conn is None

    if own:

        conn = connect()

    try:

        row = conn.execute("SELECT id, enabled FROM sources WHERE id = ?", (sid,)).fetchone()

        if row is None:

            enabled = 0 if feed.get("discovery") == "not-found" else 1

            reason = ""

            if feed.get("discovery") == "not-found":

                reason = "No catalog match and no discoverable feed"

            conn.execute(

                "INSERT INTO sources (id, name, domain, feed_url, feed_type, enabled,"

                " discovery, upstream, last_error) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",

                (sid, name, domain, feed_url, (feed.get("feed_type") or "").strip(),

                 enabled, (feed.get("discovery") or "").strip(), upstream, reason))

        else:

            # Refresh metadata, never clobber operator enabled/disabled state, category or feed address.

            # keep_name skips the title so poll-set real feed titles survive

            # registry rebuilds that only carry placeholder names.

            if keep_name:

                conn.execute(

                    "UPDATE sources SET domain = ?, feed_type = ?,"

                    " discovery = ?, upstream = CASE WHEN COALESCE(upstream, '') = '' THEN ? ELSE upstream END WHERE id = ?",

                    (domain, (feed.get("feed_type") or "").strip(),

                     (feed.get("discovery") or "").strip(), upstream, sid))

            else:

                conn.execute(

                    "UPDATE sources SET name = CASE WHEN custom_name THEN name ELSE ? END, domain = ?, feed_type = ?,"

                    " discovery = ?, upstream = CASE WHEN COALESCE(upstream, '') = '' THEN ? ELSE upstream END WHERE id = ?",

                    (name, domain, (feed.get("feed_type") or "").strip(),

                     (feed.get("discovery") or "").strip(), upstream, sid))

            if feed_url:

                conn.execute("UPDATE sources SET feed_url = ? WHERE id = ? AND feed_url = ''", (feed_url, sid))

        if own:

            conn.commit()

        return sid

    finally:

        if own:

            conn.close()





def get_sources(enabled_only: bool = False, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        q = "SELECT * FROM sources"

        if enabled_only:

            q += " WHERE enabled = 1"

        q += " ORDER BY name"

        return [dict(r) for r in conn.execute(q).fetchall()]

    finally:

        if own:

            conn.close()





def dedupe_empty_sources() -> int:

    """Delete 0-article enabled sources whose feed URL duplicates another of

    the same domain modulo case/trailing slash (e.g. /feed vs /feed/).



    Only rows with no articles are ever removed; disabled and not-found rows

    are left alone. Returns the deleted count.

    """

    conn = connect()

    try:

        rows = [dict(r) for r in conn.execute("SELECT * FROM sources").fetchall()]

        groups: dict = {}

        for r in rows:

            url = (r.get("feed_url") or "").strip().lower().rstrip("/")

            if not url or not r.get("enabled"):

                continue

            groups.setdefault((r.get("domain", ""), url), []).append(r)

        deleted = 0

        for _key, group in groups.items():

            if len(group) < 2:

                continue

            empty = []

            for r in group:

                n = conn.execute("SELECT COUNT(*) FROM articles WHERE source_id = ?",

                                 (r["id"],)).fetchone()[0]

                if n == 0:

                    empty.append(r)

            if len(empty) < 2:

                continue

            # Keep the row that already synced, else the first; delete rest.

            empty.sort(key=lambda r: (not r.get("last_success"), r.get("name", "")))

            for r in empty[1:]:

                conn.execute("DELETE FROM sources WHERE id = ?", (r["id"],))

                deleted += 1

        conn.commit()

        return deleted

    finally:

        conn.close()





def set_source_enabled(source_id: str, enabled: bool) -> bool:

    return with_busy_retry(_set_source_enabled, source_id, enabled)





def _set_source_enabled(source_id: str, enabled: bool) -> bool:

    conn = connect()

    try:

        cur = conn.execute("UPDATE sources SET enabled = ? WHERE id = ?",

                           (1 if enabled else 0, source_id))

        conn.commit()

        return cur.rowcount > 0

    finally:

        conn.close()





def _validate_feed_url(url: str) -> str:

    """Normalized http(s) feed URL or '' when unusable."""

    url = (url or "").strip()

    if len(url) > 500:

        return ""

    if not url.lower().startswith(("http://", "https://")):

        return ""

    try:

        host = urllib.parse.urlsplit(url).hostname or ""

    except ValueError:

        return ""

    return url if host else ""





def set_source_feed(source_id: str, feed_url: str) -> bool:

    """Replace a source's feed URL in place (articles stay linked).



    Clears the previous error so the new URL is retried on next sync.

    Returns False for unknown ids or unusable URLs.

    """

    feed_url = _validate_feed_url(feed_url)

    if not feed_url or not (source_id or "").strip():

        return False

    return with_busy_retry(_set_source_feed, source_id.strip(), feed_url)





def _set_source_feed(source_id: str, feed_url: str) -> bool:

    conn = connect()

    try:

        cur = conn.execute(

            "UPDATE sources SET feed_url = ?, feed_type = '', last_error = ''"

            " WHERE id = ?", (feed_url, source_id))

        conn.commit()

        return cur.rowcount > 0

    finally:

        conn.close()





def update_source_name(source_id: str, name: str, conn: sqlite3.Connection = None) -> bool:

    """Replace an auto-derived source name with the real feed title."""

    name = (name or "").strip()[:200]

    if not name or not source_id:

        return False

    own = conn is None

    if own:

        conn = connect()

    try:

        cur = conn.execute("UPDATE sources SET name = ? WHERE id = ? AND name != ? AND custom_name = 0",

                           (name, source_id, name))

        if own:

            conn.commit()

        return cur.rowcount > 0

    finally:

        if own:

            conn.close()





def touch_source(source_id: str, success: bool, error: str = "",

                 new_article: bool = False, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        ts = now_iso()

        if success:

            conn.execute(

                "UPDATE sources SET last_attempt = ?, last_success = ?, last_error = ?"

                + (", last_new_article = ?" if new_article else "") + " WHERE id = ?",

                ((ts, ts, (error or "")[:500]) + ((ts,) if new_article else ()) + (source_id,)))

        else:

            conn.execute("UPDATE sources SET last_attempt = ?, last_error = ? WHERE id = ?",

                         (ts, (error or "")[:500], source_id))

        count = conn.execute("SELECT COUNT(*) FROM articles WHERE source_id = ?",

                             (source_id,)).fetchone()[0]

        conn.execute("UPDATE sources SET article_count = ? WHERE id = ?", (count, source_id))

        if own:

            conn.commit()

    finally:

        if own:

            conn.close()





# --------------------------------------------------------------------------

# Category & Source Management

# --------------------------------------------------------------------------

def get_categories(conn: sqlite3.Connection = None) -> list[str]:

    """Retrieve all unique category names across sources and custom categories."""

    own = conn is None

    if own:

        conn = connect()

    try:

        cats = set()

        rows = conn.execute("SELECT name FROM cti_categories").fetchall()

        for r in rows:

            if r["name"].strip():

                cats.add(r["name"].strip())

        rows = conn.execute("SELECT upstream FROM sources WHERE upstream != ''").fetchall()

        for r in rows:

            u = r["upstream"].strip()

            if u:

                c = u.split("|", 1)[0].strip()

                if c:

                    cats.add(c)

        return sorted(list(cats), key=lambda x: x.lower())

    finally:

        if own:

            conn.close()





def add_category(name: str) -> bool:

    name = (name or "").strip()

    if not name:

        return False

    return with_busy_retry(_add_category, name)





def _add_category(name: str) -> bool:

    conn = connect()

    try:

        conn.execute("INSERT OR IGNORE INTO cti_categories (name) VALUES (?)", (name,))

        conn.commit()

        return True

    finally:

        conn.close()





def rename_category(old_name: str, new_name: str) -> int:

    old_name = (old_name or "").strip()

    new_name = (new_name or "").strip()

    if not old_name or not new_name or old_name.lower() == new_name.lower():

        return 0

    return with_busy_retry(_rename_category, old_name, new_name)





def _rename_category(old_name: str, new_name: str) -> int:

    conn = connect()

    try:

        conn.execute("UPDATE cti_categories SET name = ? WHERE LOWER(name) = LOWER(?)", (new_name, old_name))

        rows = conn.execute("SELECT id, upstream FROM sources").fetchall()

        updated_count = 0

        for r in rows:

            sid = r["id"]

            upstream = r["upstream"] or ""

            parts = upstream.split("|", 1)

            cat = parts[0].strip()

            if cat.lower() == old_name.lower():

                desc = parts[1].strip() if len(parts) > 1 else ""

                new_upstream = f"{new_name} | {desc}" if desc else new_name

                conn.execute("UPDATE sources SET upstream = ? WHERE id = ?", (new_upstream, sid))

                updated_count += 1

        conn.commit()

        return updated_count

    finally:

        conn.close()





def delete_category(name: str) -> int:

    name = (name or "").strip()

    if not name:

        return 0

    return with_busy_retry(_delete_category, name)





def _delete_category(name: str) -> int:

    conn = connect()

    try:

        conn.execute("DELETE FROM cti_categories WHERE LOWER(name) = LOWER(?)", (name,))

        rows = conn.execute("SELECT id, upstream FROM sources").fetchall()

        updated_count = 0

        for r in rows:

            sid = r["id"]

            upstream = r["upstream"] or ""

            parts = upstream.split("|", 1)

            cat = parts[0].strip()

            if cat.lower() == name.lower():

                desc = parts[1].strip() if len(parts) > 1 else ""

                new_upstream = f"Other | {desc}" if desc else "Other"

                conn.execute("UPDATE sources SET upstream = ? WHERE id = ?", (new_upstream, sid))

                updated_count += 1

        conn.commit()

        return updated_count

    finally:

        conn.close()





def delete_source(source_id: str) -> bool:

    source_id = (source_id or "").strip()

    if not source_id:

        return False

    return with_busy_retry(_delete_source, source_id)





def _delete_source(source_id: str) -> bool:

    conn = connect()

    try:

        articles = conn.execute("SELECT id FROM articles WHERE source_id = ?", (source_id,)).fetchall()

        import cti_intel_extract

        # Claims that outlived their pruned article go with the source as well.

        cti_intel_extract.articles_removed(conn, [a["id"] for a in articles] + cti_intel_extract.retained_articles(conn, source_id))

        for a in articles:

            aid = a["id"]

            conn.execute("DELETE FROM article_indicators WHERE article_id = ?", (aid,))

            conn.execute("DELETE FROM articles_fts WHERE article_id = ?", (aid,))

        conn.execute("DELETE FROM articles WHERE source_id = ?", (source_id,))

        cur = conn.execute("DELETE FROM sources WHERE id = ?", (source_id,))

        conn.commit()

        return cur.rowcount > 0

    finally:

        conn.close()





def edit_source_details(source_id: str, name: str = None, category: str = None, feed_url: str = None) -> bool:

    source_id = (source_id or "").strip()

    if not source_id:

        return False

    return with_busy_retry(_edit_source_details, source_id, name, category, feed_url)





def _edit_source_details(source_id: str, name: str = None, category: str = None, feed_url: str = None) -> bool:

    conn = connect()

    try:

        row = conn.execute("SELECT * FROM sources WHERE id = ?", (source_id,)).fetchone()

        if not row:

            return False



        updates = []

        params = []



        if name is not None and name.strip():

            if name.strip()[:200] != row["name"]:
                updates.append("custom_name = 1")  # feed titles no longer replace it
            updates.append("name = ?")

            params.append(name.strip()[:200])



        if feed_url is not None and feed_url.strip():

            valid_url = _validate_feed_url(feed_url)

            if valid_url:

                updates.append("feed_url = ?")

                params.append(valid_url)

                updates.append("last_error = ''")



        if category is not None:

            cat_clean = category.strip()

            upstream = row["upstream"] or ""

            parts = upstream.split("|", 1)

            desc = parts[1].strip() if len(parts) > 1 else ""

            new_upstream = f"{cat_clean} | {desc}" if desc else cat_clean

            updates.append("upstream = ?")

            params.append(new_upstream)

            if cat_clean:

                conn.execute("INSERT OR IGNORE INTO cti_categories (name) VALUES (?)", (cat_clean,))



        if not updates:

            return True



        sql = f"UPDATE sources SET {', '.join(updates)} WHERE id = ?"

        params.append(source_id)

        conn.execute(sql, params)

        conn.commit()

        return True

    finally:

        conn.close()





# --------------------------------------------------------------------------

# Articles

# --------------------------------------------------------------------------

def find_article_by_url_norm(url_norm: str, conn: sqlite3.Connection = None):

    if not url_norm:

        return None

    own = conn is None

    if own:

        conn = connect()

    try:

        row = conn.execute("SELECT * FROM articles WHERE url_norm = ?",

                           (url_norm,)).fetchone()

        return dict(row) if row else None

    finally:

        if own:

            conn.close()





def find_articles_by_hash(content_hash: str, conn: sqlite3.Connection = None):

    """All article ids with identical normalized content (cross-URL dupes)."""

    if not content_hash:

        return []

    own = conn is None

    if own:

        conn = connect()

    try:

        return [r[0] for r in conn.execute(

            "SELECT id FROM articles WHERE content_hash = ? ORDER BY id",

            (content_hash,)).fetchall()]

    finally:

        if own:

            conn.close()





def delete_article(article_id: int, conn: sqlite3.Connection = None) -> bool:

    """Remove an article, its indicators + FTS rows and every stored quote of it."""

    own = conn is None

    if own:

        conn = connect()

    try:

        import cti_intel_extract

        cti_intel_extract.articles_removed(conn, [article_id])

        conn.execute("DELETE FROM article_indicators WHERE article_id = ?",

                     (article_id,))

        conn.execute("DELETE FROM articles_fts WHERE article_id = ?",

                     (article_id,))

        cur = conn.execute("DELETE FROM articles WHERE id = ?", (article_id,))

        if own:

            conn.commit()

        return cur.rowcount > 0

    finally:

        if own:

            conn.close()





def prune_old_articles(days: int = 90, conn: sqlite3.Connection = None) -> int:

    """Hard-delete articles (and indicators) older than N days."""

    own = conn is None

    if own:

        conn = connect()

    try:

        cutoff_time = time.time() - (days * 86400)

        cutoff_iso = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(cutoff_time))

        rows = conn.execute("SELECT id FROM articles WHERE COALESCE(NULLIF(published_at, ''), fetched_at) < ?", (cutoff_iso,)).fetchall()

        deleted = 0

        import cti_intel_extract

        cti_intel_extract.articles_removed(conn, [r[0] for r in rows], pruned=True)

        for r in rows:

            aid = r[0]

            conn.execute("DELETE FROM article_indicators WHERE article_id = ?", (aid,))

            conn.execute("DELETE FROM articles_fts WHERE article_id = ?", (aid,))

            conn.execute("DELETE FROM articles WHERE id = ?", (aid,))

            deleted += 1

        if own:

            conn.commit()

        return deleted

    finally:

        if own:

            conn.close()





def dedupe_articles() -> dict:

    """Delete newer copies of byte-identical articles (same content hash,

    different URLs — e.g. feed aliases or cross-posts). Keeps the earliest

    record in each group. Returns {groups, deleted}."""

    conn = connect()

    stats = {"groups": 0, "deleted": 0}

    try:

        dupes = conn.execute(

            "SELECT content_hash FROM articles WHERE content_hash != ''"

            " GROUP BY content_hash HAVING COUNT(*) > 1").fetchall()

        for (h,) in dupes:

            ids = [r[0] for r in conn.execute(

                "SELECT id FROM articles WHERE content_hash = ? ORDER BY id",

                (h,)).fetchall()]

            if len(ids) < 2:

                continue

            stats["groups"] += 1

            import cti_intel_extract

            cti_intel_extract.articles_removed(conn, ids[1:])

            for aid in ids[1:]:

                conn.execute("DELETE FROM article_indicators WHERE article_id = ?",

                             (aid,))

                conn.execute("DELETE FROM articles_fts WHERE article_id = ?",

                             (aid,))

                conn.execute("DELETE FROM articles WHERE id = ?", (aid,))

                stats["deleted"] += 1

        conn.commit()

        return stats

    finally:

        conn.close()





def get_article(article_id: int, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        row = conn.execute("SELECT a.*, s.name AS source_name, s.domain AS source_domain, s.custom_name FROM articles a LEFT JOIN sources s ON s.id = a.source_id WHERE a.id = ?", (article_id,)).fetchone()

        return dict(row) if row else None

    finally:

        if own:

            conn.close()





def _fts_sync(conn: sqlite3.Connection, article_id: int, title: str,

              content_text: str, author: str, source_name: str):

    conn.execute("DELETE FROM articles_fts WHERE article_id = ?", (article_id,))

    conn.execute(

        "INSERT INTO articles_fts (article_id, title, content_text, author, source_name)"

        " VALUES (?, ?, ?, ?, ?)",

        (article_id, title or "", content_text or "", author or "", source_name or ""))





def source_name(conn: sqlite3.Connection, source_id: str) -> str:

    row = conn.execute("SELECT name FROM sources WHERE id = ?", (source_id,)).fetchone()

    return row["name"] if row else ""





def insert_article(article: dict, conn: sqlite3.Connection = None) -> int:

    own = conn is None

    if own:

        conn = connect()

    try:

        cur = conn.execute(

            "INSERT INTO articles (source_id, title, url, canonical_url, url_norm,"

            " author, published_at, modified_at, fetched_at, content_text,"

            " content_html, excerpt, content_hash, image_url, relevance, publisher)"
            " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",

            (article.get("source_id", ""), article.get("title", ""),

             article.get("url", ""), article.get("canonical_url", ""),

             article.get("url_norm", ""), article.get("author", ""),

             article.get("published_at", ""), article.get("modified_at", ""),

             article.get("fetched_at", "") or now_iso(),

             article.get("content_text", ""), article.get("content_html", ""),

             article.get("excerpt", ""), article.get("content_hash", ""),
             article.get("image_url", ""), article.get("relevance", ""), article.get("publisher", "")))
        aid = cur.lastrowid

        _fts_sync(conn, aid, article.get("title", ""), article.get("content_text", ""),

                  article.get("author", ""), source_name(conn, article.get("source_id", "")))

        if own:

            conn.commit()

        return aid

    finally:

        if own:

            conn.close()





def update_article_content(article_id: int, article: dict,

                           conn: sqlite3.Connection = None) -> bool:

    """Refresh stored content (changed hash): no new record is created."""

    own = conn is None

    if own:

        conn = connect()

    try:

        cur = conn.execute(

            "UPDATE articles SET title = ?, author = ?, published_at = ?,"

            " modified_at = ?, fetched_at = ?, content_text = ?, content_html = ?,"

            " excerpt = ?, content_hash = ?, relevance = ?, publisher = ?, image_url = COALESCE(NULLIF(?, ''), image_url)"
            " WHERE id = ?",

            (article.get("title", ""), article.get("author", ""),

             article.get("published_at", ""), article.get("modified_at", ""),

             article.get("fetched_at", "") or now_iso(),

             article.get("content_text", ""), article.get("content_html", ""),

             article.get("excerpt", ""), article.get("content_hash", ""),
             article.get("relevance", ""), article.get("publisher", ""), article.get("image_url", ""),

             article_id))

        if cur.rowcount:

            row = conn.execute("SELECT source_id FROM articles WHERE id = ?",

                               (article_id,)).fetchone()

            _fts_sync(conn, article_id, article.get("title", ""),

                      article.get("content_text", ""), article.get("author", ""),

                      source_name(conn, row["source_id"] if row else ""))

        if own:

            conn.commit()

        return bool(cur.rowcount)

    finally:

        if own:

            conn.close()





def replace_indicators(article_id: int, indicators, conn: sqlite3.Connection = None):

    """indicators: [(type, value, observed)]. Canonical (type, value) dedupes."""

    own = conn is None

    if own:

        conn = connect()

    try:

        conn.execute("DELETE FROM article_indicators WHERE article_id = ?", (article_id,))

        for itype, value, observed, *role in indicators or []:

            if not itype or not value:

                continue

            conn.execute(

                "INSERT OR IGNORE INTO article_indicators"

                " (article_id, type, value, observed_value, role) VALUES (?, ?, ?, ?, ?)",
                (article_id, itype, value, observed or value, role[0] if role else ""))

        if own:

            conn.commit()

    finally:

        if own:

            conn.close()





def article_indicators(article_id: int, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        return [dict(r) for r in conn.execute(

            "SELECT type, value, observed_value, role FROM article_indicators"

            " WHERE article_id = ? ORDER BY type, value", (article_id,)).fetchall()]

    finally:

        if own:

            conn.close()





def set_bookmark(owner_id: str, article_id: int, saved: bool = True, conn: sqlite3.Connection = None) -> bool:
    owner = str(owner_id or "workstation").strip() or "workstation"
    own = conn is None
    if own:
        init_db()
        conn = connect()
    try:
        if saved:
            if not conn.execute("SELECT 1 FROM articles WHERE id = ?", (int(article_id),)).fetchone():
                return False
            conn.execute(
                "INSERT OR REPLACE INTO article_bookmarks (owner_id, article_id, saved_at) VALUES (?, ?, ?)",
                (owner, int(article_id), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
            )
        else:
            conn.execute(
                "DELETE FROM article_bookmarks WHERE owner_id = ? AND article_id = ?",
                (owner, int(article_id)),
            )
        conn.commit()
        return True
    finally:
        if own:
            conn.close()


def bookmarked_ids(owner_id: str, article_ids: list[int] = None, conn: sqlite3.Connection = None) -> set[int]:
    owner = str(owner_id or "workstation").strip() or "workstation"
    own = conn is None
    if own:
        init_db()
        conn = connect()
    try:
        if article_ids is not None:
            ids = [int(i) for i in article_ids if i is not None]
            if not ids:
                return set()
            placeholders = ", ".join("?" for _ in ids)
            rows = conn.execute(
                f"SELECT article_id FROM article_bookmarks WHERE owner_id = ? AND article_id IN ({placeholders})",
                [owner, *ids],
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT article_id FROM article_bookmarks WHERE owner_id = ?",
                (owner,),
            ).fetchall()
        return {int(r[0]) for r in rows}
    finally:
        if own:
            conn.close()


def recent_articles(source_id: str = "", since_iso: str = "", limit: int = 50,

                    offset: int = 0, conn: sqlite3.Connection = None,

                    source_categories: list[str] = None, exclude_domain: str = "",
                    exclude_source_ids: list[str] = None,
                    source_ids: list[str] = None, include_other: bool = True,
                    has_iocs: bool = False, has_cves: bool = False,
                    has_attack: bool = False, saved_only: bool = False,
                    owner_id: str = ""):
    own = conn is None

    if own:

        conn = connect()

    try:

        clauses = ["LOWER(a.title) NOT LIKE '%[virtual event]%'", "LOWER(a.excerpt) NOT LIKE '%[virtual event]%'"]

        params: list = []

        if source_id:

            if "." in source_id and not any(c in source_id for c in " \t/"):

                clauses.append("(a.source_id = ? OR LOWER(s.domain) = ?)")

                params.extend([source_id, source_id.lower()])

            else:

                clauses.append("a.source_id = ?")

                params.append(source_id)

        if exclude_domain:

            clauses.append("LOWER(COALESCE(s.domain, '')) NOT LIKE ?")

            params.append(f"%{exclude_domain.strip().lower()}%")

        if exclude_source_ids:

            ids = [x for x in exclude_source_ids if x]
            if ids:
                clauses.append("a.source_id NOT IN (" + ", ".join("?" for _ in ids) + ")")
                params.extend(ids)

        if source_ids:
            clauses.append("a.source_id IN (" + ", ".join("?" for _ in source_ids) + ")")
            params.extend(source_ids)
        clauses.append("a.duplicate_of = 0")
        if not include_other:
            clauses.append("a.relevance != 'other'")
        if has_iocs:
            clauses.append(
                "EXISTS (SELECT 1 FROM article_indicators i WHERE i.article_id = a.id"
                " AND COALESCE(i.role, '') != 'reference'"
                " AND i.type NOT IN ('cve', 'attack', 'asn'))"
            )
        if has_cves:
            clauses.append("EXISTS (SELECT 1 FROM article_indicators i WHERE i.article_id = a.id AND i.type = 'cve')")
        if has_attack:
            clauses.append("EXISTS (SELECT 1 FROM article_indicators i WHERE i.article_id = a.id AND i.type = 'attack')")
        if saved_only:
            clauses.append("EXISTS (SELECT 1 FROM article_bookmarks b WHERE b.article_id = a.id AND b.owner_id = ?)")
            params.append(str(owner_id or "workstation").strip() or "workstation")
        if since_iso:

            clauses.append("COALESCE(NULLIF(a.published_at, ''), a.fetched_at) >= ?")

            params.append(since_iso)

        if source_categories:

            placeholders = ", ".join("?" for _ in source_categories)

            clauses.append(

                "TRIM(CASE WHEN instr(s.upstream, '|') > 0"

                " THEN substr(s.upstream, 1, instr(s.upstream, '|') - 1)"

                " ELSE s.upstream END) IN (" + placeholders + ")"

            )

            params.extend(source_categories)

        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""

        rows = conn.execute(

            # Explicit projection: a.* dragged the full article body (content_text /
            # content_html) of every row into memory, and every caller of this feed
            # only ever renders a summary. Bodies are fetched by get_article().
            f"SELECT a.id, a.source_id, a.title, a.url, a.canonical_url, a.url_norm,"
            " a.author, a.published_at, a.modified_at, a.fetched_at, a.excerpt,"
            " a.content_hash, a.image_url, a.image_checked, a.relevance, a.publisher, a.duplicate_of,"
            " s.name AS source_name, s.domain AS source_domain, s.custom_name,"

            " TRIM(CASE WHEN instr(s.upstream, '|') > 0"

            " THEN substr(s.upstream, 1, instr(s.upstream, '|') - 1)"

            " ELSE s.upstream END) AS source_category,"

            " (SELECT COUNT(*) FROM article_indicators i WHERE i.article_id = a.id)"

            " AS indicator_count FROM articles a"

            " LEFT JOIN sources s ON s.id = a.source_id"

            f" {where} ORDER BY COALESCE(NULLIF(a.published_at, ''), a.fetched_at) DESC"

            " LIMIT ? OFFSET ?", (*params, max(1, limit), max(0, offset))).fetchall()

        total = conn.execute(

            "SELECT COUNT(*) FROM articles a"

            " LEFT JOIN sources s ON s.id = a.source_id"

            f" {where}", params).fetchone()[0]

        return [dict(r) for r in rows], total

    finally:

        if own:

            conn.close()





def fts_search(text: str, limit: int = 50, conn: sqlite3.Connection = None):

    """FTS5 match over title/content/author/source; returns [(id, bm25)]."""

    text = (text or "").strip()

    if not text:

        return []

    own = conn is None

    if own:

        conn = connect()

    try:

        # Quote as phrase for multi-word input; fall back to tokens on error.

        query = f'"{text}"' if " " in text else text

        try:

            rows = conn.execute(

                "SELECT article_id, bm25(articles_fts) AS r FROM articles_fts"

                " WHERE articles_fts MATCH ? ORDER BY r LIMIT ?",

                (query, max(1, limit))).fetchall()

        except sqlite3.Error:

            toks = " OR ".join(f'"{t}"' for t in text.split()[:8])

            rows = conn.execute(

                "SELECT article_id, bm25(articles_fts) AS r FROM articles_fts"

                " WHERE articles_fts MATCH ? ORDER BY r LIMIT ?",

                (toks, max(1, limit))).fetchall()

        return [(r["article_id"], r["r"]) for r in rows]

    finally:

        if own:

            conn.close()





# Articles without their text, for lists. The text of 200 articles is several megabytes.
ARTICLE_LIST_FIELDS = ("a.id, a.source_id, a.title, a.url, a.canonical_url, a.url_norm, a.author, a.published_at, a.modified_at, a.fetched_at, a.excerpt, a.image_url, a.image_checked,"
                       " a.relevance, a.publisher, a.duplicate_of, s.name AS source_name, s.domain AS source_domain, s.custom_name, s.upstream AS source_upstream")
_NEWEST = " ORDER BY COALESCE(NULLIF(a.published_at, ''), a.fetched_at) DESC"


def indicator_spellings(ind_type: str, value: str) -> list:
    """CVE, ATT&CK and AS numbers are stored in capitals, URLs as written, and everything else in lower case."""
    value = (value or "").strip()
    return list(dict.fromkeys([value.upper()] if ind_type in ("cve", "attack", "asn") else [value, value.lower()] if ind_type == "url" else [value.lower()]))


def indicator_articles(ind_type: str, value: str, limit: int = 50, conn: sqlite3.Connection = None):
    """Newest articles mentioning an exact canonical indicator value."""
    values = indicator_spellings(ind_type, value)
    if not values[0] or not ind_type:
        return [], 0
    own = conn is None
    if own:
        conn = connect()
    try:
        where = f" WHERE i.type = ? AND i.value IN ({','.join('?' * len(values))}) AND LOWER(a.title) NOT LIKE '%[virtual event]%'"
        rows = conn.execute(f"SELECT {ARTICLE_LIST_FIELDS}, i.role AS indicator_role, i.observed_value FROM article_indicators i JOIN articles a ON a.id = i.article_id"
                            f" LEFT JOIN sources s ON s.id = a.source_id{where} GROUP BY a.id{_NEWEST} LIMIT ?", (ind_type, *values, max(1, limit))).fetchall()
        total = len(rows) if len(rows) < max(1, limit) else conn.execute(f"SELECT COUNT(DISTINCT i.article_id) FROM article_indicators i JOIN articles a ON a.id = i.article_id{where}", (ind_type, *values)).fetchone()[0]
        return [dict(r) for r in rows], total
    finally:
        if own:
            conn.close()


def articles_by_id(ids, conn: sqlite3.Connection) -> dict:
    """Articles for a list, with one query for 500 of them."""
    ids, found = list(ids), {}
    for at in range(0, len(ids), 500):
        part = ids[at:at + 500]
        found.update({r["id"]: dict(r) for r in conn.execute(f"SELECT {ARTICLE_LIST_FIELDS} FROM articles a LEFT JOIN sources s ON s.id = a.source_id WHERE a.id IN ({','.join('?' * len(part))})", part)})
    return found


def indicators_of(ids, conn: sqlite3.Connection) -> dict:
    ids, found = list(ids), {}
    for at in range(0, len(ids), 500):
        part = ids[at:at + 500]
        for r in conn.execute(f"SELECT article_id, type, value, observed_value, role FROM article_indicators WHERE article_id IN ({','.join('?' * len(part))}) ORDER BY type, value", part):
            found.setdefault(r["article_id"], []).append(dict(r))
    return found


def collection_state(conn: sqlite3.Connection) -> dict:
    row = conn.execute("SELECT COUNT(*) AS n, MAX(fetched_at) AS fetched FROM articles").fetchone()
    return {"articles": row["n"], "fetched_at": row["fetched"] or ""}


# --------------------------------------------------------------------------

# Malpedia Taxonomy

# --------------------------------------------------------------------------

def upsert_malpedia_family(family: dict, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        conn.execute(

            "INSERT INTO malpedia_families (uuid, name, common_name, description, alt_names, attribution, urls, updated)"

            " VALUES (?, ?, ?, ?, ?, ?, ?, ?) "

            "ON CONFLICT(uuid) DO UPDATE SET "

            "name=excluded.name, common_name=excluded.common_name, description=excluded.description, "

            "alt_names=excluded.alt_names, attribution=excluded.attribution, urls=excluded.urls, updated=excluded.updated",

            (family.get("uuid"), family.get("name", ""), family.get("common_name", ""),

             family.get("description", ""), ",".join(family.get("alt_names", [])),

             ",".join(family.get("attribution", [])), ",".join(family.get("urls", [])),

             family.get("updated", ""))

        )

        if own:

            conn.commit()

    finally:

        if own:

            conn.close()



def upsert_malpedia_actor(actor: dict, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        conn.execute(

            "INSERT INTO malpedia_actors (uuid, name, country, description, refs)"

            " VALUES (?, ?, ?, ?, ?) "

            "ON CONFLICT(uuid) DO UPDATE SET "

            "name=excluded.name, country=excluded.country, description=excluded.description, refs=excluded.refs",

            (actor.get("uuid"), actor.get("value", ""), actor.get("meta", {}).get("country", ""),

             actor.get("description", ""), ",".join(actor.get("meta", {}).get("refs", [])))

        )

        if own:

            conn.commit()

    finally:

        if own:

            conn.close()



def find_malpedia_family(name_or_alias: str, conn: sqlite3.Connection = None):

    if not name_or_alias:

        return None

    own = conn is None

    if own:

        conn = connect()

    try:

        # Check exact name or common name

        row = conn.execute(

            "SELECT * FROM malpedia_families WHERE name = ? COLLATE NOCASE OR common_name = ? COLLATE NOCASE",

            (name_or_alias, name_or_alias)

        ).fetchone()

        if row:

            return dict(row)

        # Check alt_names

        rows = conn.execute("SELECT * FROM malpedia_families").fetchall()

        for r in rows:

            alt_names = [a.strip().lower() for a in r["alt_names"].split(",") if a.strip()]

            if name_or_alias.lower() in alt_names:

                return dict(r)

        return None

    finally:

        if own:

            conn.close()



def find_malpedia_actor(name: str, conn: sqlite3.Connection = None):

    if not name:

        return None

    own = conn is None

    if own:

        conn = connect()

    try:

        row = conn.execute(

            "SELECT * FROM malpedia_actors WHERE name = ? COLLATE NOCASE",

            (name,)

        ).fetchone()

        if row:

            return dict(row)

        return None

    finally:

        if own:

            conn.close()





_MALPEDIA_CACHE = None



def _load_malpedia_cache(conn: sqlite3.Connection):

    global _MALPEDIA_CACHE

    if _MALPEDIA_CACHE is not None:

        return _MALPEDIA_CACHE

    cache = {"actors": [], "families": []}

    

    # Load families

    for row in conn.execute("SELECT uuid, name, common_name, alt_names, description FROM malpedia_families").fetchall():

        r = dict(row)

        aliases = [r["name"], r["common_name"]] + [a.strip() for a in r["alt_names"].split(",") if a.strip()]

        # filter out short/common aliases to avoid FPs

        aliases = list(set([a for a in aliases if len(a) > 3]))

        cache["families"].append({

            "uuid": r["uuid"],

            "name": r["name"],

            "common_name": r["common_name"],

            "description": r["description"],

            "aliases": aliases

        })

        

    # Load actors

    for row in conn.execute("SELECT uuid, name, description FROM malpedia_actors").fetchall():

        r = dict(row)

        # malpedia_actors doesn't have an explicit aliases array in our DB, but we can use name

        aliases = [r["name"]]

        aliases = list(set([a for a in aliases if len(a) > 2]))

        cache["actors"].append({

            "uuid": r["uuid"],

            "name": r["name"],

            "description": r["description"],

            "aliases": aliases

        })

        

    _MALPEDIA_CACHE = cache

    return cache



def scan_malpedia_entities(text: str, conn: sqlite3.Connection = None):

    own = conn is None

    if own:

        conn = connect()

    try:

        cache = _load_malpedia_cache(conn)

        found_actors = []

        found_families = []

        text_lower = " " + text.lower() + " "

        

        for fam in cache["families"]:

            for alias in fam["aliases"]:

                if f" {alias.lower()} " in text_lower:

                    found_families.append(fam)

                    break # just need to match once

                    

        for actor in cache["actors"]:

            for alias in actor["aliases"]:

                if f" {alias.lower()} " in text_lower:

                    found_actors.append(actor)

                    break

                    

        return found_actors, found_families

    finally:

        if own:

            conn.close()





def mark_duplicate(article_id: int, conn: sqlite3.Connection) -> None:
    """Links copies of one story to the copy that is shown. Every copy stays stored."""
    row = conn.execute("SELECT title, COALESCE(NULLIF(published_at, ''), fetched_at) AS day FROM articles WHERE id = ?", (article_id,)).fetchone()
    key = quality.title_key(row["title"]) if row else ""
    if not key:
        return
    rows = [dict(r) for r in conn.execute(
        "SELECT a.id, a.title, s.domain FROM articles a LEFT JOIN sources s ON s.id = a.source_id"
        " WHERE LOWER(a.title) = LOWER(?) AND ABS(julianday(COALESCE(NULLIF(a.published_at, ''), a.fetched_at)) - julianday(?)) <= 7",
        (row["title"], row["day"]))]
    if len(rows) < 2:
        return
    original = quality.pick_original(rows)["id"]
    conn.executemany("UPDATE articles SET duplicate_of = ? WHERE id = ?", [(0 if r["id"] == original else original, r["id"]) for r in rows])


def daily_counts_by_source(days: int = 30, conn: sqlite3.Connection = None) -> Dict:
    """Article counts per source per day, keyed on published_at.

    Articles without a parseable YYYY-MM-DD published date are returned as
    `undated` rather than being placed on the ingest day.
    """
    days = max(1, min(int(days or 30), 365))
    own = conn is None
    if own:
        conn = connect()
    try:
        since = time.strftime("%Y-%m-%d", time.gmtime(time.time() - days * 86400))
        dated = "published_at GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]*'"
        rows = conn.execute(
            f"SELECT source_id, SUBSTR(published_at, 1, 10) AS day, COUNT(*) AS n "
            f"FROM articles WHERE {dated} AND SUBSTR(published_at, 1, 10) >= ? "
            "GROUP BY source_id, day ORDER BY day",
            (since,),
        ).fetchall()
        undated = conn.execute(f"SELECT COUNT(*) FROM articles WHERE NOT ({dated})").fetchone()[0]
        import cti_quality
        names = {str(s.get("id", "")): (cti_quality.source_label(s) or s.get("id", "")) for s in get_sources(conn=conn)}
        return {
            "days": days,
            "since": since,
            "rows": [{"source_id": r[0], "source": names.get(r[0], r[0]), "day": r[1], "count": r[2]} for r in rows],
            "undated": undated,
        }
    finally:
        if own:
            conn.close()
