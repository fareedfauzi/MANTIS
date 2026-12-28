"""
Open Directory Hunting engine for MANTIS.

Provider searches:  search index -> URL normalization -> saved as "reported", without contact to the host.
Direct check:       only for one address that an analyst names and confirms -> bounded listing metadata -> snapshot.

Nothing here downloads file bodies, executes content, scans ports or runs on a timer. The intelligence view of a
directory is in opendir_intel.py.
"""

from __future__ import annotations

import concurrent.futures as cf
import datetime as dt
import html as html_lib
import ipaddress
import functools
import json
import logging
import os
import posixpath
import re
import socket
import sqlite3
import threading
import time
import urllib.parse
import uuid
from typing import Any, Dict, List, Optional, Tuple

import requests
import urllib3
from requests.adapters import HTTPAdapter

import deployment_config
import opendir_owner_migration

DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
DB_PATH = os.environ.get("MANTIS_OPENDIR_DB") or os.path.join(DATA_DIR, "opendir_hunt.db")

logger = logging.getLogger("mantis.opendir")

USER_AGENT = "MANTIS-OpenDirHunt/1.0 (+defensive research; metadata-only)"
ALLOWED_SCHEMES = ("http", "https")
DEFAULT_PORTS = {"http": 80, "https": 443}

STATUS_DISCOVERED = "discovered"
STATUS_VERIFIED = "verified"
STATUS_REJECTED = "rejected"
STATUS_INACCESSIBLE = "inaccessible"
STATUS_ERROR = "error"

JOB_QUEUED, JOB_RUNNING, JOB_COMPLETED = "queued", "running", "completed"
JOB_FAILED, JOB_CANCELLED, JOB_INTERRUPTED = "failed", "cancelled", "interrupted"
JOB_ACTIVE = (JOB_QUEUED, JOB_RUNNING)
JOB_STAGES = ["queued", "provider_discovery", "url_normalization", "directory_verification", "file_enumeration", "database_persistence", "completed"]
MAX_ACTIVE_JOBS = 2  # for each analyst


class UnsafeTarget(ValueError):
    """Raised when a URL or resolved address is not allowed to be fetched."""


class SearchFailed(RuntimeError):
    """No selected provider answered. The text is safe to show."""


class TooManyJobs(RuntimeError):
    """The analyst already has the allowed number of active jobs."""


def is_shared_server() -> bool:
    return deployment_config.is_server_mode()


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

_MIGRATIONS: List[Tuple[int, str]] = [
    (1, """
    CREATE TABLE opendir_directories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        url TEXT NOT NULL UNIQUE,
        host TEXT NOT NULL,
        ip TEXT,
        port INTEGER NOT NULL,
        scheme TEXT NOT NULL,
        path TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'discovered',
        http_status INTEGER,
        content_type TEXT,
        server TEXT,
        title TEXT,
        listing_type TEXT,
        listing_confidence INTEGER,
        file_count INTEGER NOT NULL DEFAULT 0,
        subdir_count INTEGER NOT NULL DEFAULT 0,
        interest_score INTEGER NOT NULL DEFAULT 0,
        interest_class TEXT,
        interest_reasons TEXT NOT NULL DEFAULT '[]',
        override TEXT,
        override_note TEXT,
        country TEXT,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        last_checked TEXT,
        verified_at TEXT,
        error TEXT
    );
    CREATE INDEX idx_opendir_dir_status ON opendir_directories(status);
    CREATE INDEX idx_opendir_dir_score ON opendir_directories(interest_score);
    CREATE INDEX idx_opendir_dir_host ON opendir_directories(host);

    CREATE TABLE opendir_discovery_sources (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        directory_id INTEGER NOT NULL REFERENCES opendir_directories(id) ON DELETE CASCADE,
        provider TEXT NOT NULL,
        query TEXT NOT NULL,
        source_kind TEXT NOT NULL,
        job_id TEXT,
        discovered_at TEXT NOT NULL,
        UNIQUE(directory_id, provider, query, source_kind)
    );

    CREATE TABLE opendir_files (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        directory_id INTEGER NOT NULL REFERENCES opendir_directories(id) ON DELETE CASCADE,
        url TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        parent_url TEXT NOT NULL,
        extension TEXT NOT NULL DEFAULT '',
        size INTEGER,
        modified_at TEXT,
        is_dir INTEGER NOT NULL DEFAULT 0,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        removed_at TEXT
    );
    CREATE INDEX idx_opendir_files_dir ON opendir_files(directory_id);
    CREATE INDEX idx_opendir_files_name ON opendir_files(name);
    CREATE INDEX idx_opendir_files_ext ON opendir_files(extension);
    CREATE INDEX idx_opendir_files_seen ON opendir_files(last_seen);

    CREATE TABLE opendir_hunting_jobs (
        id TEXT PRIMARY KEY,
        mode TEXT NOT NULL,
        query TEXT NOT NULL,
        providers TEXT NOT NULL DEFAULT '[]',
        options TEXT NOT NULL DEFAULT '{}',
        dedupe_key TEXT NOT NULL,
        status TEXT NOT NULL,
        stage TEXT NOT NULL DEFAULT 'queued',
        cancel_requested INTEGER NOT NULL DEFAULT 0,
        counters TEXT NOT NULL DEFAULT '{}',
        created_by TEXT,
        created_at TEXT NOT NULL,
        started_at TEXT,
        completed_at TEXT,
        error TEXT
    );
    CREATE INDEX idx_opendir_jobs_status ON opendir_hunting_jobs(status);
    CREATE INDEX idx_opendir_jobs_dedupe ON opendir_hunting_jobs(dedupe_key);

    CREATE TABLE opendir_job_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_id TEXT NOT NULL REFERENCES opendir_hunting_jobs(id) ON DELETE CASCADE,
        ts TEXT NOT NULL,
        level TEXT NOT NULL,
        stage TEXT,
        message TEXT NOT NULL
    );
    CREATE INDEX idx_opendir_events_job ON opendir_job_events(job_id);

    CREATE TABLE opendir_settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    );
    """),
    (2, """
    CREATE TABLE opendir_directory_snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        directory_id INTEGER NOT NULL REFERENCES opendir_directories(id) ON DELETE CASCADE,
        job_id TEXT,
        taken_at TEXT NOT NULL,
        status TEXT NOT NULL,
        file_count INTEGER NOT NULL DEFAULT 0,
        subdir_count INTEGER NOT NULL DEFAULT 0,
        entries TEXT NOT NULL DEFAULT '[]'
    );
    CREATE INDEX idx_opendir_snap_dir ON opendir_directory_snapshots(directory_id, taken_at);

    CREATE TABLE opendir_watchlist (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        directory_id INTEGER NOT NULL UNIQUE REFERENCES opendir_directories(id) ON DELETE CASCADE,
        enabled INTEGER NOT NULL DEFAULT 1,
        interval_minutes INTEGER NOT NULL DEFAULT 1440,
        last_scan_at TEXT,
        next_scan_at TEXT,
        monitoring_status TEXT NOT NULL DEFAULT 'pending',
        notes TEXT NOT NULL DEFAULT '',
        created_by TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE opendir_change_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        directory_id INTEGER NOT NULL REFERENCES opendir_directories(id) ON DELETE CASCADE,
        detected_at TEXT NOT NULL,
        change_type TEXT NOT NULL,
        subject TEXT NOT NULL,
        old_value TEXT,
        new_value TEXT
    );
    CREATE INDEX idx_opendir_changes_dir ON opendir_change_events(directory_id, detected_at);
    """),
]

_db_lock = threading.RLock()
_db_ready = False


def _connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode = WAL")
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 30000")
    return conn


def init_db() -> None:
    """Apply numbered migrations once. Safe to call repeatedly."""
    global _db_ready
    with _db_lock:
        if _db_ready:
            return
        conn = _connect()
        try:
            conn.execute("CREATE TABLE IF NOT EXISTS opendir_schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
            applied = {r["version"] for r in conn.execute("SELECT version FROM opendir_schema_migrations")}
            for version, sql in _MIGRATIONS:
                if version in applied:
                    continue
                conn.executescript("BEGIN;" + sql + "COMMIT;")
                conn.execute("INSERT INTO opendir_schema_migrations(version, applied_at) VALUES (?, ?)", (version, utcnow()))
                conn.commit()
            opendir_owner_migration.upgrade(conn, DB_PATH)  # version 3
            _recover_interrupted_jobs(conn)
            conn.commit()
        finally:
            conn.close()
        _db_ready = True


def _recover_interrupted_jobs(conn: sqlite3.Connection) -> None:
    """Jobs left queued/running by a previous process cannot resume; mark them."""
    ts = utcnow()
    rows = conn.execute("SELECT id FROM opendir_hunting_jobs WHERE status IN (?, ?)", JOB_ACTIVE).fetchall()
    for r in rows:
        conn.execute("UPDATE opendir_hunting_jobs SET status=?, completed_at=?, error=? WHERE id=?",
                     (JOB_INTERRUPTED, ts, "Application restarted while job was active", r["id"]))
        conn.execute("INSERT INTO opendir_job_events(job_id, ts, level, stage, message) VALUES (?,?,?,?,?)",
                     (r["id"], ts, "warning", None, "Job interrupted by application restart"))


def db() -> sqlite3.Connection:
    init_db()
    return _connect()


def _owner_of(conn: sqlite3.Connection, job_id: Optional[str]) -> str:
    row = conn.execute("SELECT created_by FROM opendir_hunting_jobs WHERE id=?", (job_id,)).fetchone()
    return str(row["created_by"] or "") if row else ""


def _own_directory(conn: sqlite3.Connection, url: str, owner: str) -> Optional[int]:
    """The record of this address that belongs to the analyst. A workstation has one analyst, so there a record of an older version counts too."""
    row = conn.execute("SELECT id FROM opendir_directories WHERE url=? AND (owner_id=? OR ?) ORDER BY owner_id<>?, id LIMIT 1", (url, owner, not is_shared_server(), owner)).fetchone()
    return row["id"] if row else None


# ---------------------------------------------------------------------------
# URL normalization and destination safety
# ---------------------------------------------------------------------------

_BLOCKED_HOSTNAMES = {"localhost", "metadata", "metadata.google.internal", "instance-data", "metadata.azure.internal"}
_EXTRA_BLOCKED_NETS = [
    ipaddress.ip_network("100.64.0.0/10"),   # carrier-grade NAT
    ipaddress.ip_network("198.18.0.0/15"),   # benchmarking
    ipaddress.ip_network("192.0.0.0/24"),    # IETF protocol assignments
    ipaddress.ip_network("169.254.169.254/32"),  # cloud metadata
    ipaddress.ip_network("fd00:ec2::254/128"),   # AWS IPv6 metadata
    ipaddress.ip_network("64:ff9b::/96"),    # NAT64, can lead to any IPv4 address
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("2002::/16"),       # 6to4
    ipaddress.ip_network("2001::/32"),       # Teredo
]


def _ip_blocked(ip: ipaddress._BaseAddress) -> Optional[str]:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "loopback"
    if ip.is_private:
        return "private"
    if ip.is_link_local:
        return "link-local"
    if ip.is_multicast:
        return "multicast"
    if ip.is_reserved:
        return "reserved"
    if ip.is_unspecified:
        return "unspecified"
    for net in _EXTRA_BLOCKED_NETS:
        if ip in net:
            return "metadata/reserved range"
    return None if ip.is_global else "non-public"


def normalize_url(raw: str, base: Optional[str] = None) -> Dict[str, Any]:
    """Return canonical components for an http(s) URL. Raises UnsafeTarget on bad schemes."""
    text = (raw or "").strip()
    if not text or any(ord(c) < 32 for c in text):
        raise UnsafeTarget("Empty or control-character URL")
    if base:
        text = urllib.parse.urljoin(base, text)
    parts = urllib.parse.urlsplit(text)
    scheme = (parts.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UnsafeTarget(f"Unsupported URL scheme: {scheme or '(none)'}")
    host = (parts.hostname or "").strip().rstrip(".").lower()
    if not host:
        raise UnsafeTarget("URL has no host")
    try:
        port = parts.port or DEFAULT_PORTS[scheme]
    except ValueError as exc:
        raise UnsafeTarget(f"Invalid port: {exc}")
    if not (1 <= port <= 65535):
        raise UnsafeTarget("Port out of range")
    if parts.username or parts.password:
        raise UnsafeTarget("Credentials in URL are not allowed")

    path = urllib.parse.unquote(parts.path or "/")
    if not path.startswith("/"):
        path = "/" + path
    trailing = path.endswith("/")
    segments: List[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if segments:
                segments.pop()
            continue
        segments.append(seg)
    norm = "/" + "/".join(segments)
    if trailing and norm != "/":
        norm += "/"
    quoted = urllib.parse.quote(norm, safe="/:@!$&'()*+,;=-._~")
    ip_host = f"[{host}]" if ":" in host else host
    netloc = ip_host if port == DEFAULT_PORTS[scheme] else f"{ip_host}:{port}"
    canonical = f"{scheme}://{netloc}{quoted}"
    return {
        "url": canonical,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": quoted,
        "is_dir": quoted.endswith("/"),
    }


def dir_url(raw: str, base: Optional[str] = None) -> str:
    """Canonical directory URL (always trailing slash, no query/fragment)."""
    info = normalize_url(raw, base)
    url = info["url"]
    if not info["is_dir"]:
        url += "/"
    return url


def resolve_destination(host: str, port: int, allow_private: bool = False) -> List[str]:
    """Resolve host and refuse if any address is non-public. Returns resolved IPs."""
    if host in _BLOCKED_HOSTNAMES or host.endswith(".internal") or host.endswith(".local"):
        if not allow_private:
            raise UnsafeTarget(f"Blocked hostname: {host}")
    try:
        literal = ipaddress.ip_address(host)
        addrs = [str(literal)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise UnsafeTarget(f"DNS resolution failed for {host}: {exc}")
        addrs = sorted({info[4][0] for info in infos})
    if not addrs:
        raise UnsafeTarget(f"No addresses for {host}")
    if not allow_private:
        for a in addrs:
            reason = _ip_blocked(ipaddress.ip_address(a))
            if reason:
                raise UnsafeTarget(f"Destination {host} resolves to {reason} address {a}")
    return addrs


class HostRateLimiter:
    """Minimum interval between requests to the same host (process-wide)."""

    def __init__(self, min_interval: float):
        self.min_interval = max(0.0, float(min_interval))
        self._last: Dict[str, float] = {}
        self._lock = threading.Lock()

    def wait(self, host: str) -> None:
        if self.min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            due = self._last.get(host, 0.0) + self.min_interval
            start = max(now, due)
            self._last[host] = start
        delay = start - now
        if delay > 0:
            time.sleep(delay)


_GLOBAL_CONCURRENCY = threading.BoundedSemaphore(int(os.environ.get("MANTIS_OPENDIR_MAX_CONCURRENT_FETCHES", "8")))


def _pinned_adapter(addresses: List[str], allow_private: bool, connections: List[Any]) -> HTTPAdapter:
    """Connects only to the addresses that were checked. The name is not resolved again, so a second DNS answer has no effect.

    The Host header, SNI and the certificate check still use the name."""
    def connect(conn):
        connections.append(conn)
        last: Optional[Exception] = None
        for address in addresses[:4]:
            try:
                sock = socket.create_connection((address, conn.port), timeout=conn.timeout if isinstance(conn.timeout, (int, float)) else 8)
            except socket.timeout as exc:
                last = urllib3.exceptions.ConnectTimeoutError(conn, f"timed out: {type(exc).__name__}")
                continue
            except OSError as exc:
                last = urllib3.exceptions.NewConnectionError(conn, f"failed: {type(exc).__name__}")
                continue
            reason = None if allow_private else _ip_blocked(ipaddress.ip_address(sock.getpeername()[0].split("%")[0]))
            if reason:
                sock.close()
                raise UnsafeTarget(f"Connected to a {reason} address")
            return sock
        raise last or urllib3.exceptions.NewConnectionError(conn, "no address")

    plain = type("PinnedHTTPConnection", (urllib3.connectionpool.HTTPConnectionPool.ConnectionCls,), {"_new_conn": connect})
    secure = type("PinnedHTTPSConnection", (urllib3.connectionpool.HTTPSConnectionPool.ConnectionCls,), {"_new_conn": connect})

    class Pinned(HTTPAdapter):
        def init_poolmanager(self, *args, **kwargs):
            super().init_poolmanager(*args, **kwargs)
            self.poolmanager.pool_classes_by_scheme = {
                "http": type("PinnedHTTPPool", (urllib3.connectionpool.HTTPConnectionPool,), {"ConnectionCls": plain}),
                "https": type("PinnedHTTPSPool", (urllib3.connectionpool.HTTPSConnectionPool,), {"ConnectionCls": secure})}
    return Pinned(max_retries=0)


def _stop(connections: List[Any]) -> None:
    """Ends a transfer that is longer than its total time, also while the server sends headers byte by byte."""
    for conn in connections:
        sock = getattr(conn, "sock", None)
        try:
            if sock is not None:
                sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def _inside(base: Dict[str, Any], target: Dict[str, Any]) -> bool:
    """Same directory tree on the same server. A change from http to https on the usual ports stays inside."""
    same = (base["scheme"], base["port"]) == (target["scheme"], target["port"]) or (base["scheme"], base["port"], target["scheme"], target["port"]) == ("http", 80, "https", 443)
    folder = base["path"] if base["path"].endswith("/") else base["path"].rsplit("/", 1)[0] + "/"
    return same and base["host"] == target["host"] and target["path"].startswith(folder)


def safe_get(url: str, *, allow_private: bool = False, timeout: float = 15.0, max_bytes: int = 2_000_000,
             max_redirects: int = 3, rate_limiter: Optional[HostRateLimiter] = None, stay_inside: bool = False,
             accept_types: Tuple[str, ...] = (), total_timeout: Optional[float] = None) -> Dict[str, Any]:
    """GET a URL with address checks for every hop, manual redirects, and limits for size and total time.

    The connection goes to the address that was checked. `stay_inside` refuses redirects out of the requested
    directory. With `accept_types`, the body of any other content type is not read.
    """
    current, hops = url, []
    end = time.monotonic() + (total_timeout or max(timeout * 2, 20.0))
    start = normalize_url(url)
    for _ in range(max_redirects + 1):
        info = normalize_url(current)
        if stay_inside and not _inside(start, info):
            raise UnsafeTarget("The server redirects out of the requested directory")
        addresses = resolve_destination(info["host"], info["port"], allow_private=allow_private)
        if rate_limiter is not None:
            rate_limiter.wait(info["host"])
        with _GLOBAL_CONCURRENCY, requests.Session() as sess:
            left = end - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"Timed out fetching {info['url']}")
            connections: List[Any] = []
            sess.trust_env = False  # a proxy from the environment would bypass the address checks
            sess.mount("http://", _pinned_adapter(addresses, allow_private, connections))
            sess.mount("https://", _pinned_adapter(addresses, allow_private, connections))
            watch = threading.Timer(left, _stop, (connections,))
            watch.daemon = True
            watch.start()
            resp = None
            try:
                resp = sess.get(info["url"], allow_redirects=False, stream=True, timeout=(min(timeout, 8, left), min(timeout, left)),
                                headers={"User-Agent": USER_AGENT, "Accept": "text/html,*/*;q=0.5"})
                if resp.status_code in (301, 302, 303, 307, 308):
                    location = resp.headers.get("Location", "")
                    if not location:
                        return {"status": resp.status_code, "url": info["url"], "headers": {}, "text": "", "content": b"", "truncated": False, "redirects": hops, "ip": addresses[0]}
                    hops.append(info["url"])
                    current = urllib.parse.urljoin(info["url"], location)
                    continue
                kind = resp.headers.get("Content-Type", "").split(";")[0].strip().lower()
                body, truncated, skipped = bytearray(), False, bool(accept_types and kind not in accept_types)
                for chunk in () if skipped else resp.iter_content(chunk_size=65536):
                    if time.monotonic() > end:
                        raise TimeoutError(f"Timed out fetching {info['url']}")
                    body.extend(chunk or b"")
                    if len(body) > max_bytes:
                        truncated = True
                        del body[max_bytes:]
                        break
                if time.monotonic() > end:
                    raise TimeoutError(f"Timed out fetching {info['url']}")
                try:
                    text = body.decode(resp.encoding or "utf-8", errors="replace")
                except LookupError:
                    text = body.decode("utf-8", errors="replace")
                return {
                    "status": resp.status_code, "url": info["url"],
                    "headers": {"content-type": resp.headers.get("Content-Type", ""), "server": resp.headers.get("Server", "")},
                    "text": text, "content": bytes(body), "truncated": truncated, "skipped": skipped, "redirects": hops, "ip": addresses[0],
                }
            except requests.Timeout:
                raise TimeoutError(f"Timed out fetching {info['url']}")
            except requests.RequestException as exc:
                if time.monotonic() > end:
                    raise TimeoutError(f"Timed out fetching {info['url']}")
                raise ConnectionError(f"Request failed for {info['url']}: {type(exc).__name__}")
            finally:
                watch.cancel()
                if resp is not None:
                    resp.close()
    raise UnsafeTarget(f"Too many redirects starting at {url}")


# ---------------------------------------------------------------------------
# Directory listing detection
# ---------------------------------------------------------------------------

# Every repetition has a limit, because the page is written by an unknown server.
_TITLE_RE = re.compile(r"<title[^>]{0,200}>(.{0,1000}?)</title>", re.I | re.S)
_HEADING_RE = re.compile(r"<h[1-2][^>]{0,200}>(.{0,1000}?)</h[1-2]>", re.I | re.S)
_SORT_LINK_RE = re.compile(r"href=[\"']\?C=[NMSD];O=[AD][\"']", re.I)
_ANCHOR_RE = re.compile(r"<a\s[^>]{0,500}?href\s{0,5}=\s{0,5}(?:\"([^\"]{0,2000})\"|'([^']{0,2000})'|([^\s\"'>]{1,2000}))[^>]{0,500}>(.{0,600}?)</a>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]{1,1000}>")


def _text(fragment: str) -> str:
    return re.sub(r"\s+", " ", html_lib.unescape(_TAG_RE.sub(" ", fragment))).strip()


def extract_title(page: str) -> str:
    m = _TITLE_RE.search(page or "")
    return _text(m.group(1))[:300] if m else ""


def detect_listing(page: str, status: int, server: str = "", entry_count: Optional[int] = None) -> Dict[str, Any]:
    """Confidence-based open-directory detector. Each signal contributes once.

    A page is a listing at confidence >= 50. Mentioning "Index of" in body text
    alone (an ordinary article, a changelog) does not reach the threshold.
    """
    result = {"is_listing": False, "confidence": 0, "listing_type": None, "title": "", "signals": []}
    if status != 200 or not page:
        return result
    low = page.lower()
    title = extract_title(page)
    tlow = title.lower()
    heading = _text(_HEADING_RE.search(page).group(1)).lower() if _HEADING_RE.search(page) else ""
    signals: List[Tuple[str, int]] = []

    if re.match(r"^\s*index of\b", tlow):
        signals.append(("title_index_of", 30))
    elif "directory listing" in tlow or "directory browsing" in tlow:
        signals.append(("title_directory_listing", 30))
    if heading.startswith("index of") or heading.startswith("directory listing"):
        signals.append(("heading_listing", 20))
    if "parent directory" in low:
        signals.append(("parent_directory_link", 25))
    if _SORT_LINK_RE.search(page):
        signals.append(("apache_sort_links", 25))
    if '<pre><a href="../">' in low or "<pre><a href='../'>" in low:
        signals.append(("nginx_pre_listing", 25))
    if re.search(r">\s*name\s*<", low) and re.search(r"last modified|date modified", low):
        signals.append(("column_headers", 15))
    if entry_count is None:
        # Count rows the same way the parser does, so a listing with no
        # Apache/nginx/IIS markers (e.g. Python http.server's <ul><li>) still
        # passes the structure gate.
        entry_count = len(parse_entries(page, "http://detect.invalid/"))
    if entry_count >= 2:
        signals.append(("multiple_entry_links", 10))

    total = min(100, sum(w for _, w in signals))
    structural = {"parent_directory_link", "apache_sort_links", "nginx_pre_listing"}
    has_structure = entry_count >= 1 or any(s in structural for s, _ in signals)
    is_listing = total >= 50 and has_structure

    listing_type = None
    if is_listing:
        if "directory listing for" in low:
            listing_type = "python-http-server"
        elif "lighttpd" in low or 'class="n"' in low or "lighttpd" in (server or "").lower():
            listing_type = "lighttpd"
        elif "[to parent directory]" in low and ("microsoft-iis" in (server or "").lower() or "<dir>" in low or "iis" in low):
            listing_type = "iis"
        elif _SORT_LINK_RE.search(page) or 'alt="[dir]"' in low or "apache" in (server or "").lower():
            listing_type = "apache"
        elif '<pre><a href="../">' in low or '<pre><a href=\'../\'>' in low:
            listing_type = "nginx"
        elif "[to parent directory]" in low:
            listing_type = "iis"
        else:
            listing_type = "custom"

    result.update({
        "is_listing": is_listing,
        "confidence": total,
        "listing_type": listing_type,
        "title": title,
        "signals": [s for s, _ in signals],
    })
    return result


# ---------------------------------------------------------------------------
# Entry parsing (files and subdirectories)
# ---------------------------------------------------------------------------

_DATE_PATTERNS = [
    (re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2})(?::(\d{2}))?"), "%Y-%m-%d %H:%M:%S"),          # Apache, Python-ish
    (re.compile(r"\b(\d{2})-([A-Za-z]{3})-(\d{4}) (\d{2}):(\d{2})"), "%d-%b-%Y %H:%M"),                        # nginx
    (re.compile(r"\b(\d{1,2}/\d{1,2}/\d{4})\s+(\d{1,2}:\d{2}\s*[AaPp][Mm])"), "%m/%d/%Y %I:%M %p"),           # IIS
    (re.compile(r"\b(\d{4})-([A-Za-z]{3})-(\d{2}) (\d{2}):(\d{2}):(\d{2})"), "%Y-%b-%d %H:%M:%S"),             # lighttpd
]
_SIZE_RE = re.compile(r"^\s*(<dir>|\[dir\]|-|\d[\d,]*(?:\.\d+)?\s*(?:[KMGT]i?B?|B)?)\b", re.I)


def parse_timestamp(text: str) -> Optional[str]:
    """Parse a listing timestamp. Servers rarely state a zone, so opendir_intel.artifact shows it without one."""
    if not text:
        return None
    for rx, fmt in _DATE_PATTERNS:
        m = rx.search(text)
        if not m:
            continue
        raw = m.group(0)
        raw = re.sub(r"\s+", " ", raw).strip()
        for candidate in (raw, raw.replace("  ", " ")):
            for f in (fmt, fmt.replace(":%S", "")):
                try:
                    return dt.datetime.strptime(candidate, f).strftime("%Y-%m-%dT%H:%M:%SZ")
                except ValueError:
                    continue
    return None


_SIZE_TOKEN_RE = re.compile(r"(<dir>|\[dir\]|(?<![\w.])-(?![\w])|(?<![\w.])\d[\d,]*(?:\.\d+)?\s*(?:[KMGT]i?B?|B)?(?![\w]))", re.I)


def _strip_timestamps(text: str) -> str:
    out = text or ""
    for rx, _ in _DATE_PATTERNS:
        out = rx.sub(" ", out)
    return out


def parse_size(text: str) -> Optional[int]:
    """Parse the size column ('1.5K', '12,345', '-', '<dir>') from a listing row.

    Timestamps are removed first so the year in a date is never read as a size.
    Directories return None.
    """
    tokens = _SIZE_TOKEN_RE.findall(_strip_timestamps(text or ""))
    if not tokens:
        return None
    token = tokens[-1].strip().lower()
    if token in ("-", "<dir>", "[dir]"):
        return None
    mult = {"k": 1024, "m": 1024 ** 2, "g": 1024 ** 3, "t": 1024 ** 4}
    num = re.match(r"([\d,]*\.?\d+)", token.replace(",", ""))
    if not num:
        return None
    value = float(num.group(1))
    unit = re.search(r"([kmgt])", token)
    if unit:
        value *= mult[unit.group(1)]
    return int(value)


def parse_entries(page: str, base_url: str) -> List[Dict[str, Any]]:
    """Extract child entries of a listing. Parent, sort, anchor and external links are skipped."""
    base = normalize_url(base_url)
    base_path = base["path"] if base["path"].endswith("/") else base["path"] + "/"
    entries: List[Dict[str, Any]] = []
    seen: set = set()
    matches = list(_ANCHOR_RE.finditer(page or ""))
    for i, m in enumerate(matches):
        href = html_lib.unescape(next((g for g in m.group(1, 2, 3) if g is not None), "")).strip()
        if not href or href.startswith(("?", "#", "mailto:", "javascript:", "data:")):
            continue
        if "?C=" in href or "?c=" in href:
            continue
        if href.startswith(("../", "..")) or href in ("/", "./"):
            continue
        label = _text(m.group(4)).lower()
        if label in ("parent directory", "[to parent directory]", "../", "..", "parent"):
            continue
        try:
            child = normalize_url(href, base=base_url)
        except UnsafeTarget:
            continue
        if child["host"] != base["host"] or child["port"] != base["port"] or child["scheme"] != base["scheme"]:
            continue
        if not child["path"].startswith(base_path) or child["path"] == base_path:
            continue
        # Context: text between this anchor and the next anchor or row boundary.
        end_limit = matches[i + 1].start() if i + 1 < len(matches) else len(page)
        boundary = re.search(r"<tr|<li|</pre>|<br", page[m.end():end_limit], re.I)
        context_raw = page[m.end(): m.end() + boundary.start()] if boundary else page[m.end():end_limit]
        context_raw = context_raw[:500]
        context = _text(context_raw)
        is_dir = child["is_dir"] or "<dir>" in context_raw.lower() or "[dir]" in context_raw.lower()
        url = child["url"] + ("/" if is_dir and not child["url"].endswith("/") else "")
        if url in seen:
            continue
        seen.add(url)
        name = urllib.parse.unquote(child["path"].rstrip("/").rsplit("/", 1)[-1]) or child["path"]
        entries.append({
            "url": url,
            "name": name,
            "is_dir": bool(is_dir),
            "size": None if is_dir else parse_size(context),
            "modified_at": parse_timestamp(context),
        })
    return entries


def _extension(name: str) -> str:
    return posixpath.splitext(name.lower())[1]


# ---------------------------------------------------------------------------
# Provider searches, through the shared clients of IOC Search
# ---------------------------------------------------------------------------

LISTING_TITLES = ("Index of /", "Directory listing for /")
LISTING_BODY = "Parent Directory"
_LISTING_TITLE = re.compile(r"(?i)^\s*(index of\s+/|directory (listing|browsing) (for|of|-)\s*/|directory browsing\s*$)")


def is_listing_title(title: Any) -> bool:
    """A page title that servers give to a list of files. It is a sign and no proof, because any page can have this title."""
    return isinstance(title, str) and bool(_LISTING_TITLE.match(title))


PROVIDERS = {"fofa": "FOFA", "zoomeye": "ZoomEye", "censys": "Censys", "shodan": "Shodan"}
PROVIDER_ORDER = list(PROVIDERS)
PAGE_SIZE = 100
SHODAN_THREAT_TAGS = {"c2", "compromised", "doublepulsar", "malware"}  # its other tags describe a host and report no malicious activity
_ERROR_KINDS = {"auth": "invalid_key", "key": "invalid_key", "expired": "invalid_key", "missing_key": "missing_key", "credits": "quota", "quota": "quota", "rate_limit": "quota",
                "timeout": "timeout", "request": "unsupported_query", "provider": "http_error"}


def _q(value: str) -> str:
    return '"' + re.sub(r"[\r\n\t]", " ", value).replace("\\", "\\\\").replace('"', '\\"') + '"'


def provider_queries(provider: str, mode: str, query: str = "", country: str = "") -> List[str]:
    """The searches for one hunt. Built-in patterns are one search where the syntax has OR. Shodan has none, so it needs one for each pattern.

    `global` with a text sends it unchanged in the syntax of the provider. `keyword` looks for the text on listing pages."""
    fields = {"fofa": ("title", "body", "country", "=", " && "), "zoomeye": ("title", "body", "country", "=", " && "),
              "censys": ("host.services.endpoints.http.html_title", "host.services.endpoints.http.body", "host.location.country_code", ": ", " and "),
              "shodan": ("http.title", "http.html", "country", ":", " ")}[provider]
    title, body, land, equal, both = fields
    either = " or " if provider == "censys" else " || "
    term = lambda field, value: f"{field}{equal}{_q(value)}"
    if mode == "keyword":
        parts = [term(title, LISTING_TITLES[0]) + both + term(body, query)]
    elif query:
        parts = [query]
    else:
        parts = [*(term(title, t) for t in LISTING_TITLES), term(body, LISTING_BODY)]
        parts = parts if provider == "shodan" else [either.join(parts)]
    if country:
        limit = f"{land}{equal}{country}" if provider == "shodan" else term(land, country)
        parts = [f"{p}{both}{limit}" if provider == "shodan" or mode == "keyword" else f"({p}){both}{limit}" for p in parts]
    return parts


def _host_port_url(host: str, port: Any, protocol: str = "") -> Optional[str]:
    try:
        port_i = int(port)
    except (TypeError, ValueError):
        return None
    if not host:
        return None
    scheme = "https" if (protocol or "").lower() in ("https", "ssl", "tls") or port_i == 443 else "http"
    host = f"[{host}]" if host.count(":") > 1 and not host.startswith("[") else host
    return f"{scheme}://{host}/" if port_i == DEFAULT_PORTS[scheme] else f"{scheme}://{host}:{port_i}/"


def _provider_records(provider: str, answer: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Web addresses in the normalized answer of the shared client. A field that the provider did not send stays empty."""
    data, out = answer.get("normalized") or {}, []

    def add(url, ip="", port=None, title="", country="", observed="", server="", labels=()):
        if url:
            out.append({"url": str(url), "ip": str(ip or ""), "port": port, "title": str(title or "")[:300], "country": str(country or "")[:80], "observed_at": str(observed or ""), "server": str(server or "")[:200], "provider": provider,
                        "labels": list(dict.fromkeys(str(label)[:80] for label in labels if label))[:10]})
    if provider == "shodan":
        for m in data.get("matches") or []:
            http, place = m.get("http") or {}, m.get("location") or {}
            add(_host_port_url(http.get("host") or m.get("ip"), m.get("port"), "https" if any((m.get("ssl") or {}).get(k) for k in ("protocol", "versions", "fingerprint_sha256", "jarm", "cipher")) else "http"), m.get("ip"), m.get("port"), http.get("title"), place.get("country_code") or place.get("country_name"), m.get("timestamp"), http.get("server"),
                [t for t in m.get("tags") or [] if str(t).lower() in SHODAN_THREAT_TAGS])
    elif provider == "censys":
        for hit in data.get("hits") or []:
            host, web = hit.get("host") or {}, hit.get("web_property") or {}
            for service in host.get("services") or []:
                name = str(service.get("protocol") or "").lower()
                page = next(iter(service.get("http") or []), {})
                if "http" in name or page:  # other services of the host are no web pages
                    add(_host_port_url(host.get("ip"), service.get("port"), "https" if service.get("tls") or "https" in name else "http"), host.get("ip"), service.get("port"), page.get("title"),
                        (host.get("location") or {}).get("country_code") or (host.get("location") or {}).get("country"), service.get("observed_at"), labels=service.get("threat_labels") or ())
            if web.get("hostname"):
                add(_host_port_url(web["hostname"], web.get("port") or 443, "https" if (web.get("port") or 443) == 443 else "http"), "", web.get("port"), next(iter(web.get("http") or []), {}).get("title"), "", web.get("observed_at"))
    else:
        for r in data.get("records") or []:
            host = str(r.get("host") or r.get("domain") or r.get("ip") or "")
            given = r.get("link") or r.get("url") or (host if "://" in host else "")
            named = re.fullmatch(r"([^:/]+):(\d+)", host)
            add(given or _host_port_url(named[1] if named else host, r.get("port") or (named[2] if named else None), r.get("protocol") or r.get("service") or ""),
                r.get("ip"), r.get("port"), r.get("title"), r.get("country"), r.get("observed") or r.get("update_time"), r.get("server"))
    return out


def run_provider_search(provider: str, query: str, api_key: str = "") -> Dict[str, Any]:
    """One page of one search, with the cache, waiting times and key rules of IOC Search. Failures never raise and never quote a key."""
    import intel_query as iq
    if provider not in PROVIDERS:
        return {"ok": False, "provider": provider, "error_kind": "missing_config", "error": "Unknown provider"}
    if not (query or "").strip():
        return {"ok": False, "provider": provider, "error_kind": "unsupported_query", "error": "The search text is empty."}
    if provider == "censys" and (api_key or iq.provider_server_key("censys")) and not iq._censys_org_id(api_key):
        return {"ok": False, "provider": provider, "query": query, "error_kind": "missing_config", "error": "The Censys organization ID (CENSYS_ORG_ID) is not set on the server or not shared with analysts."}
    try:
        answer = {"fofa": lambda: iq.query_fofa(query, api_key, size=PAGE_SIZE, query_type="fofa_query"),
                  "zoomeye": lambda: iq.query_zoomeye_search(query, api_key, pagesize=PAGE_SIZE),
                  "censys": lambda: iq.query_censys_search(query, api_key, page_size=PAGE_SIZE),
                  "shodan": lambda: iq.query_shodan_search(query, api_key, query_type="shodan_query")}[provider]()
        code = answer.get("error_code")
        iq.note_key(provider, api_key or iq.provider_server_key(provider), code if answer.get("error") else "")
        if answer.get("error") and code != "no_records":
            return {"ok": False, "provider": provider, "query": query, "error_kind": "missing_key" if answer.get("missing_key") else _ERROR_KINDS.get(code, "http_error"), "error": str(answer["error"])[:300]}
        rows = _provider_records(provider, answer)
        total = (answer.get("normalized") or {}).get("total")
        return {"ok": True, "provider": provider, "query": query, "results": rows, "total": total if isinstance(total, int) else None, "cached": bool(answer.get("cached")), "collected_at": answer.get("collected_at") or ""}
    except Exception as exc:  # one source must not end the hunt
        return {"ok": False, "provider": provider, "query": query, "error_kind": "http_error", "error": iq._failure(exc, PROVIDERS[provider])}


# What a provider last said about a key in a hunt, by a hash of the key. Only in memory. A new key starts without an entry.
def provider_status(user_keys: Optional[Dict[str, str]] = None, browser: Any = (), unusable: Any = (), unreadable: Any = ()) -> List[Dict[str, Any]]:
    """Which providers can run now, and what may happen with their records. Never returns key values.

    `browser` names the keys that this browser sent, `unusable` those of them that may not be used here, and `unreadable` saved keys
    that cannot be decrypted. A missing key, a missing setting and a key that the provider refused are different states."""
    import intel_query
    from ai_provider_normalizers import may_export, may_store
    out = []
    for name, label in PROVIDERS.items():
        own = (user_keys or {}).get(name, "").strip()
        server = bool(intel_query.provider_server_key(name))
        state = "ready" if own or server else "unreadable_key" if name in unreadable else "browser_only" if name in unusable else "missing_key"
        if name == "censys" and state == "ready" and not intel_query._censys_org_id(own):
            state = "missing_config"
        note = intel_query.key_note(name, own or intel_query.provider_server_key(name))
        accepted = bool(note) and note["problem"] == "accepted"
        out.append({"provider": name, "label": label, "configured": bool(own or server), "key_source": "browser" if own and name in browser else "user" if own else "server" if server else None, "status": state,
                    "key_note": None if accepted else note, "key_accepted_at": note["at"] if accepted else None, "country_filter": True,
                    "max_page_size": PAGE_SIZE, "requests": {"global": len(provider_queries(name, "global")), "keyword": 1}, "may_store": may_store(name, not is_shared_server()), "may_export": may_export(name)})
    return out


# ---------------------------------------------------------------------------
# Verification and bounded enumeration
# ---------------------------------------------------------------------------

DEFAULT_CRAWL_OPTIONS: Dict[str, Any] = {
    "max_depth": 0,  # only the named directory; an analyst can ask for subfolders
    "max_files_per_dir": 500,
    "max_dirs": 50,
    "max_requests": 200,
    "timeout": 15.0,
    "max_bytes": 512_000,
    "workers": 4,
    "min_host_interval": 1.0,
    "allow_private": False,  # tests only; never exposed through the API
}


def _merge_options(opts: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    merged = dict(DEFAULT_CRAWL_OPTIONS)
    for k, v in (opts or {}).items():
        if k in merged and v is not None:
            merged[k] = v
    merged["max_depth"] = max(0, min(int(merged["max_depth"]), 6))
    merged["max_files_per_dir"] = max(1, min(int(merged["max_files_per_dir"]), 5000))
    merged["max_dirs"] = max(1, min(int(merged["max_dirs"]), 500))
    merged["max_requests"] = max(1, min(int(merged["max_requests"]), 2000))
    merged["workers"] = max(1, min(int(merged["workers"]), 8))
    merged["timeout"] = max(2.0, min(float(merged["timeout"]), 60.0))
    merged["max_bytes"] = max(10_000, min(int(merged["max_bytes"]), 10_000_000))
    return merged


INCOMPLETE = "The listing was larger than the limit, so the saved copy is not complete."


class CrawlResult:
    def __init__(self):
        self.root: Optional[Dict[str, Any]] = None       # verification of start URL
        self.directories: Dict[str, Dict[str, Any]] = {}  # canonical dir url -> info
        self.files: List[Dict[str, Any]] = []
        self.errors: List[Dict[str, str]] = []
        self.requests = 0
        self.cancelled = False


def verify_directory(url: str, opts: Dict[str, Any], rate: HostRateLimiter) -> Dict[str, Any]:
    """Fetch one directory URL and decide whether it is a listing. Returns verification info + entries."""
    try:
        resp = safe_get(url, allow_private=opts["allow_private"], timeout=opts["timeout"], max_bytes=opts["max_bytes"], rate_limiter=rate,
                        stay_inside=True, accept_types=("text/html", "application/xhtml+xml"))
    except UnsafeTarget as exc:
        return {"url": url, "status": STATUS_REJECTED, "error": f"Rejected: {exc}", "http_status": None, "entries": []}
    except (TimeoutError, ConnectionError) as exc:
        return {"url": url, "status": STATUS_INACCESSIBLE, "error": str(exc), "http_status": None, "entries": []}
    final = resp["url"]
    entries = parse_entries(resp["text"], final) if resp["status"] == 200 else []
    det = detect_listing(resp["text"], resp["status"], resp["headers"].get("server", ""), entry_count=len(entries))
    info = {
        "url": final,
        "requested_url": url,
        "http_status": resp["status"],
        "content_type": resp["headers"].get("content-type", ""),
        "server": resp["headers"].get("server", ""),
        "title": det["title"],
        "listing_type": det["listing_type"],
        "listing_confidence": det["confidence"],
        "signals": det["signals"],
        "truncated": resp["truncated"],
        "error": None,
        "entries": [],
        "ip": resp.get("ip"),
    }
    if det["is_listing"]:
        info["status"] = STATUS_VERIFIED
        info["entries"] = entries
        info["error"] = INCOMPLETE if resp["truncated"] else None
    elif resp["status"] in (401, 403):
        info["status"] = STATUS_INACCESSIBLE
        info["error"] = f"HTTP {resp['status']}: access denied"
    elif resp["status"] >= 400:
        info["status"] = STATUS_INACCESSIBLE
        info["error"] = f"HTTP {resp['status']}"
    else:
        info["status"] = STATUS_REJECTED
        info["error"] = "The page is no HTML page, so its content was not read" if resp.get("skipped") else "Not a directory listing"
    return info


def crawl(start_url: str, opts: Optional[Dict[str, Any]] = None, is_cancelled=lambda: False,
          on_event=None) -> CrawlResult:
    """Bounded breadth-first enumeration. Metadata only. Canonical-URL visited set prevents loops."""
    opts = _merge_options(opts)
    res = CrawlResult()
    rate = HostRateLimiter(opts["min_host_interval"])
    root_url = dir_url(start_url)
    root_host = normalize_url(root_url)
    visited = set()
    frontier: List[Tuple[str, int]] = [(root_url, 0)]
    emit = on_event or (lambda *a, **k: None)

    with cf.ThreadPoolExecutor(max_workers=opts["workers"]) as pool:
        first = True
        while frontier:
            if is_cancelled():
                res.cancelled = True
                break
            batch = []
            for url, depth in frontier:
                if url in visited:
                    continue
                if len(res.directories) + len(batch) >= opts["max_dirs"] or res.requests + len(batch) >= opts["max_requests"]:
                    break
                visited.add(url)
                batch.append((url, depth))
            frontier = []
            if not batch:
                break
            futures = {pool.submit(verify_directory, u, opts, rate): (u, d) for u, d in batch}
            res.requests += len(batch)
            for fut in cf.as_completed(futures):
                url, depth = futures[fut]
                info = fut.result()
                info["depth"] = depth
                if first and url == root_url:
                    res.root = info
                    first = False
                res.directories[url] = {k: v for k, v in info.items() if k != "entries"}
                if info["status"] != STATUS_VERIFIED:
                    if depth == 0:
                        continue
                    res.errors.append({"url": url, "error": info.get("error") or "not a listing"})
                    continue
                entries = info["entries"]
                dir_files = [e for e in entries if not e["is_dir"]]
                if len(dir_files) > opts["max_files_per_dir"]:
                    dir_files = dir_files[: opts["max_files_per_dir"]]
                    res.directories[url]["error"] = info["error"] = INCOMPLETE
                    emit("warning", f"File cap reached in {url}; {len(entries)} entries, keeping {opts['max_files_per_dir']} files")
                for e in dir_files:
                    res.files.append({**e, "parent_url": url, "directory_url": root_url})
                subdirs = [e for e in entries if e["is_dir"]]
                for e in subdirs:
                    try:
                        child = dir_url(e["url"])
                    except UnsafeTarget:
                        continue
                    if normalize_url(child)["host"] != root_host["host"]:
                        continue
                    if not normalize_url(child)["path"].startswith(root_host["path"]):
                        continue
                    if depth + 1 <= opts["max_depth"] and child not in visited:
                        frontier.append((child, depth + 1))
                res.directories[url]["subdir_count"] = len(subdirs)
                res.directories[url]["file_count"] = len(dir_files)
            if res.cancelled:
                break
    return res


def persist_crawl(conn: sqlite3.Connection, root_url: str, crawl_res: CrawlResult, job_id: Optional[str] = None,
                  source: Optional[Dict[str, str]] = None, scan_time: Optional[str] = None) -> Dict[str, int]:
    """Upsert directories and files, record provenance, mark files absent from this scan as removed."""
    ts, owner = scan_time or utcnow(), _owner_of(conn, job_id)
    counts = {"directories": 0, "files": 0, "removed": 0}
    dir_ids: Dict[str, int] = {}
    for url, d in crawl_res.directories.items():
        u = normalize_url(url)
        status = d["status"]
        known = _own_directory(conn, url, owner)
        if known is None:
            cur = conn.execute(
                """INSERT INTO opendir_directories(url, host, ip, port, scheme, path, status, http_status, content_type,
                   server, title, listing_type, listing_confidence, file_count, subdir_count, first_seen, last_seen,
                   last_checked, verified_at, error, owner_id)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (url, u["host"], d.get("ip"), u["port"], u["scheme"], u["path"], status, d.get("http_status"),
                 d.get("content_type"), d.get("server"), d.get("title"), d.get("listing_type"),
                 d.get("listing_confidence"), d.get("file_count", 0), d.get("subdir_count", 0),
                 ts, ts, ts, ts if status == STATUS_VERIFIED else None, d.get("error"), owner))
            dir_ids[url] = cur.lastrowid
        else:
            dir_ids[url] = known
            conn.execute(
                """UPDATE opendir_directories SET status=?, http_status=?, content_type=?, server=?, title=?,
                   ip=COALESCE(?, ip), listing_type=?, listing_confidence=?, file_count=?, subdir_count=?, last_seen=COALESCE(?, last_seen), last_checked=?,
                   verified_at=COALESCE(?, verified_at), error=? WHERE id=?""",
                (status, d.get("http_status"), d.get("content_type"), d.get("server"), d.get("title"),
                 d.get("ip"), d.get("listing_type"), d.get("listing_confidence"), d.get("file_count", 0), d.get("subdir_count", 0),
                 ts if status == STATUS_VERIFIED else None, ts, ts if status == STATUS_VERIFIED else None,
                 d.get("error"), known))
        counts["directories"] += 1
        if source:
            _record_source(conn, dir_ids[url], source["provider"], source["query"], source["source_kind"], job_id)

    root_id = dir_ids.get(dir_url(root_url))
    if root_id is None:
        return counts
    seen_files = set()
    for f in crawl_res.files:
        seen_files.add(f["url"])
        parent_id = dir_ids.get(f["parent_url"], root_id)
        ext = _extension(f["name"])
        existing = conn.execute("""SELECT f.id FROM opendir_files f JOIN opendir_directories d ON d.id=f.directory_id WHERE f.url=? AND (d.owner_id=? OR ?)
                                   ORDER BY f.directory_id<>?, d.owner_id<>?, f.id LIMIT 1""", (f["url"], owner, not is_shared_server(), parent_id, owner)).fetchone()
        if existing is None:
            conn.execute(
                """INSERT INTO opendir_files(directory_id, url, name, parent_url, extension, size, modified_at, is_dir,
                   first_seen, last_seen) VALUES (?,?,?,?,?,?,?,0,?,?)""",
                (parent_id, f["url"], f["name"], f["parent_url"], ext, f.get("size"), f.get("modified_at"), ts, ts))
        else:
            conn.execute("""UPDATE opendir_files SET size=?, modified_at=?, last_seen=?, removed_at=NULL, directory_id=?
                            WHERE id=?""", (f.get("size"), f.get("modified_at"), ts, parent_id, existing["id"]))
        counts["files"] += 1
    # Files that belonged to scanned directories but were not listed this time are marked removed.
    scanned = [u for u, d in crawl_res.directories.items() if d["status"] == STATUS_VERIFIED and not d.get("error")]  # a cut listing says nothing about absent files
    for du in scanned:
        did = dir_ids[du]
        rows = conn.execute("SELECT id, url FROM opendir_files WHERE directory_id=? AND removed_at IS NULL", (did,)).fetchall()
        for r in rows:
            if r["url"] not in seen_files:
                conn.execute("UPDATE opendir_files SET removed_at=? WHERE id=?", (ts, r["id"]))
                counts["removed"] += 1
    return counts


SNAPSHOT_INCOMPLETE = "incomplete"


def _tell_changes(conn: sqlite3.Connection, url: str, info: Dict[str, Any], job_id: Optional[str]) -> int:
    """Saves the listing of a direct check as a snapshot and its differences to the previous one. Only complete listings are compared."""
    found = _own_directory(conn, url, _owner_of(conn, job_id))
    if found is None:
        return 0
    prev = conn.execute("SELECT status, entries FROM opendir_directory_snapshots WHERE directory_id=? AND status<>? ORDER BY id DESC LIMIT 1", (found, SNAPSHOT_INCOMPLETE)).fetchone()
    entries = [{k: e.get(k) for k in ("name", "url", "is_dir", "size", "modified_at")} for e in info.get("entries") or []]
    if info.get("error") == INCOMPLETE:  # it shows what was there, and nothing about names that are missing
        take_snapshot(conn, found, job_id, SNAPSHOT_INCOMPLETE, entries)
        return 0
    changes = diff_snapshots(dict(prev) if prev else None, {"status": info["status"], "entries": json.dumps(entries)})
    ts = utcnow()
    take_snapshot(conn, found, job_id, info["status"], entries)
    for c in changes:
        conn.execute("INSERT INTO opendir_change_events(directory_id, detected_at, change_type, subject, old_value, new_value) VALUES (?,?,?,?,?,?)",
                     (found, ts, c["change_type"], c["subject"], c.get("old_value"), c.get("new_value")))
    return len(changes)


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

_JOB_POOL = cf.ThreadPoolExecutor(max_workers=int(os.environ.get("MANTIS_OPENDIR_JOB_WORKERS", "2")),
                                  thread_name_prefix="opendir-job")
_CANCEL_FLAGS: Dict[str, threading.Event] = {}
_CANCEL_LOCK = threading.Lock()


def _event(conn, job_id: str, level: str, message: str, stage: Optional[str] = None) -> None:
    conn.execute("INSERT INTO opendir_job_events(job_id, ts, level, stage, message) VALUES (?,?,?,?,?)",
                 (job_id, utcnow(), level, stage, message[:500]))


def _set_stage(conn, job_id: str, stage: str) -> None:
    conn.execute("UPDATE opendir_hunting_jobs SET stage=? WHERE id=?", (stage, job_id))


def _bump(conn, job_id: str, **delta: int) -> None:
    row = conn.execute("SELECT counters FROM opendir_hunting_jobs WHERE id=?", (job_id,)).fetchone()
    counters = json.loads(row["counters"]) if row else {}
    for k, v in delta.items():
        counters[k] = counters.get(k, 0) + v
    conn.execute("UPDATE opendir_hunting_jobs SET counters=? WHERE id=?", (json.dumps(counters), job_id))


def create_job(mode: str, query: str, providers: List[str], options: Dict[str, Any], user_id: str,
               api_keys: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Create and start a job of one analyst. An identical active job of the same analyst is returned instead of a second one."""
    if mode not in ("global", "targeted", "keyword"):
        raise ValueError("mode must be global, targeted or keyword")
    query = (query or "").strip()
    if not query and mode != "global":
        raise ValueError("query is required")
    if mode == "targeted":
        query = dir_url(query)  # raises UnsafeTarget
        if options.get("confirm_contact") is not True:
            raise ValueError("Confirm that MANTIS may contact this server directly. The server sees the address of this MANTIS.")
    providers = [p for p in PROVIDER_ORDER if p in providers] if mode != "targeted" else []
    if mode != "targeted" and not providers:
        raise ValueError("select at least one known provider")
    country = str(options.get("country") or "").strip().upper()
    if country and not re.fullmatch(r"[A-Z]{2}", country):
        raise ValueError("country must have two letters")
    options = _merge_options({**options, "allow_private": False}) if mode == "targeted" else {"country": country}
    key = json.dumps([user_id, mode, query, providers, sorted((k, str(v)) for k, v in options.items())])
    with _db_lock:
        conn = db()
        try:
            active = conn.execute("SELECT id, dedupe_key FROM opendir_hunting_jobs WHERE created_by=? AND status IN (?,?)", (user_id, *JOB_ACTIVE)).fetchall()
            existing = next((r["id"] for r in active if r["dedupe_key"] == key), None)
            if existing:
                return {"id": existing, "deduplicated": True}
            if len(active) >= MAX_ACTIVE_JOBS:
                raise TooManyJobs(f"You already have {len(active)} active hunts. Wait for one or cancel it.")
            job_id = uuid.uuid4().hex
            conn.execute(
                """INSERT INTO opendir_hunting_jobs(id, mode, query, providers, options, dedupe_key, status, stage,
                   counters, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                (job_id, mode, query, json.dumps(providers), json.dumps(options), key, JOB_QUEUED, "queued",
                 json.dumps({}), user_id, utcnow()))
            _event(conn, job_id, "info", f"Job created ({mode})", "queued")
            conn.commit()
        finally:
            conn.close()
    with _CANCEL_LOCK:
        _CANCEL_FLAGS[job_id] = threading.Event()
    import intel_query
    _JOB_POOL.submit(intel_query._for_caller(functools.partial(_run_job, job_id, dict(api_keys or {}))))
    return {"id": job_id, "deduplicated": False}


# Answers of searches stay in memory for a short time, because the terms of most providers do not clearly allow saving them.
_RESULTS: Dict[str, Dict[str, Any]] = {}
_RESULTS_LOCK = threading.Lock()
RESULT_SECONDS, RESULT_JOBS = 3600, 20


def _keep_results(job_id: str, records: List[Dict[str, Any]], coverage: List[Dict[str, Any]]) -> None:
    with _RESULTS_LOCK:
        for old in [k for k, v in _RESULTS.items() if v["expires"] < time.monotonic()] + list(_RESULTS)[:max(0, len(_RESULTS) - RESULT_JOBS + 1)]:
            _RESULTS.pop(old, None)
        _RESULTS[job_id] = {"expires": time.monotonic() + RESULT_SECONDS, "records": records, "coverage": coverage}


def job_results(job_id: str) -> Optional[Dict[str, Any]]:
    """The answers of a search while they are in memory. The caller has to check that the job belongs to the analyst."""
    with _RESULTS_LOCK:
        kept = _RESULTS.get(job_id)
        return kept if kept and kept["expires"] >= time.monotonic() else None


def request_cancel(job_id: str) -> Dict[str, Any]:
    conn = db()
    try:
        row = conn.execute("SELECT status FROM opendir_hunting_jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            raise LookupError("job not found")
        if row["status"] not in JOB_ACTIVE:
            return {"id": job_id, "status": row["status"], "cancel_requested": False}
        conn.execute("UPDATE opendir_hunting_jobs SET cancel_requested=1 WHERE id=?", (job_id,))
        _event(conn, job_id, "warning", "Cancellation requested")
        conn.commit()
    finally:
        conn.close()
    with _CANCEL_LOCK:
        flag = _CANCEL_FLAGS.get(job_id)
    if flag:
        flag.set()
    return {"id": job_id, "status": "cancelling", "cancel_requested": True}


def _is_cancelled(job_id: str) -> bool:
    with _CANCEL_LOCK:
        flag = _CANCEL_FLAGS.get(job_id)
    return bool(flag and flag.is_set())


def _run_job(job_id: str, keys: Dict[str, str]) -> None:
    conn = db()
    try:
        row = conn.execute("SELECT * FROM opendir_hunting_jobs WHERE id=?", (job_id,)).fetchone()
        if not row:
            return
        conn.execute("UPDATE opendir_hunting_jobs SET status=?, started_at=? WHERE id=?", (JOB_RUNNING, utcnow(), job_id))
        conn.commit()
        mode, query = row["mode"], row["query"]
        providers = json.loads(row["providers"])
        options = json.loads(row["options"])
        if mode == "targeted":
            _crawl_and_persist(conn, job_id, query, options, source_kind="targeted", provider="user", query=query)
        else:
            _run_discovery(conn, job_id, mode, query, providers, options, keys)
        final = JOB_CANCELLED if _is_cancelled(job_id) else JOB_COMPLETED
        if final == JOB_COMPLETED:
            _set_stage(conn, job_id, "completed")
        conn.execute("UPDATE opendir_hunting_jobs SET status=?, completed_at=? WHERE id=?", (final, utcnow(), job_id))
        _event(conn, job_id, "info", f"Job {final}", "completed" if final == JOB_COMPLETED else None)
        conn.commit()
    except Exception as exc:  # worker failure must be visible to the user, not swallowed
        try:
            conn.execute("UPDATE opendir_hunting_jobs SET status=?, error=?, completed_at=? WHERE id=?",
                         (JOB_FAILED, str(exc) if isinstance(exc, SearchFailed) else "The hunt stopped because of an internal error.", utcnow(), job_id))
            _event(conn, job_id, "error", "Job failed")
            logger.warning("OpenDir job failed (%s)", type(exc).__name__)
            conn.commit()
        except Exception:
            pass
    finally:
        conn.close()
        with _CANCEL_LOCK:
            _CANCEL_FLAGS.pop(job_id, None)


def _run_discovery(conn, job_id, mode, query, providers, options, keys):
    """Asks the search indexes once for each search and records what they report. No host in the answers is contacted."""
    import http_defaults
    from ai_provider_normalizers import may_store
    _set_stage(conn, job_id, "provider_discovery")
    conn.commit()
    found: Dict[str, Dict[str, Any]] = {}
    coverage: List[Dict[str, Any]] = []
    rejected = 0
    for prov in providers:
        line = {"source": prov, "label": PROVIDERS[prov], "kind": "provider", "status": "no_records", "records": 0, "available": None, "searches": 0, "cached": 0, "requests": 0, "failed_requests": 0, "error_kind": "", "error": "", "may_store": may_store(prov, not is_shared_server())}
        coverage.append(line)
        for text in provider_queries(prov, mode, query, options.get("country") or ""):
            if _is_cancelled(job_id):
                break
            with http_defaults.recorded() as sent:
                out = run_provider_search(prov, text, keys.get(prov, ""))
            line["searches"] += 1
            line["requests"] = None if sent is None or line["requests"] is None else line["requests"] + len(sent)  # None: not measured, never zero
            line["failed_requests"] += sum(not e["ok"] for e in sent or [])
            if not out["ok"]:
                line.update(error_kind=out["error_kind"], error=out["error"])
                _event(conn, job_id, "warning", f"{PROVIDERS[prov]}: {out['error']}", "provider_discovery")
                conn.commit()
                break  # the next search of this provider would meet the same problem
            line["cached"] += out["cached"]
            line["records"] += len(out["results"])
            if out["total"] is not None:
                line["available"] = max(line["available"] or 0, out["total"])
            for record in out["results"]:
                try:
                    url = dir_url(record["url"])
                    literal = normalize_url(url)["host"]
                    if literal in _BLOCKED_HOSTNAMES or re.fullmatch(r"[\d.]+|[0-9a-f:.]*:[0-9a-f:.]*", literal) and _ip_blocked(ipaddress.ip_address(literal)):
                        raise UnsafeTarget("not public")
                except ValueError:  # includes UnsafeTarget
                    rejected += 1
                    continue
                entry = found.setdefault(url, {"url": url, "reports": []})
                if all(r["provider"] != prov for r in entry["reports"]):
                    entry["reports"].append({**{k: record[k] for k in ("provider", "ip", "title", "country", "server", "observed_at", "labels")}, "query": text})
        line["status"] = "failed" if line["error"] and not line["records"] else "partial" if line["error"] else "reported" if line["records"] else "cancelled" if not line["searches"] else "no_records"
        _event(conn, job_id, "info", f"{line['label']}: {line['records']} record(s), {'not measured' if line['requests'] is None else line['requests']} request(s), {line['cached']} answer(s) from the cache", "provider_discovery")
        conn.commit()
    _set_stage(conn, job_id, "database_persistence")
    saved = [known for known in (_save_report(conn, entry, job_id) for entry in found.values()) if known]
    _keep_results(job_id, list(found.values()), coverage)
    counters = {"reported": len(found), "saved": len(saved), "rejected": rejected, "requests": None if any(c["requests"] is None for c in coverage) else sum(c["requests"] for c in coverage), "from_cache": sum(c["cached"] for c in coverage), "provider_errors": sum(bool(c["error"]) for c in coverage)}
    conn.execute("UPDATE opendir_hunting_jobs SET counters=?, coverage=?, result_ids=? WHERE id=?", (json.dumps(counters), json.dumps(coverage), json.dumps(saved), job_id))
    conn.commit()
    if coverage and all(c["status"] == "failed" for c in coverage):
        raise SearchFailed("No selected provider answered. The reasons are in the event list.")


def _save_report(conn, entry: Dict[str, Any], job_id: str) -> Optional[int]:
    """Saves what providers with a permission for storage reported. An own observation of MANTIS is never overwritten."""
    from ai_provider_normalizers import may_store
    allowed = [r for r in entry["reports"] if may_store(r["provider"], not is_shared_server())]
    if not allowed:
        return None
    ts, info = utcnow(), normalize_url(entry["url"])
    first = lambda field: next((r[field] for r in allowed if r[field]), None)
    owner = _owner_of(conn, job_id)
    found = _own_directory(conn, entry["url"], owner)
    if found is None:
        found = conn.execute(
            "INSERT INTO opendir_directories(url, host, ip, port, scheme, path, status, title, server, country, first_seen, last_seen, owner_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (entry["url"], info["host"], first("ip"), info["port"], info["scheme"], info["path"], STATUS_DISCOVERED, first("title"), first("server"), first("country"), ts, ts, owner)).lastrowid
    else:
        conn.execute("UPDATE opendir_directories SET last_seen=?, ip=COALESCE(?, ip), title=COALESCE(?, title), server=COALESCE(?, server), country=COALESCE(?, country) WHERE id=? AND status='discovered'",
                     (ts, first("ip"), first("title"), first("server"), first("country"), found))
    for r in allowed:
        _record_source(conn, found, r["provider"], r["query"], "search_index", job_id, r["observed_at"], r["labels"])
    return found


def _record_source(conn, directory_id, provider, query, source_kind, job_id, observed_at="", labels=()):
    """The first hunt that found a directory stays its origin. A later answer of the same search only updates the time and the labels."""
    conn.execute("""INSERT INTO opendir_discovery_sources(directory_id, provider, query, source_kind, job_id, discovered_at, observed_at, labels) VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(directory_id, provider, query, source_kind) DO UPDATE SET observed_at=COALESCE(excluded.observed_at, observed_at), labels=COALESCE(excluded.labels, labels)""",
                 (directory_id, provider, query, source_kind, job_id, utcnow(), observed_at or None, json.dumps(list(labels)) if labels else None))


def _crawl_and_persist(conn, job_id, url, options, source_kind, provider, query):
    """The direct check of one address that an analyst named."""
    if _is_cancelled(job_id):
        return
    url = dir_url(url)
    _set_stage(conn, job_id, "directory_verification")
    _event(conn, job_id, "info", "Reading the listing of the named directory", "directory_verification")
    conn.commit()
    res = crawl(url, options, is_cancelled=lambda: _is_cancelled(job_id), on_event=lambda level, msg: _event(conn, job_id, level, msg, "file_enumeration"))
    _bump(conn, job_id, contacts=res.requests)
    if res.root is None:
        return
    root = res.root
    confirmed = root["status"] == STATUS_VERIFIED
    _bump(conn, job_id, **{"verified" if confirmed else "rejected" if root["status"] == STATUS_REJECTED else "errors": 1})
    _event(conn, job_id, "info" if confirmed else "warning", f"Listing confirmed ({root['listing_type']})" if confirmed else f"{root['status']}: {root.get('error')}", "directory_verification")
    if res.errors:
        _bump(conn, job_id, errors=len(res.errors))
    _set_stage(conn, job_id, "database_persistence")
    counts = persist_crawl(conn, url, res, job_id=job_id, source={"provider": provider, "query": query, "source_kind": source_kind})
    changes = _tell_changes(conn, url, root, job_id)
    conn.execute("UPDATE opendir_hunting_jobs SET result_ids=? WHERE id=?", (json.dumps([_own_directory(conn, url, _owner_of(conn, job_id))]), job_id))
    _bump(conn, job_id, files=counts["files"], no_longer_listed=counts["removed"], changes=changes)
    conn.commit()


def take_snapshot(conn: sqlite3.Connection, directory_id: int, job_id: Optional[str], status: str,
                  entries: List[Dict[str, Any]]) -> None:
    files = [e for e in entries if not e.get("is_dir")]
    subdirs = [e for e in entries if e.get("is_dir")]
    conn.execute(
        """INSERT INTO opendir_directory_snapshots(directory_id, job_id, taken_at, status, file_count, subdir_count, entries)
           VALUES (?,?,?,?,?,?,?)""",
        (directory_id, job_id, utcnow(), status, len(files), len(subdirs),
         json.dumps([{"name": e["name"], "url": e["url"], "is_dir": bool(e.get("is_dir")),
                      "size": e.get("size"), "modified_at": e.get("modified_at")} for e in entries])))


def diff_snapshots(prev: Optional[Dict[str, Any]], cur: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Compare two snapshots. Only reports what the listings literally show (no content inference)."""
    changes: List[Dict[str, Any]] = []
    if cur["status"] != "verified":
        if prev and prev.get("status") == "verified":
            changes.append({"change_type": "became_inaccessible", "subject": "directory", "old_value": "verified", "new_value": cur["status"]})
        return changes
    if prev and prev.get("status") != "verified":
        changes.append({"change_type": "became_accessible", "subject": "directory", "old_value": prev.get("status"), "new_value": "verified"})
    if not prev or prev.get("status") != "verified":
        return changes
    old = {e["url"]: e for e in json.loads(prev["entries"])}
    new = {e["url"]: e for e in json.loads(cur["entries"])}
    for u, e in new.items():
        if u not in old:
            changes.append({"change_type": "subdirectory_added" if e["is_dir"] else "file_added", "subject": e["name"],
                            "old_value": None, "new_value": str(e.get("size"))})
            continue
        o = old[u]
        if None not in (o.get("size"), e.get("size")) and o["size"] != e["size"] and not e["is_dir"]:
            changes.append({"change_type": "size_changed", "subject": e["name"], "old_value": str(o.get("size")), "new_value": str(e.get("size"))})
        if o.get("modified_at") and e.get("modified_at") and o["modified_at"] != e["modified_at"]:
            changes.append({"change_type": "timestamp_changed", "subject": e["name"], "old_value": o.get("modified_at"), "new_value": e.get("modified_at")})
    for u, o in old.items():
        if u not in new:
            changes.append({"change_type": "subdirectory_removed" if o["is_dir"] else "file_removed", "subject": o["name"],
                            "old_value": str(o.get("size")), "new_value": None})
    return changes
