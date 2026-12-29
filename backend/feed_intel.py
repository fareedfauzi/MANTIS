"""Batch 4: local reputation-feed engine + passive live lookups.

Architecture: External Feed -> fetch -> validate -> parse (memory) ->
atomic single-transaction replace -> local SQLite match. The previous
dataset is never dropped before the new one validates, and suspicious
record-count collapses keep last-known-good data.

Strictly PASSIVE / READ-ONLY. No submissions, reports, scans, probes,
downloads of targets, validation, blocking, or enrichment chains.
A zero result stays zero; failures are isolated per source.
"""
import calendar
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from contextvars import ContextVar
from typing import Any, Dict

import requests

logger = logging.getLogger("mantis.feeds")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
FEED_DB_PATH = os.environ.get("MANTIS_REPUTATION_FEEDS_DB", os.path.join(DATA_DIR, "reputation_feeds.db"))

UA = "MANTIS-Threat-Intel/1.0"
KASPERSKY_FEEDS = {
    "kaspersky_dangerous_ips": ("Dangerous IPs", "dangerous_ips", "ip"),
    "kaspersky_malicious_domains": ("Malicious domains", "malicious_domains", "domain"),
    "kaspersky_phishing_domains": ("Phishing domains", "phishing_domains", "domain"),
    "kaspersky_botnet_domains": ("Botnet C2 domains", "botnet_domains", "domain"),
}
_kaspersky_refresh_lock = threading.Lock()
_refresh_source = ContextVar("feed_refresh_source", default=None)
_sync_stages: dict[str, str] = {}
_sync_stages_lock = threading.Lock()


def feed_sync_stages() -> dict[str, str]:
    with _sync_stages_lock:
        return dict(_sync_stages)


def _set_sync_stage(stage: str) -> None:
    source_id = _refresh_source.get()
    if source_id:
        with _sync_stages_lock:
            _sync_stages[source_id] = stage


def _run_feed_refresh(source_id: str, name: str, run) -> dict:
    token = _refresh_source.set(source_id)
    try:
        return run()
    except Exception as exc:
        reason = type(exc).__name__
        _mark_failed(source_id, name, reason)
        logger.exception("Refresh failed for feed %s", source_id)
        return {"ok": False, "reason": reason}
    finally:
        _refresh_source.reset(token)
        with _sync_stages_lock:
            _sync_stages.pop(source_id, None)


def kaspersky_token(token: str = "") -> str:
    """The token for the Kaspersky feeds. Everybody on a Team Server reads the same feeds, so there only the token that the administrator shares counts."""
    import deployment_config
    import intel_query
    server = intel_query.provider_server_key("tip", intel_query.TIP_KEY_ENVS)
    return server if deployment_config.is_server_mode() else token.strip() or server


def kaspersky_locked_reason() -> str:
    import deployment_config
    if deployment_config.is_server_mode():
        return "Everybody on this server reads the same Kaspersky feeds, so a personal token does not load them. An administrator can share the token of the server with MANTIS_TIP_SHARED_KEY."
    return "Add a Kaspersky TIP token with feed access in Settings, API Keys."


def _kaspersky_scope(token: str) -> str:
    import auth_service
    return auth_service.credential_scope("shared", "tip", token)


def _kaspersky_marks() -> Dict[str, str]:
    """Which credential loaded the records of each feed, or "denied" when Kaspersky refused the last request."""
    import persistent_snapshot
    return (persistent_snapshot.load("kaspersky_feeds", "access") or {}).get("data") or {}


def _mark_kaspersky(source: str, mark: str) -> None:
    import persistent_snapshot
    marks = _kaspersky_marks()
    if marks.get(source) != mark:
        persistent_snapshot.save("kaspersky_feeds", "access", {**marks, source: mark}, daily=False)


def kaspersky_sources(token: str = "") -> set[str]:
    """The Kaspersky feeds whose stored records may be read. On a Team Server only what the shared token loaded; records of an earlier token stay hidden."""
    import deployment_config
    token = kaspersky_token(token)
    if not token:
        return set()
    marks, server = _kaspersky_marks(), deployment_config.is_server_mode()
    return {s for s in KASPERSKY_FEEDS if (marks.get(s) == _kaspersky_scope(token) if server else marks.get(s) != "denied")}


def _kaspersky_url(endpoint: str) -> str:
    return f"https://tip.kaspersky.com/api/feeds/{endpoint}"

# Feed addresses that were checked on 25 December 2026 and return no indicators: (address, kind, reason).
# "discontinued" is used only where the publisher says so. Analysts can enable each feed again.
_ABUSE_CH = "abuse.ch no longer offers this file at this address. Its exports have needed an Auth-Key since 21 October 2026"
BROKEN_FEEDS = {
    "dyn_abuse.ch_md5": ("https://bazaar.abuse.ch/export/txt/md5/recent/", "unavailable", _ABUSE_CH),
    "dyn_abuse.ch_sha1": ("https://bazaar.abuse.ch/export/txt/sha1/recent/", "unavailable", _ABUSE_CH),
    "dyn_abuse.ch_sha256": ("https://bazaar.abuse.ch/export/txt/sha256/recent/", "unavailable", _ABUSE_CH),
    "dyn_abuse.ch_url": ("https://threatfox.abuse.ch/export/csv/urls/recent/", "unavailable", _ABUSE_CH),
    "dyn_abuse.ch_ip": ("https://sslbl.abuse.ch/blacklist/sslipblacklist.csv", "discontinued", "The SSLBL file states that this list has been deprecated since 3 January 2025"),
    "dyn_urlabuse_url": ("https://urlabuse.com/public/data/data.txt", "discontinued", "urlabuse states that this file download is deprecated and points to its API"),
    "dyn_threatmon_url": ("https://github.com/ThreatMon/ThreatMon-Daily-C2-Feeds", "unavailable", "ThreatMon refuses automated downloads (HTTP 403)"),
    "dyn_botvrij.eu_md5": ("https://www.botvrij.eu/data/ioclist.md5", "unavailable", "The publisher's list contains no indicators"),
    "dyn_botvrij.eu_sha1": ("https://www.botvrij.eu/data/ioclist.md5", "unavailable", "The publisher's SHA-1 list contains no indicators, and the feed directory links to the MD5 list"),
    "threatbook_csai": ("http://threatbook.io/hubfs/Feeds/CSAI.txt", "unavailable", "ThreatBook does not document an HTTPS address for this list, and MANTIS does not load it over an unprotected connection"),
}
UNSAFE_FEEDS = {"threatbook_csai"}  # stay off until the publisher documents a protected address
SCHEMA_VERSION = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS feed_sources (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT '',
    source_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_success TEXT DEFAULT '',
    last_attempt TEXT DEFAULT '',
    next_refresh TEXT DEFAULT '',
    record_count INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'never-synced',
    error TEXT DEFAULT '',
    is_dynamic INTEGER NOT NULL DEFAULT 0,
    indicator_type TEXT DEFAULT '',
    category_override TEXT DEFAULT '',
    description TEXT DEFAULT '',
    disabled_kind TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS feed_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    indicator_type TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized_value TEXT NOT NULL,
    category TEXT DEFAULT '',
    confidence TEXT DEFAULT '',
    first_seen TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    metadata_json TEXT DEFAULT '{}',
    UNIQUE(source, indicator_type, normalized_value)
);
CREATE INDEX IF NOT EXISTS idx_feed_ind_value ON feed_indicators(indicator_type, normalized_value);
CREATE INDEX IF NOT EXISTS idx_feed_ind_source ON feed_indicators(source);
CREATE TABLE IF NOT EXISTS feed_networks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    cidr TEXT NOT NULL DEFAULT '',
    prefix_length INTEGER DEFAULT 0,
    asn TEXT DEFAULT '',
    category TEXT DEFAULT '',
    metadata_json TEXT DEFAULT '{}',
    UNIQUE(source, cidr, asn)
);
CREATE INDEX IF NOT EXISTS idx_feed_net_source ON feed_networks(source);
"""

# Refresh intervals (seconds) per spec guidance.
INTERVALS = {
    "et_open": 24 * 3600,
    "spamhaus": 12 * 3600,
    "cins": 12 * 3600,
    "blocklist": 6 * 3600,
    "tor": 3 * 3600,
    "stevenblack": 24 * 3600,
    "threatbook_artex": 6 * 3600,
    "threatbook_csai": 6 * 3600,
    "offensive_agency": 6 * 3600,
    "offensive_ai_intel": 24 * 3600,
    "netapi_ip_active": 3600,
    "netapi_ip_historical": 3600,
    "netapi_domains_active": 24 * 3600,
    "netapi_domains_historical": 24 * 3600,
    "netapi_top1m": 24 * 3600,
}

# Display names for built-in sources. Applied to existing rows on every startup
# (the seed is INSERT OR IGNORE, so a code-only rename would not reach them).
BUILTIN_NAMES = {
    "offensive_ai_intel": "AOF Intelligence",
    "et_open": "Emerging Threats Open (Suricata)",
    "spamhaus": "Spamhaus DROP / EDROP",
    "cins": "CINS Army Bad Guys",
    "blocklist": "Blocklist.de All Attackers",
    "tor": "Tor Project Exit Nodes",
    "stevenblack": "StevenBlack Unified Hosts",
    "destroylist": "Destroy.tools Phishing Domains",
    "c2intel": "drb-ra C2 Intel Feeds",
    "threatbook_artex": "ThreatBook ARTEX C2 IPs",
    "threatbook_csai": "ThreatBook CyberStrikeAI IPs",
    "kaspersky_dangerous_ips": "Kaspersky – Dangerous IPs",
    "kaspersky_malicious_domains": "Kaspersky – Malicious Domains",
    "kaspersky_phishing_domains": "Kaspersky – Phishing Domains",
    "kaspersky_botnet_domains": "Kaspersky – Botnet C2 Domains",
    "offensive_agency": "offensive.agency — Exposed AI Agents",
    "netapi_ip_active": "NetAPI Nightwatch — Active Attacking IPs",
    "netapi_ip_historical": "NetAPI Nightwatch — Historical Attacking IPs",
    "netapi_domains_active": "NetAPI — Compromised Domains",
    "netapi_domains_historical": "NetAPI — Historical Compromised Domains",
    "netapi_top1m": "NetAPI — Top 1M Domains",
}

DEFAULT_BUILTIN_SOURCES = [
    ("offensive_ai_intel", "AOF Intelligence", "https://fareedfauzi.github.io/offensive-ai-intel/detections/ioc/feed.json", 1, 0, "ip,domain,url", "Keyless aggregated offensive-AI framework infrastructure and curated incident IOCs; contextual intelligence, not a maliciousness verdict"),
    ("et_open", "Emerging Threats Open Rules", "https://rules.emergingthreats.net/open/", 1, 0, "ip,domain", "Daily Emerging Threats Suricata ruleset and threat indicators"),
    ("spamhaus", "Spamhaus DROP / EDROP", "https://www.spamhaus.org/drop/", 1, 0, "ip", "Spamhaus Don't Route Or Peer IP and network ranges"),
    ("cins", "CINS Army BadGuys", "http://cinsscore.com/list/ci-badguys.txt", 1, 0, "ip", "CINS Army Score reputation IP blacklist"),
    ("blocklist", "Blocklist.de", "https://lists.blocklist.de/lists/all.txt", 1, 0, "ip", "Blocklist.de reported attacker IP list"),
    ("tor", "Tor Exit Nodes", "https://check.torproject.org/torbulkexitlist", 1, 0, "ip", "Tor Project official bulk exit node directory"),
    ("stevenblack", "StevenBlack Unified Hosts", "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", 1, 0, "domain", "Consolidated adware and malware hosts list"),
    ("destroylist", "Destroylist Phishing", "https://api.destroy.tools/v1/feed/primary", 1, 0, "domain", "Phishing and malicious domain feed"),
    ("c2intel", "C2 Intel Feeds", "https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/", 1, 0, "ip,domain", "Active Command & Control (C2) IPs and domains tracker"),
    ("threatbook_artex", "ThreatBook ARTEX", "https://threatbook.io/hubfs/Feeds/ARTEX.txt", 1, 0, "ip", "ThreatBook ARTEX high-confidence malicious and C2 IP feed"),
    ("threatbook_csai", "ThreatBook CyberStrikeAI", "http://threatbook.io/hubfs/Feeds/CSAI.txt", 0, 0, "ip", "ThreatBook CyberStrikeAI ip:port infrastructure feed"),
    ("offensive_agency", "offensive.agency — Exposed AI Agents", "https://www.offensive.agency/api", 1, 0, "ip,domain", "Internet-exposed offensive AI agent consoles (ARTEX, CyberStrikeAI, PentAGI, HexStrike, Hermes Agent, ...) tracked by offensive.agency, data by ONYPHE"),
    ("netapi_ip_active", "NetAPI Nightwatch — Active Attacking IPs", "https://netapi.com/api2/?method=compromised&dataset_type=ip&format=jsonl", 1, 0, "ip", "Active honeypot attacking IPs (rolling 48h, hourly, CC BY 4.0) by NetAPI Nightwatch"),
    ("netapi_ip_historical", "NetAPI Nightwatch — Historical Attacking IPs", "https://netapi.com/api2/?method=compromised&dataset_type=ip-all&format=jsonl", 1, 0, "ip", "Historical honeypot attacking IPs (up to 30 days, hourly, CC BY 4.0) by NetAPI Nightwatch"),
    ("netapi_domains_active", "NetAPI — Compromised Domains", "https://netapi.com/api2/?method=compromised&dataset_type=url&format=jsonl", 1, 0, "domain", "Current compromised domains (CERT Polska phishing, sinkhole-ns, related-phishing; daily, CC BY 4.0)"),
    ("netapi_domains_historical", "NetAPI — Historical Compromised Domains", "https://netapi.com/api2/?method=compromised&dataset_type=url-all", 1, 0, "domain", "Historical compromised domains list (daily, CC BY 4.0)"),
    ("netapi_top1m", "NetAPI — Top 1M Domains", "https://netapi.com/netapi_top1mln.csv", 0, 0, "domain", "Optional contextual Top 1M popularity ranking (NOT a malicious feed or benign allowlist; daily)"),
]
DEFAULT_BUILTIN_SOURCES += [
    (source, BUILTIN_NAMES[source], _kaspersky_url(endpoint), 1, 0, kind, "Requires TIP token with feed access")
    for source, (label, endpoint, kind) in KASPERSKY_FEEDS.items()
]


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime())


def connect(path: str = "", *, check_same_thread: bool = True) -> sqlite3.Connection:
    db_path = path or FEED_DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30, check_same_thread=check_same_thread)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=120000")
    except sqlite3.Error:
        pass
    try:
        cur = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='feed_sources'")
        if not cur.fetchone():
            conn.executescript(SCHEMA)
            conn.executemany(
                "INSERT OR IGNORE INTO feed_sources (id, name, type, source_url, enabled, status, is_dynamic, indicator_type, description) "
                "VALUES (?, ?, 'feed', ?, ?, 'ready', ?, ?, ?)",
                DEFAULT_BUILTIN_SOURCES
            )
            conn.commit()
    except sqlite3.Error:
        pass
    return conn


def init_db(path: str = "") -> str:
    db_path = path or FEED_DB_PATH
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
            conn.execute("BEGIN IMMEDIATE")
            if conn.execute("PRAGMA user_version").fetchone()[0] == 0:
                # Old catalog entries were initially disabled. Leave paused feeds
                # with refresh history alone so the migration preserves those choices.
                placeholders = ",".join("?" for _ in KASPERSKY_FEEDS)
                conn.execute(
                    "UPDATE feed_sources SET enabled = 1 WHERE enabled = 0 "
                    "AND COALESCE(last_attempt, '') = '' AND COALESCE(last_success, '') = '' "
                    f"AND (is_dynamic = 1 OR id IN ({placeholders}))",
                    tuple(KASPERSKY_FEEDS),
                )
                conn.execute("PRAGMA user_version = 1")
            conn.commit()
        if conn.execute("PRAGMA user_version").fetchone()[0] == 1:
            # Older versions counted duplicate lines. Feeds without rows here keep their count: they use other tables.
            conn.execute("BEGIN IMMEDIATE")
            stored: Dict[str, int] = {}
            for table in ("feed_indicators", "feed_networks"):
                for source, n in conn.execute(f"SELECT source, COUNT(*) FROM {table} GROUP BY source"):
                    stored[source] = stored.get(source, 0) + n
            conn.executemany("UPDATE feed_sources SET record_count = ? WHERE id = ?", [(n, source) for source, n in stored.items()])
            conn.execute("PRAGMA user_version = 2")
            conn.commit()
        if conn.execute("PRAGMA user_version").fetchone()[0] == 2:
            # Runs once, so a feed that an analyst enables again stays enabled. Records and dates are kept.
            conn.execute("BEGIN IMMEDIATE")
            if "disabled_kind" not in {row[1] for row in conn.execute("PRAGMA table_info(feed_sources)")}:
                conn.execute("ALTER TABLE feed_sources ADD COLUMN disabled_kind TEXT DEFAULT ''")
            conn.executemany("UPDATE feed_sources SET enabled = 0, disabled_kind = ? WHERE id = ? AND source_url = ? AND enabled = 1 AND status <> 'healthy'",
                             [(kind, fid, url) for fid, (url, kind, _) in BROKEN_FEEDS.items()])
            conn.execute("PRAGMA user_version = 3")
            conn.commit()
        conn.executemany(
            "INSERT OR IGNORE INTO feed_sources (id, name, type, source_url, enabled, status, is_dynamic, indicator_type, description) "
            "VALUES (?, ?, 'feed', ?, ?, 'ready', ?, ?, ?)",
            DEFAULT_BUILTIN_SOURCES
        )
        conn.executemany("UPDATE feed_sources SET enabled = 0, disabled_kind = ? WHERE id = ? AND source_url = ? AND (enabled = 1 OR COALESCE(disabled_kind, '') = '')",
                         [(BROKEN_FEEDS[fid][1], fid, BROKEN_FEEDS[fid][0]) for fid in UNSAFE_FEEDS])
        conn.executemany(
            "UPDATE feed_sources SET name = ? WHERE id = ? AND name <> ?",
            [(name, sid, name) for sid, name in BUILTIN_NAMES.items()],
        )
        try:
            import netapi_service
            netapi_service.init_netapi_tables(conn)
        except Exception:
            logger.exception("Failed to initialize NetAPI tables in reputation_feeds.db")
        conn.commit()
    finally:
        conn.close()
    return db_path


_CACHE: dict = {}
_CACHE_TTL = {"hit": 21600, "miss": 1800}


def _feed_feed_key_tag(api_key: str = "") -> str:
    if not (api_key or "").strip():
        return "anon"
    return hashlib.sha256(api_key.strip().encode()).hexdigest()[:12]


def _http_error(label: str, status: int) -> Dict[str, Any]:
    if status == 400:
        return {"error": f"{label}: invalid request (400)"}
    if status in (401, 403):
        return {"error": f"{label}: unauthorized — check the API key ({status})"}
    if status == 404:
        return {"data": [], "note": f"No {label} record"}
    if status == 429:
        return {"error": f"{label}: rate limited (429)", "rate_limited": True}
    if status in (408, 504):
        return {"error": f"{label}: timed out ({status})"}
    if status >= 500:
        return {"error": f"{label}: provider error ({status})"}
    return {"error": f"{label}: unexpected status ({status})"}


def _cache_get(key: str):
    entry = _CACHE.get(key)
    if not entry:
        return None
    try:
        value, stored_at, ttl = entry
        if time.time() - stored_at > ttl:
            _CACHE.pop(key, None)
            return None
    except Exception:
        return None
    return value


def _cache_set(key: str, value, ttl: int):
    try:
        _CACHE[key] = (value, time.time(), ttl)
    except Exception:
        pass


def _feed_key_tag(key: str) -> str:
    if not key:
        return ""
    return hashlib.sha256(key.strip().encode()).hexdigest()[:12]


def _get(url: str, timeout: int = 30, headers: dict = None, cap: int = 0, *, auth=None):
    """Bounded GET for feed files. Returns (ok, bytes-or-error)."""
    _set_sync_stage("downloading")
    try:
        with requests.get(url, timeout=timeout, stream=True, auth=auth, allow_redirects=auth is None,
                          headers={"User-Agent": UA, **(headers or {})}) as resp:
            if resp.status_code != 200:
                return False, f"HTTP {resp.status_code}"
            chunks, total = [], 0
            limit = cap or 150 * 1024 * 1024
            for chunk in resp.iter_content(1024 * 256):
                if not chunk:
                    continue
                total += len(chunk)
                if total > limit:
                    return False, "oversize (>150MB), refusing"
                chunks.append(chunk)
            _set_sync_stage("processing")
            return True, b"".join(chunks)
    except requests.exceptions.Timeout:
        return False, "timed out"
    except Exception as e:
        return False, f"{type(e).__name__}"


def _replace_dataset(source_id: str, name: str, source_url: str,
                     indicators: list, networks: list) -> dict:
    """Validate + atomically replace one source's dataset.

    indicators: [(type, value, normalized, category, confidence,
                  first_seen, last_seen, metadata_dict)]
    networks: [(cidr, prefix_length, asn, category, metadata_dict)]
    """
    init_db()
    conn = connect()
    try:
        old_n = conn.execute(
            "SELECT COUNT(*) FROM feed_indicators WHERE source = ?",
            (source_id,)).fetchone()[0]
        old_nets = conn.execute(
            "SELECT COUNT(*) FROM feed_networks WHERE source = ?",
            (source_id,)).fetchone()[0]
        old_total = old_n + old_nets
        new_total = len(indicators) + len(networks)
        if not new_total:
            conn.execute(
                "UPDATE feed_sources SET last_attempt = ?, status = 'validation-failed', error = ? WHERE id = ?",
                (now_iso(), "the download contained no valid records", source_id))
            conn.commit()
            return {"ok": False, "reason": "no valid records, kept last good", "records": old_total}
        if old_total > 100 and new_total < old_total // 10:
            conn.execute(
                "UPDATE feed_sources SET last_attempt = ?, status = ?, error = ?"
                " WHERE id = ?",
                (now_iso(), "validation-failed",
                 f"collapse {old_total}->{new_total}, kept last good", source_id))
            conn.commit()
            return {"ok": False, "reason": "record-count collapse, kept last good",
                    "records": old_total}
        conn.execute("DELETE FROM feed_indicators WHERE source = ?", (source_id,))
        conn.execute("DELETE FROM feed_networks WHERE source = ?", (source_id,))
        for t, v, norm, cat, conf, first, last, meta in indicators:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO feed_indicators (source, indicator_type,"
                    " value, normalized_value, category, confidence, first_seen,"
                    " last_seen, metadata_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (source_id, t, v, norm, cat or "", conf or "", first or "",
                     last or "", json.dumps(meta or {})))
            except sqlite3.Error:
                continue
        for cidr, plen, asn, cat, meta in networks:
            try:
                conn.execute(
                    "INSERT OR IGNORE INTO feed_networks (source, cidr, prefix_length,"
                    " asn, category, metadata_json) VALUES (?, ?, ?, ?, ?, ?)",
                    (source_id, cidr, plen, asn or "", cat or "",
                     json.dumps(meta or {})))
            except sqlite3.Error:
                continue
        # Duplicates within one download are stored once, so count what is stored.
        new_total = sum(conn.execute(f"SELECT COUNT(*) FROM {table} WHERE source = ?", (source_id,)).fetchone()[0]
                        for table in ("feed_indicators", "feed_networks"))
        conn.execute(
            "INSERT INTO feed_sources (id, name, type, source_url, enabled,"
            " last_success, last_attempt, record_count, status, error)"
            " VALUES (?, ?, 'feed', ?, 1, ?, ?, ?, 'healthy', '')"
            " ON CONFLICT(id) DO UPDATE SET name=excluded.name,"
            " source_url=excluded.source_url, last_success=excluded.last_success,"
            " last_attempt=excluded.last_attempt, record_count=excluded.record_count,"
            " status='healthy', error=''",
            (source_id, name, source_url, now_iso(), now_iso(), new_total))
        conn.commit()
        return {"ok": True, "records": new_total}
    finally:
        conn.close()


def _mark_failed(source_id: str, name: str, error: str):
    init_db()
    conn = connect()
    try:
        conn.execute(
            "INSERT INTO feed_sources (id, name, type, last_attempt, status, error)"
            " VALUES (?, ?, 'feed', ?, 'error', ?)"
            " ON CONFLICT(id) DO UPDATE SET last_attempt=excluded.last_attempt,"
            " status='error', error=excluded.error",
            (source_id, name, now_iso(), (error or "")[:300]))
        conn.commit()
    finally:
        conn.close()


def _due(source_id: str, interval: int) -> bool:
    init_db()
    conn = connect()
    try:
        row = conn.execute("SELECT last_success FROM feed_sources WHERE id = ?",
                           (source_id,)).fetchone()
    finally:
        conn.close()
    if not row or not row[0]:
        return True
    try:
        last = calendar.timegm(time.strptime(row[0], "%Y-%m-%dT%H:%M:%S"))
        return (time.time() - last) >= interval
    except (ValueError, OverflowError):
        return True


# ---------------------------------------------------------------------------
# Emerging Threats Open (Suricata ruleset -> conservative IOC extraction)
# ---------------------------------------------------------------------------
ET_OPEN_BASE = "https://rules.emergingthreats.net/open/"
ET_TARBALL_TEMPLATE = "https://rules.emergingthreats.net/open/suricata-%s/emerging.rules.tar.gz"
ET_MAX_TARBALL_BYTES = 150 * 1024 * 1024

# Suricata header: action proto src src_port direction dst dst_port (options)
_RULE_HEAD_RE = re.compile(
    r"^(alert|drop|reject|pass)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$",
    re.DOTALL)
_OPT_RE = re.compile(r'\b(msg|sid|rev|classtype|reference|content)\s*:\s*(?:"((?:[^"\\]|\\.)*)"|([^;]*))\s*;')
_DNS_BUF_RE = re.compile(r"dns\.query|tls\.sni")
_HTTP_HOST_RE = re.compile(r"http\.host|http\.header")
_IP_LIT_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/\d{1,2})?\b")
_DOMAIN_LIT_RE = re.compile(r"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}\b")


def _et_versions():
    """Discover Suricata version dirs (never hardcode one forever)."""
    ok, body = _get(ET_OPEN_BASE, timeout=20, cap=1024 * 1024)
    versions = []
    if ok:
        for m in re.finditer(rb"suricata-([\d.]+)/", body):
            try:
                versions.append(tuple(int(x) for x in m.group(1).decode().split(".")))
            except ValueError:
                continue
    versions = sorted(set(versions), reverse=True)
    return [".".join(str(x) for x in v) for v in versions] or ["7.0.3"]


def _et_parse_rules(data: bytes):
    """Yields (category, header-dict, options-text) per rule block."""
    try:
        text = data.decode("utf-8", errors="replace")
    except Exception:
        return
    try:
        import tarfile as _tf
        buf = io.BytesIO(data)
        if _tf.is_tarfile(buf):
            buf.seek(0)
            with _tf.open(fileobj=buf, mode="r|gz") as tar:
                for member in tar:
                    if not member.isfile() or not member.name.endswith(".rules"):
                        continue
                    f = tar.extractfile(member)
                    if not f:
                        continue
                    category = member.name.split("/")[-1].replace(".rules", "")
                    yield from _et_parse_text(f.read().decode("utf-8", errors="replace"), category)
            return
    except Exception:
        pass
    yield from _et_parse_text(text, "")


def _et_parse_text(text: str, category: str):
    buf = ""
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        buf += (" " if buf else "") + s
        if buf.rstrip().endswith(")"):
            m = _RULE_HEAD_RE.match(buf)
            if m:
                yield category, m, buf
            buf = ""


def _et_rule_meta(options: str) -> dict:
    meta = {"msg": "", "sid": "", "rev": "", "classtype": "", "reference": ""}
    for m in _OPT_RE.finditer(options or ""):
        key = m.group(1)
        val = m.group(2) if m.group(2) is not None else (m.group(3) or "")
        if key in meta and not meta[key]:
            meta[key] = val.strip()[:300]
    return meta


def _valid_ip_or_cidr(token: str):
    try:
        net = ipaddress.ip_network(token, strict=False)
        if net.is_private or net.is_loopback or net.is_multicast or net.is_reserved:
            return ""
        return str(net) if "/" in token else str(net.network_address)
    except ValueError:
        return ""


def _valid_domain(token: str):
    token = (token or "").lower().strip().strip(".")
    if not token or len(token) > 253 or ".." in token:
        return ""
    if not _DOMAIN_LIT_RE.fullmatch(token):
        return ""
    return token


def _et_extract(category: str, head, options: str):
    """Conservative IOCs: header IP literals + content domains only when the
    rule actually inspects DNS/TLS-SNI/HTTP-host buffers."""
    out = []
    meta = _et_rule_meta(options)
    base_meta = {"sid": meta["sid"], "rev": meta["rev"], "msg": meta["msg"],
                 "classtype": meta["classtype"], "reference": meta["reference"]}
    for field in (head.group(3), head.group(6)):  # src and dst addresses
        for tok in str(field).split(","):
            tok = tok.strip().strip("[]")
            norm = _valid_ip_or_cidr(tok)
            if norm:
                out.append(("ip" if "/" not in tok else "cidr", tok, norm,
                            category, "", "", "", dict(base_meta)))
    wants_domain = bool(_DNS_BUF_RE.search(options) or _HTTP_HOST_RE.search(options))
    if wants_domain:
        for m in re.finditer(r'content\s*:\s*"((?:[^"\\]|\\.)*)"', options):
            for cand in re.split(r"[,\s;|]+", m.group(1)):
                norm = _valid_domain(cand.strip().strip("*").strip("."))
                if norm:
                    out.append(("domain", cand.strip(), norm, category, "",
                                "", "", dict(base_meta)))
    return out


def refresh_et_open(force: bool = False) -> dict:
    """Daily Suricata ruleset ingest (version-discovered, size-capped)."""
    source_id = "et_open"
    if not force and not _due(source_id, INTERVALS["et_open"]):
        return {"ok": True, "reason": "fresh"}
    last_err = ""
    for version in _et_versions()[:3]:
        url = ET_TARBALL_TEMPLATE % version
        ok, data = _get(url, timeout=120)
        if not ok:
            last_err = data if isinstance(data, str) else "download failed"
            continue
        indicators = []
        try:
            for category, head, options in _et_parse_rules(data):
                indicators.extend(_et_extract(category, head, options))
                if len(indicators) > 500000:
                    break
        except Exception as e:
            last_err = f"parse failed ({type(e).__name__})"
            continue
        if len(indicators) < 500:
            last_err = f"only {len(indicators)} indicators (suspicious)"
            continue
        res = _replace_dataset(source_id, "Emerging Threats Open", url,
                               indicators, [])
        if res.get("ok"):
            return {"ok": True, "records": res["records"], "version": version}
        last_err = res.get("reason", "validation failed")
    _mark_failed(source_id, "Emerging Threats Open", last_err or "all versions failed")
    return {"ok": False, "reason": last_err or "all versions failed"}


# ---------------------------------------------------------------------------
# Spamhaus DROP (free JSON datasets only)
# ---------------------------------------------------------------------------
SPAMHAUS_URLS = {
    "drop_v4": "https://www.spamhaus.org/drop/drop_v4.json",
    "drop_v6": "https://www.spamhaus.org/drop/drop_v6.json",
    "asndrop": "https://www.spamhaus.org/drop/asndrop.json",
}


def _spamhaus_ndjson(data: bytes):
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip().rstrip(",")
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            yield obj


def refresh_spamhaus(force: bool = False) -> dict:
    """DROP v4/v6 networks + ASN-DROP (CIDR containment, never expanded)."""
    source_id = "spamhaus"
    if not force and not _due(source_id, INTERVALS["spamhaus"]):
        return {"ok": True, "reason": "fresh"}
    networks, errors = [], []
    for dataset, url in SPAMHAUS_URLS.items():
        ok, data = _get(url, timeout=60)
        if not ok:
            errors.append(f"{dataset}: {data if isinstance(data, str) else 'failed'}")
            continue
        count = 0
        for obj in _spamhaus_ndjson(data):
            if dataset == "asndrop":
                asn = str(obj.get("asn", "") or "").strip().upper()
                if not asn:
                    continue
                if not asn.startswith("AS"):
                    asn = "AS" + asn
                meta = {"dataset": dataset, "rir": str(obj.get("rir", "") or ""),
                        "domain": str(obj.get("domain", "") or ""),
                        "cc": str(obj.get("cc", "") or ""),
                        "asname": str(obj.get("asname", "") or "")}
                networks.append(("", 0, asn, dataset, meta))
                count += 1
            else:
                cidr = str(obj.get("cidr", "") or "").strip()
                try:
                    net = ipaddress.ip_network(cidr, strict=False)
                except ValueError:
                    continue
                meta = {"dataset": dataset,
                        "sblid": str(obj.get("sblid", "") or ""),
                        "rir": str(obj.get("rir", "") or "")}
                networks.append((str(net), net.prefixlen, "", dataset, meta))
                count += 1
        if not count:
            errors.append(f"{dataset}: empty")
    if not networks:
        _mark_failed(source_id, "Spamhaus DROP", "; ".join(errors) or "empty")
        return {"ok": False, "reason": "; ".join(errors) or "empty"}
    return _replace_dataset(source_id, "Spamhaus DROP",
                            "https://www.spamhaus.org/drop/", [], networks)


# ---------------------------------------------------------------------------
# CINS Army (operator-supplied feed URL + token; plain-text IP dataset)
# ---------------------------------------------------------------------------
def _cins_env():
    url = (os.environ.get("MANTIS_CINS_FEED_URL", "") or
           os.environ.get("IOCINTEL_CINS_FEED_URL", "")).strip()
    token = (os.environ.get("MANTIS_CINS_TOKEN", "") or
             os.environ.get("IOCINTEL_CINS_TOKEN", "")).strip()
    return url, token


def refresh_cins(url: str = "", token: str = "", force: bool = False) -> dict:
    """Registered CINS feed (text/IP dataset preferred)."""
    source_id = "cins"
    if not url:
        url, token = _cins_env()
    if not url:
        try:
            with connect() as conn:
                row = conn.execute("SELECT source_url FROM feed_sources WHERE id = ?", (source_id,)).fetchone()
                if row and row["source_url"]:
                    url = str(row["source_url"]).strip()
        except Exception:
            pass
    if not url:
        url = "https://cinsscore.com/list/ci-badguys.txt"
    if not force and not _due(source_id, INTERVALS["cins"]):
        return {"ok": True, "reason": "fresh"}
    headers = {}
    if (token or "").strip():
        headers["Authorization"] = f"Bearer {token.strip()}"
    ok, data = _get(url, timeout=60, headers=headers)
    if not ok:
        _mark_failed(source_id, "CINS Army",
                     data if isinstance(data, str) else "failed")
        return {"ok": False, "reason": data if isinstance(data, str) else "failed"}
    text = data.decode("utf-8", errors="replace")
    indicators = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";", "//")):
            continue
        token_ip = re.split(r"[\s,;|]+", line)[0].strip("[]")
        try:
            addr = ipaddress.ip_address(token_ip)
            if addr.is_private or addr.is_loopback or addr.is_multicast:
                continue
            indicators.append(("ip", token_ip, str(addr), "CINS Army", "",
                               "", "", {}))
        except ValueError:
            continue
        if len(indicators) > 500000:
            break
    if len(indicators) < 10:
        _mark_failed(source_id, "CINS Army",
                     f"only {len(indicators)} IPs parsed")
        return {"ok": False, "reason": "unusable feed content"}
    return _replace_dataset(source_id, "CINS Army", url, indicators, [])


# ---------------------------------------------------------------------------
# blocklist.de (bulk lists + read-only live lookup; never reporting)
# ---------------------------------------------------------------------------
BLOCKLIST_BASE = "https://lists.blocklist.de/"
BLOCKLIST_PREFERRED = ["all.txt", "ssh.txt", "mail.txt", "apache.txt",
                       "imap.txt", "ftp.txt", "sip.txt", "bots.txt"]
BLOCKLIST_PORT_SERVICE = {"21": "ftp", "22": "ssh", "25": "mail", "80": "http",
                          "143": "imap", "443": "https", "993": "imaps"}


def _blocklist_index():
    ok, body = _get(BLOCKLIST_BASE, timeout=20, cap=1024 * 1024)
    if not ok:
        return []
    names = re.findall(rb'href="([A-Za-z0-9._-]+\.txt)"', body)
    return sorted({n.decode() for n in names})


def refresh_blocklist(force: bool = False) -> dict:
    """Bulk lists for offline matching (service label = filename/port)."""
    source_id = "blocklist"
    if not force and not _due(source_id, INTERVALS["blocklist"]):
        return {"ok": True, "reason": "fresh"}
    available = _blocklist_index()
    wanted = [f for f in BLOCKLIST_PREFERRED if f in available]
    for num, svc in BLOCKLIST_PORT_SERVICE.items():
        f = f"{num}.txt"
        if f in available and f not in wanted:
            wanted.append(f)
    if not wanted:
        _mark_failed(source_id, "blocklist.de", "no usable lists indexed")
        return {"ok": False, "reason": "no usable lists indexed"}
    indicators = []
    for fname in wanted[:12]:
        stem = fname[:-4]
        service = BLOCKLIST_PORT_SERVICE.get(stem, stem)
        ok, data = _get(BLOCKLIST_BASE + fname, timeout=60)
        if not ok:
            continue
        for line in data.decode("utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line or line.startswith(("#", ";")):
                continue
            token_ip = re.split(r"[\s,;|]+", line)[0].strip("[]")
            try:
                addr = ipaddress.ip_address(token_ip)
                if addr.is_private or addr.is_loopback or addr.is_multicast:
                    continue
                indicators.append(("ip", token_ip, str(addr), service, "",
                                   "", "", {"list": fname}))
            except ValueError:
                continue
            if len(indicators) > 500000:
                break
        if len(indicators) > 500000:
            break
    if len(indicators) < 10:
        _mark_failed(source_id, "blocklist.de", "no IPs parsed")
        return {"ok": False, "reason": "no IPs parsed"}
    return _replace_dataset(source_id, "blocklist.de", BLOCKLIST_BASE,
                            indicators, [])


def query_blocklist_api(ip: str) -> Dict[str, Any]:
    """Read-only live lookup (no reporting parameters ever sent)."""
    ip = (ip or "").strip()
    if not ip:
        return {"error": "Empty IP for blocklist.de lookup"}
    cache_key = f"bl:api:{ip}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached
    try:
        resp = requests.get("https://api.blocklist.de/api.php",
                            params={"ip": ip}, timeout=20,
                            headers={"User-Agent": UA, "Accept": "text/plain"})
    except requests.exceptions.Timeout:
        out = {"error": "blocklist.de: timed out"}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    except Exception as e:
        out = {"error": f"blocklist.de: request failed ({type(e).__name__})"}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    if resp.status_code != 200:
        out = _http_error("blocklist.de", resp.status_code)
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    attacks, reports = "", ""
    for line in resp.text.splitlines():
        low = line.strip().lower()
        if low.startswith("attacks:"):
            attacks = line.split(":", 1)[1].strip()
        elif low.startswith("reports:"):
            reports = line.split(":", 1)[1].strip()
    out = {"source": "blocklist.de", "ip": ip, "listed": attacks not in ("", "0"),
           "service": "", "attacks": attacks, "reports": reports,
           "first_seen": "", "last_seen": ""}
    _cache_set(cache_key, out, _CACHE_TTL["hit"])
    return out


# ---------------------------------------------------------------------------
# Project Honey Pot http:BL (DNS query to the reputation provider only)
# ---------------------------------------------------------------------------
PHPBL_TYPES = {0: "Search Engine", 1: "Suspicious", 2: "Harvester",
               3: "Suspicious + Harvester", 4: "Comment Spammer",
               5: "Suspicious + Comment Spammer", 6: "Harvester + Comment Spammer",
               7: "Suspicious + Harvester + Comment Spammer"}


def query_phphbl(ip: str, api_key: str) -> Dict[str, Any]:
    """DNSBL lookup against dnsbl.httpbl.org (never the investigated IP)."""
    ip = (ip or "").strip()
    if not ip:
        return {"error": "Empty IP for Project Honey Pot lookup"}
    try:
        addr = ipaddress.ip_address(ip)
        if addr.version != 4:
            return {"source": "Project Honey Pot", "ip": ip, "listed": False,
                    "note": "http:BL supports IPv4 only"}
    except ValueError:
        return {"error": "Project Honey Pot: invalid IPv4 address"}
    if not (api_key or "").strip():
        return {"error": "Project Honey Pot: access key required (Settings)",
                "not_configured": True}
    cache_key = f"phbl:{ip}:{_feed_key_tag(api_key)}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached
    import socket
    reversed_ip = ".".join(reversed(ip.split(".")))
    qname = f"{api_key.strip()}.{reversed_ip}.dnsbl.httpbl.org"
    try:
        answer = socket.gethostbyname(qname)
    except (socket.gaierror, socket.herror, OSError, UnicodeError):
        out = {"source": "Project Honey Pot", "ip": ip, "listed": False,
               "note": "No http:BL record"}
        _cache_set(cache_key, out, _CACHE_TTL["hit"])
        return out
    except Exception as e:
        out = {"error": f"Project Honey Pot: DNS failed ({type(e).__name__})"}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    parts = answer.strip().split(".")
    if len(parts) != 4 or parts[0] != "127":
        out = {"source": "Project Honey Pot", "ip": ip, "listed": False,
               "note": "No http:BL record"}
        _cache_set(cache_key, out, _CACHE_TTL["hit"])
        return out
    try:
        days, score, typ = int(parts[1]), int(parts[2]), int(parts[3])
    except ValueError:
        out = {"source": "Project Honey Pot", "ip": ip, "listed": False,
               "note": "No http:BL record"}
        _cache_set(cache_key, out, _CACHE_TTL["hit"])
        return out
    out = {"source": "Project Honey Pot", "ip": ip, "listed": True,
           "days_since_last_activity": days, "threat_score": score,
           "visitor_type": PHPBL_TYPES.get(typ & 7, f"type {typ & 7}"),
           "visitor_type_code": typ & 7}
    _cache_set(cache_key, out, _CACHE_TTL["hit"])
    return out


# ---------------------------------------------------------------------------
# Tor exit nodes (official torbulkexitlist, plain IPs)
# ---------------------------------------------------------------------------
TOR_URL = "https://check.torproject.org/torbulkexitlist"


def refresh_tor(force: bool = False) -> dict:
    """Tor exit relays (official list). Exit != malicious, always."""
    source_id = "tor"
    if not force and not _due(source_id, INTERVALS["tor"]):
        return {"ok": True, "reason": "fresh"}
    ok, data = _get(TOR_URL, timeout=60)
    if not ok:
        _mark_failed(source_id, "Tor Exit Nodes",
                     data if isinstance(data, str) else "failed")
        return {"ok": False, "reason": data if isinstance(data, str) else "failed"}
    indicators = []
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            addr = ipaddress.ip_address(line.split()[0])
            indicators.append(("ip", str(addr), str(addr), "tor_exit", "",
                               "", "", {}))
        except ValueError:
            continue
        if len(indicators) > 500000:
            break
    if len(indicators) < 100:
        _mark_failed(source_id, "Tor Exit Nodes",
                     f"only {len(indicators)} nodes (suspicious)")
        return {"ok": False, "reason": "suspiciously small list"}
    return _replace_dataset(source_id, "Tor Exit Nodes", TOR_URL, indicators, [])


# ---------------------------------------------------------------------------
# DroneBL RPC2 (lookup ONLY — add/remove/update never implemented)
# ---------------------------------------------------------------------------
DRONEBL_RPC_URL = "https://dronebl.org/rpc2"


def query_dronebl(ip: str, api_key: str) -> Dict[str, Any]:
    """Read-only RPC2 lookup. No mutation method exists in this codebase."""
    ip = (ip or "").strip()
    if not ip:
        return {"error": "Empty IP for DroneBL lookup"}
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"error": "DroneBL: invalid IP address"}
    if not (api_key or "").strip():
        return {"error": "DroneBL: RPC key required (Settings)",
                "not_configured": True}
    cache_key = f"dronebl:{ip}:{_feed_key_tag(api_key)}"
    cached = _cache_get(cache_key)
    if cached is not None:
        return cached
    import xml.etree.ElementTree as _ET
    body = (f"<?xml version=\"1.0\"?><request key=\"{api_key.strip()}\">"
            f"<lookup ip=\"{ip}\" listed=\"1\" /></request>")
    try:
        resp = requests.post(DRONEBL_RPC_URL, data=body.encode(),
                             headers={"Content-Type": "text/xml",
                                      "User-Agent": UA}, timeout=20)
    except requests.exceptions.Timeout:
        out = {"error": "DroneBL: timed out"}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    except Exception as e:
        out = {"error": f"DroneBL: request failed ({type(e).__name__})"}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    if resp.status_code != 200:
        out = _http_error("DroneBL", resp.status_code)
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    try:
        root = _ET.fromstring(resp.content)
    except Exception:
        out = {"error": "DroneBL: malformed response"}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    if root.tag == "response" and root.get("type") == "error":
        code = root.findtext("code") or ""
        msg = root.findtext("message") or ""
        out = {"error": f"DroneBL: {msg or code or 'lookup failed'}"[:300]}
        _cache_set(cache_key, out, _CACHE_TTL["miss"])
        return out
    results = []
    for res in root.iter("result"):
        results.append({
            "ip": res.get("ip", "") or ip,
            "port": res.get("port", "") or "",
            "type": res.get("type", "") or "",
            "listed": res.get("listed", "") or "",
            "timestamp": res.get("timestamp", "") or ""})
        if len(results) >= 50:
            break
    out = {"source": "DroneBL", "ip": ip, "listed": bool(results),
           "results": results}
    _cache_set(cache_key, out, _CACHE_TTL["hit"])
    return out


# ---------------------------------------------------------------------------
# StevenBlack hosts (base adware+malware aggregate only)
# ---------------------------------------------------------------------------
STEVENBLACK_URL = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"


def refresh_stevenblack(force: bool = False) -> dict:
    """Base unified hosts file (adware + malware aggregate)."""
    source_id = "stevenblack"
    if not force and not _due(source_id, INTERVALS["stevenblack"]):
        return {"ok": True, "reason": "fresh"}
    ok, data = _get(STEVENBLACK_URL, timeout=120)
    if not ok:
        _mark_failed(source_id, "StevenBlack Hosts",
                     data if isinstance(data, str) else "failed")
        return {"ok": False, "reason": data if isinstance(data, str) else "failed"}
    indicators = []
    seen = set()
    for line in data.decode("utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        host = parts[1].lower().rstrip(".")
        if host in ("localhost", "localhost.localdomain", "local"):
            continue
        if not re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", host):
            continue
        if host not in seen:
            seen.add(host)
            indicators.append(("domain", host, host, "adware/malware aggregate",
                               "", "", "", {}))
        if len(indicators) > 1000000:
            break
    if len(indicators) < 1000:
        _mark_failed(source_id, "StevenBlack Hosts",
                     f"only {len(indicators)} domains (suspicious)")
        return {"ok": False, "reason": "suspiciously small list"}
    return _replace_dataset(source_id, "StevenBlack Hosts", STEVENBLACK_URL,
                            indicators, [])


# ---------------------------------------------------------------------------
# Local matching (exact + CIDR containment, never expanded)
# ---------------------------------------------------------------------------
def _rows_match_ip(conn, ip: str):
    """(exact_rows, network_rows) for an IP across all feed sources."""
    exact = [dict(r) for r in conn.execute(
        "SELECT * FROM feed_indicators WHERE indicator_type = 'ip' AND normalized_value = ?",
        (ip,)).fetchall()]
    nets = []
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return exact, nets
    for r in conn.execute("SELECT * FROM feed_networks"):
        cidr = r["cidr"] or ""
        if not cidr:
            continue
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                nets.append(dict(r))
        except ValueError:
            continue
    return exact, nets


def _enabled_match_sources(conn, tip_key: str = "") -> set[str]:
    enabled = {row[0] for row in conn.execute("SELECT id FROM feed_sources WHERE enabled = 1")}
    enabled.difference_update(set(KASPERSKY_FEEDS) - kaspersky_sources(tip_key))
    import phish_feeds
    if not phish_feeds.permission()["allowed"]:
        enabled.difference_update(r["id"] for r in _openphish_rows(conn))
    return enabled


# Feeds that list more than threats. A match is context and never raises an assessment.
CONTEXT_FEEDS = {
    "tor": "Tor exit nodes, not a sign of malicious use",
    "dyn_danielaustinmbcs_ip": "Tor exit nodes, not a sign of malicious use",
    "dyn_x4bnet_ip": "Address ranges of commercial VPN services",
    "dyn_mthcht_ip": "Servers of a commercial VPN service",
    "dyn_github_url": "Links to published threat reports, not malicious addresses",
    "dyn_github_sha1": "Hashes of published threat reports, not malware",
    "stevenblack": "Also lists advertising and tracking hosts",
    "offensive_ai_intel": "Contextual intelligence, not a verdict",
}
# Feeds that republish a list which another feed also has: one origin, counted once.
FEED_ORIGIN = {
    "dyn_blocklist.de_ip": "blocklist", "dyn_cinsscore_ip": "cins", "dyn_drb-ra_ip": "c2intel", "dyn_drb-ra_url": "c2intel",
    "dyn_spamhausproject_ip": "spamhaus", "dyn_danielaustinmbcs_ip": "tor", "dyn_proofpoint_ip": "et_open",
}
# Upstream lists that still download but are no longer maintained (checked 2026-12-25).
FROZEN_FEEDS = {
    "dyn_alienvault_ip": "The publisher last changed this list in November 2021",
    "dyn_github_ip": "The publisher last changed this list in April 2019",
    "dyn_carbonblack_ip": "The publisher last changed this list in November 2022",
    "dyn_github_sha1": "The publisher last changed this list in December 2024",
    "dyn_github_url": "The publisher last changed this list in December 2024",
}
# Kept in tables of their own and searched by the NetAPI source of IOC Search.
SEPARATE_FEEDS = {"netapi_ip_historical", "netapi_domains_historical", "netapi_top1m"}
# These lists state no confidence. Earlier versions stored a fixed value for them.
_NO_CONFIDENCE = {"destroylist", "c2intel", "threatbook_artex", "threatbook_csai", "netapi_ip_active", "netapi_domains_active"}
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}
_HOUR = 3600


def _provider_date(value) -> str:
    """Only real dates. Earlier versions stored descriptions and ports in the date columns."""
    text = str(value or "").strip()
    return text if re.match(r"\d{4}-\d\d-\d\d", text) else ""


def _match_row(row, kind: str, **more) -> Dict[str, Any]:
    source = row["source"]
    try:
        metadata = json.loads(row["metadata_json"] or "{}")
    except ValueError:
        metadata = {}
    stated = "" if source.startswith("dyn_") or source in _NO_CONFIDENCE else (row["confidence"] or "")
    return {"source": source, "match": True, "indicator_type": kind, "value": row["value"], "category": row["category"] or "",
            "confidence": stated, "first_seen": _provider_date(row["first_seen"]), "last_seen": _provider_date(row["last_seen"]),
            "metadata": metadata if isinstance(metadata, dict) else {}, **more}


def _matches(conn, value: str, kind: str, tip_key: str) -> Dict[str, Any]:
    own = conn is None
    if own:
        init_db()
        conn = connect()
    try:
        enabled = _enabled_match_sources(conn, tip_key)
        found = _find_ip(conn, value) if kind == "ip" else _find_url(conn, value) if kind == "url" else [
            _match_row(r, kind) for r in conn.execute(
                "SELECT * FROM feed_indicators WHERE indicator_type = ? AND normalized_value = ?", (kind, value)).fetchall()]
        return {"matches": [m for m in found if m["source"] in enabled]}
    finally:
        if own:
            conn.close()


def _find_ip(conn, ip: str) -> list:
    exact, nets = _rows_match_ip(conn, ip)
    out = [_match_row(r, "ip") for r in exact]
    # Most range lists are stored as indicators ("192.0.2.0/24"), so look up every range that can contain the address.
    ranges = [str(ipaddress.ip_network(f"{ip}/{length}", strict=False)) for length in range(8, ipaddress.ip_address(ip).max_prefixlen + 1)]
    marks = ",".join("?" for _ in ranges)
    for r in conn.execute(f"SELECT * FROM feed_indicators WHERE indicator_type IN ('ip', 'cidr') AND normalized_value IN ({marks})", ranges):
        out.append(_match_row(r, "network", value=ip, network=r["normalized_value"]))
    for r in nets:
        row = {**r, "value": ip, "confidence": "", "first_seen": "", "last_seen": ""}
        out.append(_match_row(row, "network", network=r["cidr"], asn=r.get("asn", "") or ""))
    return out


def _url_key(url: str) -> str:
    """Scheme and host ignore case, the path does not."""
    m = re.match(r"([a-z][a-z0-9+.-]*)://([^/?#]*)(.*)$", (url or "").strip(), re.I | re.S)
    return f"{m.group(1).lower()}://{m.group(2).lower()}{m.group(3) or '/'}" if m else ""


def _find_url(conn, url: str) -> list:
    key = _url_key(url)
    if not key:
        return []
    low = key.lower()
    options = [low, low[:-1]] if low.endswith("/") else [low]
    import phish_feeds
    normalized = phish_feeds.normalize_feed_url(url)
    hashed = phish_feeds.storage_key(normalized) if normalized else ""  # OpenPhish addresses with redacted values
    hashed = hashed.lower() if "#sha256:" in hashed else ""
    options += [hashed] if hashed else []
    marks = ",".join("?" for _ in options)
    rows = conn.execute(f"SELECT * FROM feed_indicators WHERE indicator_type = 'url' AND normalized_value IN ({marks})", options).fetchall()
    return [_match_row(r, "url") for r in rows if _url_key(r["value"]) == key or hashed and r["normalized_value"] == hashed]


def match_ip(ip: str, conn=None, *, tip_key: str = "") -> Dict[str, Any]:
    """Local feed matches for an IP (exact + CIDR containment)."""
    try:
        norm = str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return {"matches": []}
    return _matches(conn, norm, "ip", tip_key)


def match_domain(domain: str, conn=None, *, tip_key: str = "") -> Dict[str, Any]:
    """Local feed matches for a domain (exact, lowercase)."""
    domain = (domain or "").strip().lower().rstrip(".")
    return _matches(conn, domain, "domain", tip_key) if domain else {"matches": []}


def match_hash(value: str, conn=None, *, tip_key: str = "") -> Dict[str, Any]:
    value = (value or "").strip().lower()
    return _matches(conn, value, "hash", tip_key) if value else {"matches": []}


def match_url(url: str, conn=None, *, tip_key: str = "") -> Dict[str, Any]:
    """The same URL only. The host has its own lookup."""
    return _matches(conn, url, "url", tip_key) if (url or "").strip() else {"matches": []}


def _feed_kinds(source_id: str, declared: str) -> set:
    """Indicator types a feed can answer for: ip, domain, url, md5, sha1, sha256."""
    if not declared:
        declared = next((row[5] for row in DEFAULT_BUILTIN_SOURCES if row[0] == source_id), "")
    kinds = {k.strip() for k in declared.lower().split(",") if k.strip()}
    return kinds | {"domain"} if kinds == {"url"} else kinds  # URL lists also carry bare domains


def _age_hours(stamp: str):
    try:
        return (time.time() - calendar.timegm(time.strptime((stamp or "")[:19], "%Y-%m-%dT%H:%M:%S"))) / _HOUR
    except (ValueError, OverflowError):
        return None


def _stale_after(source_id: str) -> float:
    """Three missed updates, but at least two days, because MANTIS updates feeds only while it runs."""
    return max(48, 3 * INTERVALS.get(source_id, 12 * _HOUR) / _HOUR)


def _failure_text(error: str) -> str:
    text = str(error or "").strip()
    for code, meaning in {"410": "The publisher retired this address", "403": "The publisher denied access", "404": "The list no longer exists at this address",
                          "429": "The publisher limited the requests"}.items():
        if re.fullmatch(rf"HTTP {code}", text):
            return f"{meaning} (HTTP {code})"
    if text.startswith("collapse "):
        return f"The new list was much smaller ({text[9:].split(',')[0].replace('->', ' to ')} records), so the earlier one was kept"
    return text[:200]


def failure_kind(row: Any) -> str:
    """Why a feed has no new data: empty, format, shrunk or connection. Empty text when the last update worked."""
    error, status = str(row["error"] or ""), row["status"] or ""
    if status not in {"error", "validation-failed"}:
        return "empty" if status in {"healthy", "ok"} and row["last_success"] and not row["record_count"] else ""
    if error.startswith("upstream list is empty"):
        return "empty"
    if error.startswith("collapse "):
        return "shrunk"
    return "format" if re.search(r"no valid|no usable|no IPs parsed", error) else "connection"


def disabled_reason(row: Any) -> str:
    """Reason for a feed that MANTIS switched off. Empty text for one that an analyst switched off."""
    return BROKEN_FEEDS.get(row["id"], ("", "", ""))[2] if not row["enabled"] and row["disabled_kind"] else ""


def coverage(kind: str, *, tip_key: str = "", conn=None) -> Dict[str, Any]:
    """Which feeds can answer for an indicator type, and in what state their local copy is."""
    own = conn is None
    if own:
        init_db()
        conn = connect()
    try:
        rows = [dict(r) for r in conn.execute("SELECT * FROM feed_sources ORDER BY name")]
    finally:
        if own:
            conn.close()
    feeds = []
    import phish_feeds
    openphish = phish_feeds.permission()
    readable = kaspersky_sources(tip_key)
    for r in rows:
        blocked = "" if openphish["allowed"] or not phish_feeds.is_openphish_url(r["source_url"]) else openphish["note"]
        fid, kinds, age = r["id"], _feed_kinds(r["id"], r["indicator_type"] or ""), _age_hours(r["last_success"])
        failed = (r["status"] or "") in {"error", "validation-failed"}
        records = 0 if fid in KASPERSKY_FEEDS and fid not in readable else r["record_count"] or 0
        if fid in SEPARATE_FEEDS:
            state = "separate"
        elif fid in KASPERSKY_FEEDS and not kaspersky_token(tip_key):
            state = "not_configured"
        elif not r["enabled"] or blocked:
            state = "disabled"
        elif kind not in kinds:
            state = "unsupported"
        elif not records:
            state = "unavailable"
        elif fid in FROZEN_FEEDS or age is None or age > _stale_after(fid):
            state = "stale"
        else:
            state = "healthy"
        feeds.append({"id": fid, "name": r["name"] or fid, "types": sorted(kinds), "records": 0 if state == "not_configured" else records, "last_success": r["last_success"] or "",
                      "last_attempt": r["last_attempt"] or "", "state": state, "error": _failure_text(r["error"]) if failed else "",
                      "note": blocked or disabled_reason(r) or FROZEN_FEEDS.get(fid) or CONTEXT_FEEDS.get(fid, ""), "context": fid in CONTEXT_FEEDS, "origin": FEED_ORIGIN.get(fid, fid), "url": r["source_url"] or ""})
    eligible = [f for f in feeds if f["state"] in {"healthy", "stale", "unavailable"}]
    checked = [f for f in eligible if f["state"] != "unavailable"]
    stale = [f for f in checked if f["state"] == "stale"]
    health = "unsupported" if not eligible else "unavailable" if not checked else "stale" if len(stale) == len(checked) else "partial" if len(checked) < len(eligible) or stale else "healthy"
    return {"kind": kind, "health": health, "eligible": len(eligible), "checked": len(checked), "stale": len(stale), "unavailable": len(eligible) - len(checked),
            "records": sum(f["records"] for f in checked), "last_sync": max((f["last_success"] for f in checked), default=""), "feeds": feeds}


def lookup(value: str, kind: str, *, tip_key: str = "") -> Dict[str, Any]:
    """Result of the Reputation Feeds source of IOC Search. Local data only.

    ``lookup_status`` is left out when there are matches: matches, no_records, unavailable or not_applicable.
    """
    value = (value or "").strip()
    wanted = _HASH_KIND.get(len(value), "") if kind == "hash" else kind
    cover = coverage(wanted, tip_key=tip_key)
    matcher = {"ip": match_ip, "domain": match_domain, "hash": match_hash, "url": match_url}[kind]
    matches = matcher(value, tip_key=tip_key)["matches"] if cover["checked"] else []
    by_id = {f["id"]: f for f in cover["feeds"]}
    grouped: Dict[tuple, Dict[str, Any]] = {}
    for m in matches:
        feed = by_id.get(m["source"], {})
        key = (m["source"], m.get("network", ""), m["value"])
        grouped.setdefault(key, {**m, "feed": feed.get("name") or m["source"], "origin": feed.get("origin") or m["source"], "context": bool(feed.get("context")),
                                 "note": feed.get("note", ""), "stale": feed.get("state") == "stale", "synced_at": feed.get("last_success", ""), "feed_url": feed.get("url", "")})
    found = sorted(grouped.values(), key=lambda m: (m["context"], m["feed"].lower()))
    result: Dict[str, Any] = {"source": "Reputation Feeds", "indicator": value, "matches": found, "coverage": cover}
    if found:
        return result
    if not cover["eligible"]:
        result.update(lookup_status="not_applicable", note="No enabled reputation feed supports this type of indicator.")
    elif not cover["checked"]:
        result.update(lookup_status="unavailable", note="No reputation feed has local data for this type of indicator yet. Update the feeds in Settings.")
    else:
        gaps = cover["unavailable"]
        result.update(lookup_status="no_records", note=f"None of {cover['checked']} checked feeds lists this indicator." + (f" {gaps} more {'feed has' if gaps == 1 else 'feeds have'} no local data." if gaps else ""))
    return result


def match_asn(asn: str, conn=None) -> Dict[str, Any]:
    """Local feed matches for an ASN (Spamhaus ASN-DROP)."""
    asn = (asn or "").strip().upper()
    if asn and not asn.startswith("AS"):
        asn = "AS" + asn
    if not asn:
        return {"matches": []}
    own = conn is None
    if own:
        init_db()
        conn = connect()
    try:
        rows = conn.execute(
            "SELECT * FROM feed_networks WHERE asn = ?", (asn,)).fetchall()
        enabled = _enabled_match_sources(conn)
        return {"matches": [{
            "source": r["source"], "match": True, "indicator_type": "asn",
            "value": asn, "category": r["category"] or "",
            "metadata": json.loads(r["metadata_json"] or "{}")} for r in rows if r["source"] in enabled]}
    finally:
        if own:
            conn.close()


def feed_status(conn=None) -> Dict[str, Any]:
    """Compact per-source health for Settings (no new page)."""
    own = conn is None
    if own:
        init_db()
        conn = connect()
    try:
        out = []
        for r in conn.execute("SELECT * FROM feed_sources ORDER BY name").fetchall():
            d = dict(r)
            out.append({
                "id": d["id"], "name": d.get("name", "") or d["id"],
                "status": d.get("status", "") or "never-synced",
                "last_success": d.get("last_success", "") or "",
                "record_count": d.get("record_count", 0) or 0,
                "error": d.get("error", "") or ""})
        return {"sources": out}
    finally:
        if own:
            conn.close()



def refresh_destroylist(force: bool = False) -> dict:
    source_id = "destroylist"
    if not force and not _due(source_id, 3600):
        return {"ok": True, "reason": "fresh"}
    ok, data = _get("https://api.destroy.tools/v1/feed/primary")
    if not ok:
        _mark_failed(source_id, "Destroylist", str(data))
        return {"ok": False, "reason": str(data)}
    indicators = []
    text = data.decode("utf-8", "ignore")
    try:  # {"list": "primary", "domains": [...]}; earlier a plain list
        doc = json.loads(text)
        lines = doc.get("domains") if isinstance(doc, dict) else doc
        lines = [str(d) for d in lines] if isinstance(lines, list) else None
    except ValueError:
        lines = text.splitlines()
    for line in lines or []:
        line = line.strip()
        if not line or line.startswith("#"): continue
        if _valid_domain(line):
            indicators.append(("domain", line, line.lower(), "phishing", "", "", "", {}))
    if not indicators:
        reason = "upstream list is empty (no valid indicators in response)" if lines == [] else "no valid indicators parsed from upstream response"
        _mark_failed(source_id, "Destroylist", reason)
        return {"ok": False, "reason": reason}
    return _replace_dataset(source_id, "Destroylist", "https://api.destroy.tools", indicators, [])

def refresh_c2intel(force: bool = False) -> dict:
    source_id = "c2intel"
    if not force and not _due(source_id, 3600 * 12):
        return {"ok": True, "reason": "fresh"}
    ok1, data1 = _get("https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/IPC2s-30day.csv")
    ok2, data2 = _get("https://raw.githubusercontent.com/drb-ra/C2IntelFeeds/master/feeds/domainC2s-30day.csv")
    if not ok1 or not ok2:
        _mark_failed(source_id, "C2IntelFeeds", "Failed to fetch C2 feeds")
        return {"ok": False, "reason": "fetch failed"}
    
    indicators = []
    for line in data1.decode("utf-8", "ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip().strip('"') for p in line.split(",", 1)]
        ioc = parts[0]
        if not ioc or ioc.lower() == "ip":
            continue
        desc = parts[1] if len(parts) > 1 else ""
        if _valid_ip_or_cidr(ioc):
            indicators.append(("ip", ioc, ioc, "c2", "", "", "", {"description": desc} if desc else {}))

    for line in data2.decode("utf-8", "ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip().strip('"') for p in line.split(",", 1)]
        ioc = parts[0]
        if not ioc or ioc.lower() == "domain":
            continue
        desc = parts[1] if len(parts) > 1 else ""
        if _valid_domain(ioc):
            indicators.append(("domain", ioc, ioc.lower(), "c2", "", "", "", {"description": desc} if desc else {}))
            
    return _replace_dataset(source_id, "C2IntelFeeds", "https://github.com/drb-ra/C2IntelFeeds", indicators, [])

def _refresh_threatbook_ip(source_id: str, name: str, url: str, force: bool = False) -> dict:
    """ThreatBook hubfs feeds: one "ip:port" (or bare ip) per line."""
    if not force and not _due(source_id, INTERVALS[source_id]):
        return {"ok": True, "reason": "fresh"}
    ok, data = _get(url)
    if not ok:
        _mark_failed(source_id, name, str(data))
        return {"ok": False, "reason": str(data)}
    indicators = []
    for line in data.decode("utf-8", "ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(":")
        ip = parts[0].strip()
        port = parts[1].strip() if len(parts) > 1 else ""
        if _valid_ip_or_cidr(ip):
            meta = {"port": port, "feed": name} if port else {"feed": name}
            indicators.append(("ip", ip, ip, "c2", "", "", "", meta))
    if not indicators:
        reason = "Feed contained no valid indicators"
        _mark_failed(source_id, name, reason)
        return {"ok": False, "reason": reason}
    return _replace_dataset(source_id, name, url, indicators, [])


def refresh_threatbook_artex(force: bool = False) -> dict:
    return _refresh_threatbook_ip("threatbook_artex", "ThreatBook ARTEX",
                                  "https://threatbook.io/hubfs/Feeds/ARTEX.txt", force)


def refresh_threatbook_csai(force: bool = False) -> dict:
    return {"ok": False, "status": 409, "reason": BROKEN_FEEDS["threatbook_csai"][2] + "."}  # no request, see UNSAFE_FEEDS


def refresh_offensive_agency(force: bool = False) -> dict:
    """Exposed-AI-agent tracker: client, normalisation and state live in
    offensive_agency.py; the dataset lands in this store like any other feed."""
    import offensive_agency
    return offensive_agency.refresh(force=force)


def refresh_offensive_ai_intel(force: bool = False) -> dict:
    """Synchronize aggregated and curated Offensive AI Intelligence."""
    import offensive_ai_intel
    return offensive_ai_intel.refresh(force=force)


def refresh_netapi_feed(feed_id: str, force: bool = False) -> dict:
    """Synchronize a logical NetAPI feed via the centralized netapi_service provider."""
    import netapi_service
    return netapi_service.sync_feed(feed_id, force=force)


_HASH_LEN = {"md5": 32, "sha1": 40, "sha256": 64}
_FEED_SPLIT = {
    "url": re.compile(r'[\s,;|\t"\'<>]+'),
    "default": re.compile(r'[\s,;|\t"\'{}\[\]:#]+'),
}


# Catalog URLs that point at an HTML page instead of the list, mapped to the
# real list. Keyed on the catalog URL itself so it also repairs existing rows.
_URL_OVERRIDES = {
    "https://feodotracker.abuse.ch/blocklist/":
        "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    # ThreatMon IntelHub page; the "Download CSV" button is built from this JSON.
    "https://intelhub.threatmon.io/artex-threat-feed":
        "https://intelhub.threatmon.io/api/artex",
    "https://github.com/ThreatMon/ThreatMon-Daily-C2-Feeds":
        "https://intelhub.threatmon.io/api/artex",
}


def _raw_github_url(url: str) -> str:
    """Catalog links often point at GitHub blob (HTML) pages; fetch the raw file."""
    m = re.match(r"https://github\.com/([^/]+)/([^/]+)/blob/(.+)$", url or "")
    if not m:
        return url
    return f"https://raw.githubusercontent.com/{m.group(1)}/{m.group(2)}/{m.group(3)}"


def _fetch_url_for(url: str) -> str:
    return _raw_github_url(_URL_OVERRIDES.get(url, url))


def _feed_value(token: str, itype: str) -> str:
    if itype == "ip":
        return _valid_ip_or_cidr(token)
    if itype == "domain":
        return _valid_domain(token)
    if itype in _HASH_LEN:
        t = token.lower()
        return t if len(t) == _HASH_LEN[itype] and re.fullmatch(r"[0-9a-f]+", t) else ""
    if itype == "url":
        return token if token.lower().startswith("http") else ""
    return ""


def _threatmon_artex_ips(data: bytes) -> list:
    """Block-list IPs from the ThreatMon ARTEX JSON (same rows as the CSV button)."""
    try:
        doc = json.loads(data.decode("utf-8", "ignore"))
    except ValueError:
        return []
    out = []
    for row in doc.get("ips") or []:
        if str(row.get("list", "")).lower() != "block":
            continue
        ip = _valid_ip_or_cidr(str(row.get("ip", "")))
        if ip:
            out.append(ip)
    return out


def _feed_values(data: bytes, itype: str):
    """Yield (kind, value) per record: the first token valid for itype.

    Works for single-column lists and for CSV/TSV exports where the value is not
    in column 1. URL-type feeds may carry bare domains (drb-ra, Cert.PL), which
    are stored as domain indicators rather than dropped.
    """
    text = data.decode("utf-8", "ignore")
    splitter = _FEED_SPLIT["url" if itype == "url" else "default"]
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # IPv6 addresses contain the colon that separates other fields.
        first = re.split(r'[\s,;|"\'{}\[\]#]+', line) if itype == "ip" and line.count(":") > 1 else []
        for token in [*first, *splitter.split(line)]:
            token = token.strip()
            value = _feed_value(token, itype)
            if value:
                yield itype, value
                break
            if itype == "url":
                domain = _valid_domain(token)
                if domain:
                    yield "domain", domain
                    break


def _retired_recently(source_id: str) -> bool:
    """An address the publisher retired is tried once a week instead of every hour."""
    conn = connect()
    try:
        row = conn.execute("SELECT error, last_attempt FROM feed_sources WHERE id = ?", (source_id,)).fetchone()
    finally:
        conn.close()
    age = _age_hours(row["last_attempt"]) if row and row["error"] == "HTTP 410" else None
    return age is not None and age < 7 * 24


def refresh_generic_feed(source_id: str, name: str, url: str, itype: str, category: str, force: bool = False) -> dict:
    if not force and (not _due(source_id, 3600 * 12) or _retired_recently(source_id)):
        return {"ok": True, "reason": "fresh"}
    url = _fetch_url_for(url)
    ok, data = _get(url)
    if not ok:
        _mark_failed(source_id, name, str(data))
        return {"ok": False, "reason": str(data)}
    indicators = []
    values = _feed_values(data, itype)
    if url.endswith("/api/artex"):
        values = (("ip", ip) for ip in _threatmon_artex_ips(data))
    for kind, value in values:
        if kind in _HASH_LEN:
            kind = "hash"
        normalized = value if kind == "ip" else value.lower()
        indicators.append((kind, value, normalized, category, "", "", "", {}))
    if not indicators:
        # Upstream answered but had no records (e.g. Botvrij MD5/SHA1 currently
        # return only comments). Say so, instead of a generic parse error.
        reason = ("upstream list is empty (no valid indicators in response)"
                  if len(data) < 2048 else
                  "no valid indicators parsed from upstream response")
        _mark_failed(source_id, name, reason)
        return {"ok": False, "reason": reason}
    skipped = sum(1 for line in data.decode("utf-8", "ignore").splitlines() if line.strip() and not line.startswith("#")) - len(indicators)
    if skipped > 0:
        logger.info("Feed %s: %d records, %d lines without a valid %s", source_id, len(indicators), skipped, itype)
    return _replace_dataset(source_id, name, url, indicators, [])


def refresh_kaspersky_feeds(token: str = "", force: bool = False) -> dict:
    token = kaspersky_token(token)
    if not token:
        return {}
    results = {}
    with _kaspersky_refresh_lock:
        init_db()
        conn = connect()
        try:
            enabled = {row[0] for row in conn.execute("SELECT id FROM feed_sources WHERE enabled = 1")}
        finally:
            conn.close()
        for source, (label, endpoint, kind) in KASPERSKY_FEEDS.items():
            if source not in enabled or (not force and not _due(source, 3600) and source in kaspersky_sources(token)):
                continue
            name = f"Kaspersky · {label}"
            results[source] = _run_feed_refresh(
                source, name, lambda: _refresh_kaspersky_feed(source, name, endpoint, kind, token)
            )
    return results


def _refresh_kaspersky_feed(source: str, name: str, endpoint: str, kind: str, token: str) -> dict:
    url = _kaspersky_url(endpoint)
    ok, data = _get(url, auth=("api_token", token), cap=32 * 1024 * 1024)
    if ok:
        values = set()
        for line in data.decode("utf-8-sig", "replace").splitlines():
            value = line.strip().lower().rstrip(".")
            if kind == "ip":
                try:
                    values.add(str(ipaddress.ip_address(value)))
                except ValueError:
                    continue
            elif _valid_domain(value):
                values.add(value)
        if values:
            metadata = {"Feed synced (UTC)": now_iso() + "Z"}
            indicators = [(kind, value, value, "", "", "", "", metadata) for value in values]
            result = _replace_dataset(source, name, url, indicators, [])
            if result.get("ok"):
                _mark_kaspersky(source, _kaspersky_scope(token))
            return result
        data = "Feed contained no valid indicators"
    if data in ("HTTP 401", "HTTP 403"):  # the stored records end with the access
        _mark_kaspersky(source, "denied")
    _mark_failed(source, name, str(data))
    return {"ok": False, "reason": data}


def refresh_openphish(force: bool = False) -> dict:
    """The only place that downloads OpenPhish. One download fills the index of the OpenPhish source and the
    reputation feed with the same address."""
    import phish_feeds
    result = phish_feeds.refresh_openphish(force=force)
    _copy_openphish(result)
    return result


def _openphish_rows(conn) -> list:
    import phish_feeds
    return [dict(r) for r in conn.execute("SELECT * FROM feed_sources") if phish_feeds.is_openphish_url(r["source_url"])]


def _copy_openphish(result: dict) -> None:
    """Brings the reputation feed to the version that phish_feeds holds."""
    import phish_feeds
    init_db()
    conn = connect()
    try:
        rows = [r for r in _openphish_rows(conn) if r["enabled"]]
    finally:
        conn.close()
    outcome = result.get("outcome")
    for row in rows:
        if outcome in ("failed", "invalid"):
            _mark_failed(row["id"], row["name"], str(result.get("reason") or ""))
        elif outcome == "ok" or outcome != "skipped" and not row["record_count"] or result.get("reason") == "fresh" and not row["record_count"]:
            found = [("url", r["url"], r["key"].lower(), row["category_override"] or "", "", "", "", {}) for r in phish_feeds.snapshot_records()]
            if found or outcome == "ok":
                _replace_dataset(row["id"], row["name"], row["source_url"], found, [])
        elif outcome == "not_modified":
            conn = connect()
            try:
                conn.execute("UPDATE feed_sources SET last_success = ?, last_attempt = ?, status = 'healthy', error = '' WHERE id = ?", (now_iso(), now_iso(), row["id"]))
                conn.commit()
            finally:
                conn.close()


def refresh_due(force: bool = False) -> dict:
    """Refresh every stale feed (background scheduler entry point)."""
    init_db()
    results = {}
    cins_url, cins_token = _cins_env()
    
    # 1. Hardcoded / specialized feeds
    jobs = [
        ("et_open", lambda: refresh_et_open(force=force)),
        ("spamhaus", lambda: refresh_spamhaus(force=force)),
        ("cins", lambda: refresh_cins(cins_url, cins_token, force=force)),
        ("blocklist", lambda: refresh_blocklist(force=force)),
        ("tor", lambda: refresh_tor(force=force)),
        ("stevenblack", lambda: refresh_stevenblack(force=force)),
        ("destroylist", lambda: refresh_destroylist(force=force)),
        ("c2intel", lambda: refresh_c2intel(force=force)),
        ("openphish", lambda: refresh_openphish(force=force)),
        ("threatbook_artex", lambda: refresh_threatbook_artex(force=force)),
        ("threatbook_csai", lambda: refresh_threatbook_csai(force=force)),
        ("offensive_agency", lambda: refresh_offensive_agency(force=force)),
        ("offensive_ai_intel", lambda: refresh_offensive_ai_intel(force=force)),
        ("netapi_ip_active", lambda: refresh_netapi_feed("netapi_ip_active", force=force)),
        ("netapi_ip_historical", lambda: refresh_netapi_feed("netapi_ip_historical", force=force)),
        ("netapi_domains_active", lambda: refresh_netapi_feed("netapi_domains_active", force=force)),
        ("netapi_domains_historical", lambda: refresh_netapi_feed("netapi_domains_historical", force=force)),
        ("netapi_top1m", lambda: refresh_netapi_feed("netapi_top1m", force=force)),
    ]
    for name, fn in jobs:
        # Check if enabled in DB
        conn = connect()
        row = conn.execute("SELECT name, enabled FROM feed_sources WHERE id = ?", (name,)).fetchone()
        conn.close()
        # Default to enabled if not in DB, but if it is in DB and enabled=0, skip it
        if row and row['enabled'] == 0:
            results[name] = {"ok": True, "reason": "disabled"}
            continue
        results[name] = _run_feed_refresh(name, row['name'] if row else name, fn)
            
    # 2. Dynamic feeds from DB
    conn = connect()
    dynamic_feeds = conn.execute("SELECT * FROM feed_sources WHERE is_dynamic = 1 AND enabled = 1").fetchall()
    conn.close()
    
    import phish_feeds
    for df in dynamic_feeds:
        if phish_feeds.is_openphish_url(df["source_url"]):
            continue  # filled by the OpenPhish job above
        name = df['id']
        results[name] = _run_feed_refresh(
            name, df['name'], lambda: refresh_generic_feed(
                source_id=name,
                name=df['name'],
                url=df['source_url'],
                itype=df['indicator_type'],
                category=df['category_override'],
                force=force
            )
        )
            
    results.update(refresh_kaspersky_feeds(force=force))
    return results


def unique_indicator_count() -> int:
    """Count distinct normalized indicators across feed_indicators and feed_networks."""
    conn = connect()
    try:
        if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
            init_db()
        n1 = conn.execute("SELECT COUNT(DISTINCT normalized_value) FROM feed_indicators").fetchone()[0]
        n2 = conn.execute("SELECT COUNT(DISTINCT COALESCE(NULLIF(cidr, ''), asn)) FROM feed_networks").fetchone()[0]
        return int(n1 or 0) + int(n2 or 0)
    finally:
        conn.close()


def browse_indicators(
    q: str = "",
    source: str = "",
    indicator_type: str = "",
    category: str = "",
    since: str = "",
    until: str = "",
    limit: int = 50,
    offset: int = 0,
    tip_key: str = "",
) -> dict:
    """Local-only paginated browser over reputation_feeds.db (feed_indicators + feed_networks)."""
    hidden = sorted(set(KASPERSKY_FEEDS) - kaspersky_sources(tip_key))
    not_hidden = f" AND source NOT IN ({','.join('?' for _ in hidden)})" if hidden else ""
    conn = connect()
    try:
        if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
            init_db()
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        q_clean = (q or "").strip().lower()
        src_clean = (source or "").strip()
        type_clean = (indicator_type or "").strip().lower()
        cat_clean = (category or "").strip().lower()
        since_clean = (since or "").strip()
        until_clean = (until or "").strip()

        # Build union CTE over feed_indicators + feed_networks preserving per-source rows
        clauses, args = [], []
        if q_clean:
            clauses.append("(instr(lower(u.indicator), ?) > 0 OR instr(lower(u.normalized_value), ?) > 0 OR instr(lower(u.category), ?) > 0 OR instr(lower(u.source_name), ?) > 0)")
            args.extend([q_clean] * 4)
        if hidden:
            clauses.append(f"u.source NOT IN ({','.join('?' for _ in hidden)})")
            args.extend(hidden)
        if src_clean:
            clauses.append("u.source = ?")
            args.append(src_clean)
        if type_clean:
            clauses.append("lower(u.indicator_type) = ?")
            args.append(type_clean)
        if cat_clean:
            clauses.append("instr(lower(u.category), ?) > 0")
            args.append(cat_clean)
        if since_clean:
            clauses.append("COALESCE(NULLIF(u.last_seen, ''), u.synced_at) >= ?")
            args.append(since_clean)
        if until_clean:
            clauses.append("COALESCE(NULLIF(u.last_seen, ''), u.synced_at) <= ?")
            args.append(until_clean)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""

        cte = """
            WITH unified AS (
                SELECT i.value AS indicator, i.normalized_value AS normalized_value, i.indicator_type AS indicator_type,
                       i.source AS source, COALESCE(s.name, i.source) AS source_name, s.source_url AS source_url,
                       COALESCE(i.category, '') AS category, COALESCE(i.confidence, '') AS confidence,
                       COALESCE(i.first_seen, '') AS first_seen, COALESCE(i.last_seen, '') AS last_seen,
                       COALESCE(s.last_success, '') AS synced_at, COALESCE(i.metadata_json, '{}') AS metadata_json
                FROM feed_indicators i
                LEFT JOIN feed_sources s ON s.id = i.source
                UNION ALL
                SELECT COALESCE(NULLIF(n.cidr, ''), n.asn) AS indicator,
                       lower(COALESCE(NULLIF(n.cidr, ''), n.asn)) AS normalized_value,
                       CASE WHEN n.cidr <> '' THEN 'cidr' ELSE 'asn' END AS indicator_type,
                       n.source AS source, COALESCE(s.name, n.source) AS source_name, s.source_url AS source_url,
                       COALESCE(n.category, '') AS category, '' AS confidence,
                       '' AS first_seen, '' AS last_seen,
                       COALESCE(s.last_success, '') AS synced_at, COALESCE(n.metadata_json, '{}') AS metadata_json
                FROM feed_networks n
                LEFT JOIN feed_sources s ON s.id = n.source
            )
        """
        total = conn.execute(f"{cte} SELECT COUNT(*) FROM unified u{where}", args).fetchone()[0]
        rows = conn.execute(
            f"{cte} SELECT u.* FROM unified u{where} ORDER BY COALESCE(NULLIF(u.last_seen, ''), u.synced_at) DESC, u.indicator ASC LIMIT ? OFFSET ?",
            args + [limit, offset],
        ).fetchall()

        norm_vals = list({r["normalized_value"] for r in rows if r["normalized_value"]})
        feed_counts = {}
        if norm_vals:
            ph = ",".join("?" for _ in norm_vals)
            for r in conn.execute(
                f"""SELECT normalized_value, COUNT(DISTINCT source) AS cnt FROM (
                        SELECT normalized_value, source FROM feed_indicators WHERE normalized_value IN ({ph}){not_hidden}
                        UNION ALL
                        SELECT lower(COALESCE(NULLIF(cidr, ''), asn)) AS normalized_value, source FROM feed_networks
                        WHERE lower(COALESCE(NULLIF(cidr, ''), asn)) IN ({ph})
                    ) GROUP BY normalized_value""",
                norm_vals + hidden + norm_vals,
            ).fetchall():
                feed_counts[r["normalized_value"]] = int(r["cnt"])

        import phish_feeds
        items = []
        for r in rows:
            try:
                meta = json.loads(r["metadata_json"] or "{}")
            except Exception:
                meta = {}
            fc = feed_counts.get(r["normalized_value"], 1)
            restricted = phish_feeds.is_openphish_url(r["source_url"] or "")
            items.append({
                "indicator": r["indicator"],
                "normalized_value": r["normalized_value"],
                "indicator_type": r["indicator_type"],
                "source": r["source"],
                "source_name": r["source_name"],
                "category": r["category"],
                "confidence": r["confidence"],
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "synced_at": r["synced_at"],
                "metadata": meta,
                "feed_count": fc,
                "corroboration_note": f"Listed in {fc} feed{'s' if fc != 1 else ''} — multiple listings do not confirm independent corroboration.",
                "license_status": "restricted" if restricted else "not_stated",
                "export_blocked": phish_feeds.LICENSE_NOTE if restricted else "",
            })
        return {
            "total": int(total or 0),
            "unique_indicators": unique_indicator_count(),
            "limit": limit,
            "offset": offset,
            "items": items,
        }
    finally:
        conn.close()


def indicator_detail(value: str, tip_key: str = "") -> dict:
    """Return all per-source rows for a normalized indicator without collapsing conflicting classifications."""
    norm = (value or "").strip().lower()
    if not norm:
        return {"indicator": "", "sources": [], "feed_count": 0}
    hidden = set(KASPERSKY_FEEDS) - kaspersky_sources(tip_key)
    conn = connect()
    try:
        if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
            init_db()
        rows = conn.execute(
            """SELECT i.value AS indicator, i.normalized_value, i.indicator_type, i.source,
                      COALESCE(s.name, i.source) AS source_name, s.source_url, i.category, i.confidence,
                      i.first_seen, i.last_seen, COALESCE(s.last_success, '') AS synced_at, i.metadata_json
               FROM feed_indicators i LEFT JOIN feed_sources s ON s.id = i.source
               WHERE i.normalized_value = ?
               UNION ALL
               SELECT COALESCE(NULLIF(n.cidr, ''), n.asn) AS indicator,
                      lower(COALESCE(NULLIF(n.cidr, ''), n.asn)) AS normalized_value,
                      CASE WHEN n.cidr <> '' THEN 'cidr' ELSE 'asn' END AS indicator_type,
                      n.source, COALESCE(s.name, n.source) AS source_name, s.source_url, n.category, '' AS confidence,
                      '' AS first_seen, '' AS last_seen, COALESCE(s.last_success, '') AS synced_at, n.metadata_json
               FROM feed_networks n LEFT JOIN feed_sources s ON s.id = n.source
               WHERE lower(COALESCE(NULLIF(n.cidr, ''), n.asn)) = ?""",
            (norm, norm),
        ).fetchall()
        rows = [r for r in rows if r["source"] not in hidden]
    finally:
        conn.close()
    import phish_feeds
    sources = []
    for r in rows:
        try:
            meta = json.loads(r["metadata_json"] or "{}")
        except Exception:
            meta = {}
        restricted = phish_feeds.is_openphish_url(r["source_url"] or "")
        sources.append({
            "indicator": r["indicator"],
            "indicator_type": r["indicator_type"],
            "source": r["source"],
            "source_name": r["source_name"],
            "category": r["category"] or "",
            "confidence": r["confidence"] or "",
            "first_seen": r["first_seen"] or "",
            "last_seen": r["last_seen"] or "",
            "synced_at": r["synced_at"] or "",
            "metadata": meta,
            "license_status": "restricted" if restricted else "not_stated",
            "export_blocked": phish_feeds.LICENSE_NOTE if restricted else "",
        })
    distinct_cats = sorted({s["category"] for s in sources if s["category"]})
    return {
        "indicator": sources[0]["indicator"] if sources else value,
        "normalized_value": norm,
        "feed_count": len({s["source"] for s in sources}),
        "has_conflicting_categories": len(distinct_cats) > 1,
        "categories": distinct_cats,
        "corroboration_note": f"Listed in {len({s['source'] for s in sources})} feed(s) — multiple listings do not confirm independent corroboration.",
        "sources": sources,
    }


def refresh_single_feed(feed_id: str, force: bool = True) -> dict:
    """Admin-triggered manual refresh for a single enabled built-in or dynamic feed."""
    fid = (feed_id or "").strip()
    if not fid:
        return {"ok": False, "status": 400, "reason": "Feed ID is required."}
    conn = connect()
    try:
        row = conn.execute("SELECT * FROM feed_sources WHERE id = ?", (fid,)).fetchone()
    finally:
        conn.close()
    if not row:
        return {"ok": False, "status": 404, "reason": "Feed source not found."}
    if not row["enabled"]:
        return {"ok": False, "status": 409, "reason": "Enable this feed before refreshing it."}
    builtin = {
        "et_open": lambda: refresh_et_open(force=force),
        "spamhaus": lambda: refresh_spamhaus(force=force),
        "cins": lambda: refresh_cins(force=force),
        "blocklist": lambda: refresh_blocklist(force=force),
        "tor": lambda: refresh_tor(force=force),
        "stevenblack": lambda: refresh_stevenblack(force=force),
        "threatbook_artex": lambda: refresh_threatbook_artex(force=force),
        "threatbook_csai": lambda: refresh_threatbook_csai(force=force),
        "offensive_agency": lambda: refresh_offensive_agency(force=force),
        "offensive_ai_intel": lambda: refresh_offensive_ai_intel(force=force),
    }
    if fid in builtin:
        return _run_feed_refresh(fid, row["name"], builtin[fid])
    if fid.startswith("netapi_"):
        return _run_feed_refresh(fid, row["name"], lambda: refresh_netapi_feed(fid, force=force))
    if row["is_dynamic"]:
        return _run_feed_refresh(
            fid,
            row["name"],
            lambda: refresh_generic_feed(
                source_id=fid,
                name=row["name"],
                url=row["source_url"],
                itype=row["indicator_type"],
                category=row["category_override"],
                force=force,
            ),
        )
    return {"ok": False, "status": 400, "reason": "Manual single-feed refresh is not supported for this feed type."}
