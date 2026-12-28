"""Centralized NetAPI threat intelligence & passive domain/IP enrichment provider for MANTIS.

Single source of truth for:
  - Free NetAPI threat intelligence feeds & targeted endpoints (no API token required):
      * Active attacking IPs:          /api2/?method=compromised&dataset_type=ip&format=jsonl
      * Historical attacking IPs:      /api2/?method=compromised&dataset_type=ip-all&format=jsonl
      * Compromised domains:           /api2/?method=compromised&dataset_type=url&format=jsonl
      * Historical compromised domains:/api2/?method=compromised&dataset_type=url-all
      * Individual reputation check:   /api-json/?method=compromised-check&value=VALUE
      * Newly registered domains:      /api-json/?method=search-new&q=KEYWORD
      * Compromised domains by TLD:    /api2/?method=compromised-zone&zone_tld=TLD
      * Top 1M domains (contextual):   /netapi_top1mln.csv
  - Authenticated enrichment endpoints (optional Bearer token; free account gives 50 lookups/day):
      * Domain enrichment:             /api-json/?method=lookup-domain&domain=DOMAIN
      * Reverse IP lookup:             /api-json/?method=lookup-ip&ip=IP
      * Account & tier limits:         /api-json/?method=me
  - Local SQLite persistence inside `reputation_feeds.db` (shared across Today's Intelligence,
    IOC Search, Data Feeds, Vulnerability Intelligence, Malware & Tools, Infra Search,
    MANTIS AI, and TI Case Manager) with atomic sync, deduplication, and last-known-good safety.

Attribution: NetAPI / NetAPI Nightwatch (https://netapi.com) — CC BY 4.0.
"""
from __future__ import annotations

import csv
import datetime
import email.utils
import hashlib
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from collections import Counter, defaultdict
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from urllib.parse import urlencode, urlparse

import requests

logger = logging.getLogger("mantis.netapi")

NETAPI_BASE_URL = "https://netapi.com"
NETAPI_DOCS_URL = "https://netapi.com/help/api/"
NETAPI_COMPROMISED_IPS_URL = "https://netapi.com/compromised-ips/"
NETAPI_COMPROMISED_DOMAINS_URL = "https://netapi.com/compromised-domains/"
NETAPI_ATTRIBUTION = "NetAPI Nightwatch (https://netapi.com) — CC BY 4.0"
NETAPI_LICENSE = "CC BY 4.0"
NETAPI_USER_AGENT = "MANTIS-NetAPI/1.0"

# Canonical Data Feeds IDs registered in feed_intel.py / reputation_feeds.db
FEED_IP_ACTIVE = "netapi_ip_active"
FEED_IP_HISTORICAL = "netapi_ip_historical"
FEED_DOMAINS_ACTIVE = "netapi_domains_active"
FEED_DOMAINS_HISTORICAL = "netapi_domains_historical"
FEED_TOP1M = "netapi_top1m"

NETAPI_FEED_IDS = (
    FEED_IP_ACTIVE,
    FEED_IP_HISTORICAL,
    FEED_DOMAINS_ACTIVE,
    FEED_DOMAINS_HISTORICAL,
    FEED_TOP1M,
)

NETAPI_FEED_URLS = {
    FEED_IP_ACTIVE: f"{NETAPI_BASE_URL}/api2/?method=compromised&dataset_type=ip&format=jsonl",
    FEED_IP_HISTORICAL: f"{NETAPI_BASE_URL}/api2/?method=compromised&dataset_type=ip-all&format=jsonl",
    FEED_DOMAINS_ACTIVE: f"{NETAPI_BASE_URL}/api2/?method=compromised&dataset_type=url&format=jsonl",
    FEED_DOMAINS_HISTORICAL: f"{NETAPI_BASE_URL}/api2/?method=compromised&dataset_type=url-all",
    FEED_TOP1M: f"{NETAPI_BASE_URL}/netapi_top1mln.csv",
}

NETAPI_FEED_LABELS = {
    FEED_IP_ACTIVE: "NetAPI Nightwatch — Active Attacking IPs",
    FEED_IP_HISTORICAL: "NetAPI Nightwatch — Historical Attacking IPs",
    FEED_DOMAINS_ACTIVE: "NetAPI — Compromised Domains",
    FEED_DOMAINS_HISTORICAL: "NetAPI — Historical Compromised Domains",
    FEED_TOP1M: "NetAPI — Top 1M Domains",
}

NETAPI_FEED_INTERVALS = {
    FEED_IP_ACTIVE: 3600,             # Hourly
    FEED_IP_HISTORICAL: 3600,         # Hourly
    FEED_DOMAINS_ACTIVE: 24 * 3600,   # Daily
    FEED_DOMAINS_HISTORICAL: 24 * 3600,  # Daily
    FEED_TOP1M: 24 * 3600,            # Daily (optional)
}

# Domain threat classifications preserved verbatim from NetAPI
DOMAIN_THREAT_CLASSIFICATIONS = {
    "cert-polska": {
        "label": "CERT Polska Phishing List",
        "kind": "phishing",
        "description": "Phishing domain confirmed by CERT Polska.",
    },
    "sinkhole-ns": {
        "label": "Malware Sinkhole Nameserver",
        "kind": "malware_sinkhole",
        "description": "Domain pointing to a known malware sinkhole nameserver.",
    },
    "related-phishing": {
        "label": "Related Phishing Infrastructure",
        "kind": "related_phishing",
        "description": "Domain associated with phishing infrastructure (co-located/related; requires analyst verification).",
    },
}

CATEGORY_LABELS = {
    "A": "Malware / Infection Activity",
    "B": "Credential / Password Guessing",
    "C": "Service & Web Exploits",
    "D": "Form / Mail Spam",
}

CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
MITRE_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.IGNORECASE)
DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", re.IGNORECASE)

# SQLite schema extension added inside reputation_feeds.db
NETAPI_SCHEMA = """
CREATE TABLE IF NOT EXISTS netapi_ips (
    ip TEXT PRIMARY KEY,
    is_active INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    category TEXT DEFAULT '',
    top_threat TEXT DEFAULT '',
    country TEXT DEFAULT '',
    asn INTEGER DEFAULT 0,
    as_name TEXT DEFAULT '',
    sensors INTEGER DEFAULT 0,
    threats_json TEXT DEFAULT '[]',
    synced_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_netapi_ips_active ON netapi_ips(is_active);
CREATE INDEX IF NOT EXISTS idx_netapi_ips_last_seen ON netapi_ips(last_seen);
CREATE INDEX IF NOT EXISTS idx_netapi_ips_first_seen ON netapi_ips(first_seen);
CREATE INDEX IF NOT EXISTS idx_netapi_ips_country ON netapi_ips(country);
CREATE INDEX IF NOT EXISTS idx_netapi_ips_asn ON netapi_ips(asn);

CREATE TABLE IF NOT EXISTS netapi_ip_threats (
    ip TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    threat_name TEXT DEFAULT '',
    family TEXT DEFAULT '',
    cve TEXT DEFAULT '',
    mitre_json TEXT DEFAULT '[]',
    first_seen TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    days INTEGER DEFAULT 0,
    is_active INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ip, threat_type)
);
CREATE INDEX IF NOT EXISTS idx_netapi_threats_type ON netapi_ip_threats(threat_type);
CREATE INDEX IF NOT EXISTS idx_netapi_threats_family ON netapi_ip_threats(family);
CREATE INDEX IF NOT EXISTS idx_netapi_threats_last ON netapi_ip_threats(last_seen);
CREATE INDEX IF NOT EXISTS idx_netapi_threats_active ON netapi_ip_threats(is_active);

CREATE TABLE IF NOT EXISTS netapi_cve_index (
    cve TEXT NOT NULL,
    ip TEXT NOT NULL,
    threat_type TEXT NOT NULL,
    threat_name TEXT DEFAULT '',
    family TEXT DEFAULT '',
    mitre_json TEXT DEFAULT '[]',
    first_seen TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    is_active INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (cve, ip, threat_type)
);
CREATE INDEX IF NOT EXISTS idx_netapi_cve_lookup ON netapi_cve_index(cve, last_seen);
CREATE INDEX IF NOT EXISTS idx_netapi_cve_ip ON netapi_cve_index(ip);

CREATE TABLE IF NOT EXISTS netapi_domains (
    domain TEXT PRIMARY KEY,
    is_active INTEGER NOT NULL DEFAULT 0,
    threat_type TEXT DEFAULT '',
    evidence TEXT DEFAULT '',
    first_seen TEXT DEFAULT '',
    last_seen TEXT DEFAULT '',
    synced_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_netapi_domains_active ON netapi_domains(is_active);
CREATE INDEX IF NOT EXISTS idx_netapi_domains_type ON netapi_domains(threat_type);

CREATE TABLE IF NOT EXISTS netapi_top1m (
    domain TEXT PRIMARY KEY,
    rank INTEGER NOT NULL,
    synced_at TEXT DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_netapi_top1m_rank ON netapi_top1m(rank);

CREATE TABLE IF NOT EXISTS netapi_sync_meta (
    feed_id TEXT PRIMARY KEY,
    last_attempted TEXT DEFAULT '',
    last_succeeded TEXT DEFAULT '',
    feed_updated_at TEXT DEFAULT '',
    status TEXT DEFAULT 'never',
    error TEXT DEFAULT '',
    indicator_count INTEGER DEFAULT 0,
    added_count INTEGER DEFAULT 0,
    updated_count INTEGER DEFAULT 0,
    expired_count INTEGER DEFAULT 0,
    partial INTEGER DEFAULT 0,
    coverage_note TEXT DEFAULT ''
);
"""

# ---------------------------------------------------------------------------
# Thread-safe caching, single-flight deduplication & per-feed sync locks
# ---------------------------------------------------------------------------

_CACHE_LOCK = threading.Lock()
_RESPONSE_CACHE: Dict[str, Tuple[float, Dict[str, Any]]] = {}
_INFLIGHT_LOCK = threading.Lock()
_INFLIGHT_EVENTS: Dict[str, threading.Event] = {}
_FEED_SYNC_LOCKS: Dict[str, threading.Lock] = {fid: threading.Lock() for fid in NETAPI_FEED_IDS}
_RATE_LOCK = threading.Lock()
_LAST_REQUEST_TS = 0.0
_MIN_REQUEST_INTERVAL = 0.12  # gentle spacing to avoid bursting free endpoints

_HTTP_SESSION = requests.Session()
_HTTP_SESSION.headers.update({"User-Agent": NETAPI_USER_AGENT})


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _utc_iso(dt: Optional[datetime.datetime] = None) -> str:
    d = dt or _utc_now()
    return d.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_iso(ts: str) -> Optional[datetime.datetime]:
    raw = str(ts or "").strip()
    if not raw:
        return None
    if raw.endswith(" UTC"):
        raw = raw[:-4].strip().replace(" ", "T") + "Z"
    elif len(raw) == 10 and raw[4] == "-" and raw[7] == "-":
        raw = raw + "T00:00:00Z"
    try:
        dt = datetime.datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.astimezone(datetime.timezone.utc)
    except ValueError:
        return None


def _parse_http_last_modified(header_val: str) -> str:
    if not header_val:
        return ""
    try:
        dt = email.utils.parsedate_to_datetime(header_val)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return _utc_iso(dt.astimezone(datetime.timezone.utc))
    except Exception:
        return str(header_val).strip()


def _earlier_ts(a: str, b: str) -> str:
    if not a:
        return b
    if not b:
        return a
    da, db = _parse_iso(a), _parse_iso(b)
    if da and db:
        return a if da <= db else b
    return min(a, b)


def _later_ts(a: str, b: str) -> str:
    if not a:
        return b
    if not b:
        return a
    da, db = _parse_iso(a), _parse_iso(b)
    if da and db:
        return a if da >= db else b
    return max(a, b)


def _owner(token: str) -> str:
    """Whose answers these are: token and analyst, neither readable."""
    from intel_query import _key_owner
    return _key_owner(token or "")


def resolve_netapi_token(explicit_token: str = "") -> str:
    """The token of the analyst, or the token of the server when analysts may use it (MANTIS_NETAPI_SHARED_KEY on a Team Server)."""
    from intel_query import provider_server_key
    return (explicit_token or "").strip() or provider_server_key("netapi")


def _feed_token() -> str:
    """The token of the server for its own feed downloads. No analyst takes part in them."""
    return next(((os.environ.get(name) or "").strip() for name in ("NETAPI_API_KEY", "MANTIS_NETAPI_KEY", "IOCINTEL_NETAPI_KEY") if (os.environ.get(name) or "").strip()), "")


_MOST_BYTES, _MOST_SECONDS, _MOST_CACHED = 5 * 1024 * 1024, 40, 2048


class _TooLarge(Exception):
    pass


def _read_json(resp: requests.Response) -> Optional[Dict[str, Any]]:
    """The body as an object, or None. Reading stops at a size and a time."""
    body, until = bytearray(), time.monotonic() + _MOST_SECONDS
    try:
        for chunk in resp.iter_content(65536):
            body.extend(chunk)
            if len(body) > _MOST_BYTES:
                raise _TooLarge()
            if time.monotonic() > until:
                raise requests.exceptions.Timeout()
    finally:
        resp.close()
    try:
        parsed = json.loads(bytes(body))
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _is_valid_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address((value or "").strip()), ipaddress.IPv4Address)
    except ValueError:
        return False


def _normalize_domain(value: str) -> str:
    s = (value or "").strip().lower().rstrip(".")
    if "://" in s:
        try:
            s = (urlparse(s).hostname or "").strip().lower().rstrip(".")
        except Exception:
            return ""
    if "/" in s:
        s = s.split("/", 1)[0]
    if ":" in s and not _is_valid_ipv4(s):
        s = s.split(":", 1)[0]
    if not s or _is_valid_ipv4(s) or not DOMAIN_RE.match(s):
        return ""
    return s


def _extract_cves(raw_cve: Any) -> List[str]:
    if not raw_cve:
        return []
    if isinstance(raw_cve, list):
        text = " ".join(str(x) for x in raw_cve if x)
    else:
        text = str(raw_cve)
    found = [m.upper() for m in CVE_RE.findall(text)]
    return list(dict.fromkeys(found))


def _extract_mitre(raw_mitre: Any) -> List[str]:
    if not raw_mitre:
        return []
    if isinstance(raw_mitre, list):
        text = " ".join(str(x) for x in raw_mitre if x)
    else:
        text = str(raw_mitre)
    found = [m.upper() for m in MITRE_RE.findall(text)]
    return list(dict.fromkeys(found))


def _set_stage(feed_id: str, stage: Optional[str]) -> None:
    try:
        import feed_intel
        with feed_intel._sync_stages_lock:
            if stage:
                feed_intel._sync_stages[feed_id] = stage
            else:
                feed_intel._sync_stages.pop(feed_id, None)
    except Exception:
        pass


def _db_connect(db_path: str = "") -> sqlite3.Connection:
    import feed_intel
    conn = feed_intel.connect(db_path or feed_intel.FEED_DB_PATH)
    init_netapi_tables(conn)
    return conn


def init_netapi_tables(conn: Optional[sqlite3.Connection] = None, db_path: str = "") -> None:
    """Backward-compatible migration adding NetAPI indexed tables to reputation_feeds.db."""
    own = conn is None
    if own:
        import feed_intel
        conn = feed_intel.connect(db_path or feed_intel.FEED_DB_PATH)
    try:
        conn.executescript(NETAPI_SCHEMA)
        if own:
            conn.commit()
    finally:
        if own:
            conn.close()


# ---------------------------------------------------------------------------
# Shared HTTP Request Engine (rate limiting, retries, single-flight cache)
# ---------------------------------------------------------------------------

def _wait_rate_slot() -> None:
    global _LAST_REQUEST_TS
    with _RATE_LOCK:
        now = time.monotonic()
        delta = _MIN_REQUEST_INTERVAL - (now - _LAST_REQUEST_TS)
        if delta > 0:
            time.sleep(delta)
        _LAST_REQUEST_TS = time.monotonic()


def _parse_retry_after(resp: requests.Response, body: Optional[Dict[str, Any]] = None) -> int:
    hdr = (resp.headers.get("Retry-After") or "").strip()
    if hdr.isdigit():
        return max(1, min(int(hdr), 300))
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict) and str(err.get("retry_after") or "").isdigit():
            return max(1, min(int(err["retry_after"]), 300))
    return 0


def _http_get_json(
    path: str,
    params: Optional[Dict[str, Any]] = None,
    *,
    token: str = "",
    timeout: int = 15,
    cache_ttl: int = 300,
    max_retries: int = 2,
    valid: Optional[Callable[[Dict[str, Any]], bool]] = None,
) -> Dict[str, Any]:
    """Perform a GET against NetAPI JSON endpoints with caching, single-flight, and normalized errors."""
    clean_params = {k: v for k, v in (params or {}).items() if v is not None and v != ""}
    tok = resolve_netapi_token(token)
    cache_key = f"json|{path}|{urlencode(sorted(clean_params.items()))}|{_owner(tok)}"

    # Check TTL cache first
    if cache_ttl > 0:
        with _CACHE_LOCK:
            hit = _RESPONSE_CACHE.get(cache_key)
            if hit and time.monotonic() < hit[0]:
                out = dict(hit[1])
                out["cached"] = True
                return out

    # Single-flight coordination to prevent duplicate simultaneous outbound calls
    wait_event = None
    with _INFLIGHT_LOCK:
        existing_ev = _INFLIGHT_EVENTS.get(cache_key)
        if existing_ev is not None:
            wait_event = existing_ev
        else:
            my_event = threading.Event()
            _INFLIGHT_EVENTS[cache_key] = my_event

    if wait_event is not None:
        wait_event.wait(timeout=max(5, timeout + 5))
        if cache_ttl > 0:
            with _CACHE_LOCK:
                hit = _RESPONSE_CACHE.get(cache_key)
                if hit and time.monotonic() < hit[0]:
                    out = dict(hit[1])
                    out["cached"] = True
                    return out

    url = f"{NETAPI_BASE_URL}{path}"
    headers = {"Accept": "application/json", "User-Agent": NETAPI_USER_AGENT}
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    result: Dict[str, Any] = {"ok": False, "status": "provider_unavailable", "http_status": 0, "error": "Unknown error"}
    try:
        for attempt in range(max_retries + 1):
            _wait_rate_slot()
            try:
                resp = _HTTP_SESSION.get(url, params=clean_params, headers=headers, timeout=timeout, verify=True, stream=True)
                parsed = _read_json(resp)
            except _TooLarge:
                result = {"ok": False, "status": "provider_unavailable", "http_status": 0, "error_code": "too_large", "error": "NetAPI sent an answer that is larger than MANTIS reads. Its records are unknown."}
                break
            except requests.exceptions.Timeout:
                if attempt < max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                result = {
                    "ok": False,
                    "status": "provider_unavailable",
                    "http_status": 0,
                    "error_code": "timeout",
                    "error": "NetAPI request timed out. Its records are unknown.",
                }
                break
            except requests.exceptions.RequestException:
                if attempt < max_retries:
                    time.sleep(0.5 * (attempt + 1))
                    continue
                result = {
                    "ok": False,
                    "status": "provider_unavailable",
                    "http_status": 0,
                    "error_code": "network",
                    "error": "NetAPI could not be reached.",
                }
                break

            code = resp.status_code

            if code == 200:
                if parsed is None or valid and not valid(parsed):
                    result = {
                        "ok": False,
                        "status": "provider_unavailable",
                        "http_status": 200,
                        "error_code": "provider",
                        "error": "NetAPI sent an answer in an unexpected form. Its records are unknown.",
                    }
                else:
                    result = {
                        "ok": True,
                        "status": "ok",
                        "http_status": 200,
                        "data": parsed,
                        "cached": False,
                        "last_modified": _parse_http_last_modified(resp.headers.get("Last-Modified", "")),
                    }
                break

            err_obj = (parsed or {}).get("error") if isinstance(parsed, dict) else None
            err_code = str(err_obj.get("code") or "") if isinstance(err_obj, dict) else ""
            err_msg = str(err_obj.get("message") or "").strip() if isinstance(err_obj, dict) else ""
            # A message of the provider can quote the request, so it is shortened and never holds the token.
            err_msg = re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", err_msg.replace(tok, "[removed]") if tok else err_msg)).strip()[:200]
            meaning = {401: "did not accept the API token", 402: "has no balance left for this request, quota exceeded", 403: "denied access. The token or its plan does not cover this request", 429: "rate limit exceeded"}.get(code, "answered with an error")
            err_msg = f"NetAPI {meaning} (HTTP {code}).{f' NetAPI answered: {err_msg}' if err_msg else ''}"

            if code == 400:
                result = {
                    "ok": False,
                    "status": "invalid_query",
                    "http_status": 400,
                    "error_code": err_code or "bad_request",
                    "error": err_msg,
                }
                break
            if code == 401:
                result = {
                    "ok": False,
                    "status": "auth_required",
                    "http_status": 401,
                    "error_code": err_code or "missing_token",
                    "error": err_msg or "NetAPI API token required.",
                }
                break
            if code == 403:
                result = {
                    "ok": False,
                    "status": "auth_required",
                    "http_status": 403,
                    "error_code": err_code or "forbidden",
                    "error": err_msg or "NetAPI token rejected or plan insufficient.",
                }
                break
            if code == 404:
                result = {
                    "ok": True,
                    "status": "no_data",
                    "http_status": 404,
                    "error_code": err_code or "not_found",
                    "data": parsed or {},
                    "cached": False,
                }
                break
            if code == 429:
                retry_after = _parse_retry_after(resp, parsed)
                result = {
                    "ok": False,
                    "status": "rate_limited",
                    "http_status": 429,
                    "error_code": err_code or "rate_limited",
                    "retry_after": retry_after,
                    "error": err_msg or "NetAPI rate limit reached.",
                }
                break
            if code >= 500:
                retry_after = _parse_retry_after(resp, parsed)
                if attempt < max_retries:
                    time.sleep(min(retry_after or (0.8 * (attempt + 1)), 3.0))
                    continue
                result = {
                    "ok": False,
                    "status": "provider_unavailable",
                    "http_status": code,
                    "error_code": err_code or f"http_{code}",
                    "retry_after": retry_after,
                    "error": err_msg or f"NetAPI service unavailable (HTTP {code}).",
                }
                break

            result = {
                "ok": False,
                "status": "provider_unavailable",
                "http_status": code,
                "error_code": err_code or f"http_{code}",
                "error": err_msg,
            }
            break

        # Cache successful responses (never cache 429/5xx/network errors)
        if cache_ttl > 0 and result.get("ok"):
            with _CACHE_LOCK:
                now_m = time.monotonic()
                if len(_RESPONSE_CACHE) >= _MOST_CACHED:
                    for k in [k for k, (exp, _) in _RESPONSE_CACHE.items() if exp <= now_m]:
                        _RESPONSE_CACHE.pop(k, None)
                    while len(_RESPONSE_CACHE) >= _MOST_CACHED:
                        _RESPONSE_CACHE.pop(next(iter(_RESPONSE_CACHE)))
                result["collected_at"] = _utc_iso()
                _RESPONSE_CACHE[cache_key] = (time.monotonic() + cache_ttl, dict(result))
        return result
    finally:
        if wait_event is None:
            with _INFLIGHT_LOCK:
                ev = _INFLIGHT_EVENTS.pop(cache_key, None)
                if ev is not None:
                    ev.set()


def clear_response_cache() -> None:
    with _CACHE_LOCK:
        _RESPONSE_CACHE.clear()


# ---------------------------------------------------------------------------
# Bounded Streaming Downloader for Bulk Feeds
# ---------------------------------------------------------------------------

def _stream_lines_bounded(
    url: str,
    *,
    token: str = "",
    connect_timeout: int = 12,
    read_timeout: int = 30,
    max_seconds: int = 120,
    max_bytes: int = 160 * 1024 * 1024,
    max_lines: int = 1_200_000,
    on_line: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Stream a NetAPI bulk feed with strict time/byte/line bounds.

    Explicitly distinguishes complete retrieval vs partial/interrupted retrieval so
    a timed-out or truncated stream is NEVER treated as a complete snapshot.
    """
    headers = {"User-Agent": NETAPI_USER_AGENT}
    tok = (token or "").strip() or _feed_token()
    if tok:
        headers["Authorization"] = f"Bearer {tok}"

    started = time.monotonic()
    bytes_read = 0
    lines_read = 0
    malformed_lines = 0
    partial = False
    partial_reason = ""
    last_modified = ""

    try:
        resp = _HTTP_SESSION.get(
            url,
            headers=headers,
            timeout=(connect_timeout, read_timeout),
            stream=True,
            verify=True,
        )
    except requests.exceptions.Timeout:
        return {"ok": False, "partial": False, "error": "Feed download timed out before receiving headers."}
    except requests.exceptions.RequestException as exc:
        return {"ok": False, "partial": False, "error": f"Feed download failed: {exc}"}

    try:
        if resp.status_code == 429:
            ra = _parse_retry_after(resp)
            return {
                "ok": False,
                "partial": False,
                "http_status": 429,
                "retry_after": ra,
                "error": f"NetAPI rate limited (HTTP 429){f'; retry after {ra}s' if ra else ''}.",
            }
        if resp.status_code >= 400:
            snippet = (resp.text or "")[:200]
            return {
                "ok": False,
                "partial": False,
                "http_status": resp.status_code,
                "error": f"NetAPI feed returned HTTP {resp.status_code}: {snippet}",
            }

        last_modified = _parse_http_last_modified(resp.headers.get("Last-Modified", ""))
        for raw in resp.iter_lines(chunk_size=65536, decode_unicode=False):
            if time.monotonic() - started > max_seconds:
                partial = True
                partial_reason = f"Stream exceeded {max_seconds}s time budget after {lines_read} lines."
                break
            if raw is None:
                continue
            bytes_read += len(raw) + 1
            if bytes_read > max_bytes:
                partial = True
                partial_reason = f"Stream exceeded {max_bytes // (1024 * 1024)} MB cap after {lines_read} lines."
                break
            lines_read += 1
            if lines_read > max_lines:
                partial = True
                partial_reason = f"Stream exceeded {max_lines} line cap."
                break
            try:
                line = raw.decode("utf-8", errors="replace").strip()
            except Exception:
                malformed_lines += 1
                continue
            if not line:
                continue
            if on_line is not None:
                try:
                    on_line(line)
                except Exception:
                    malformed_lines += 1
    except requests.exceptions.Timeout:
        partial = True
        partial_reason = f"Stream read timed out after {lines_read} lines."
    except requests.exceptions.RequestException as exc:
        partial = True
        partial_reason = f"Stream interrupted after {lines_read} lines: {exc}"
    finally:
        resp.close()

    return {
        "ok": not partial and lines_read > 0,
        "partial": partial,
        "partial_reason": partial_reason,
        "lines_read": lines_read,
        "bytes_read": bytes_read,
        "malformed_lines": malformed_lines,
        "last_modified": last_modified,
        "elapsed_seconds": round(time.monotonic() - started, 2),
        "error": partial_reason if partial else ("" if lines_read > 0 else "Feed returned an empty response."),
    }


# ---------------------------------------------------------------------------
# Bulk Feed Synchronization (Atomic, Deduplicated, Last-Known-Good Safe)
# ---------------------------------------------------------------------------

def _update_sync_meta(
    conn: sqlite3.Connection,
    feed_id: str,
    *,
    last_attempted: str,
    last_succeeded: Optional[str] = None,
    feed_updated_at: Optional[str] = None,
    status: str = "ok",
    error: str = "",
    indicator_count: Optional[int] = None,
    added_count: int = 0,
    updated_count: int = 0,
    expired_count: int = 0,
    partial: bool = False,
    coverage_note: str = "",
) -> None:
    row = conn.execute("SELECT * FROM netapi_sync_meta WHERE feed_id = ?", (feed_id,)).fetchone()
    prev_succ = row["last_succeeded"] if row else ""
    prev_upd = row["feed_updated_at"] if row else ""
    prev_cnt = row["indicator_count"] if row else 0
    conn.execute(
        """
        INSERT INTO netapi_sync_meta(
            feed_id, last_attempted, last_succeeded, feed_updated_at, status, error,
            indicator_count, added_count, updated_count, expired_count, partial, coverage_note
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(feed_id) DO UPDATE SET
            last_attempted=excluded.last_attempted,
            last_succeeded=excluded.last_succeeded,
            feed_updated_at=excluded.feed_updated_at,
            status=excluded.status,
            error=excluded.error,
            indicator_count=excluded.indicator_count,
            added_count=excluded.added_count,
            updated_count=excluded.updated_count,
            expired_count=excluded.expired_count,
            partial=excluded.partial,
            coverage_note=excluded.coverage_note
        """,
        (
            feed_id,
            last_attempted,
            last_succeeded if last_succeeded is not None else prev_succ,
            feed_updated_at if feed_updated_at else prev_upd,
            status,
            error[:500],
            indicator_count if indicator_count is not None else prev_cnt,
            added_count,
            updated_count,
            expired_count,
            1 if partial else 0,
            coverage_note,
        ),
    )


def _normalize_ip_record(obj: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    ip = str(obj.get("ip") or "").strip()
    if not _is_valid_ipv4(ip):
        return None
    raw_threats = obj.get("threats") if isinstance(obj.get("threats"), list) else []
    threats: List[Dict[str, Any]] = []
    for t in raw_threats:
        if not isinstance(t, dict):
            continue
        ttype = str(t.get("type") or "").strip()
        tname = str(t.get("name") or ttype).strip()
        if not ttype and not tname:
            continue
        threats.append({
            "type": ttype or tname.lower().replace(" ", "-"),
            "name": tname,
            "family": str(t.get("family") or "").strip(),
            "cve": str(t.get("cve") or "").strip() if t.get("cve") else "",
            "cves": _extract_cves(t.get("cve")),
            "mitre": _extract_mitre(t.get("mitre")),
            "first": str(t.get("first") or "").strip(),
            "last": str(t.get("last") or "").strip(),
            "days": int(t.get("days") or 0) if str(t.get("days") or "0").isdigit() else 0,
        })
    return {
        "ip": ip,
        "first_seen": str(obj.get("first_seen") or "").strip(),
        "last_seen": str(obj.get("last_seen") or "").strip(),
        "category": str(obj.get("category") or "").strip().upper(),
        "top_threat": str(obj.get("top_threat") or "").strip(),
        "country": str(obj.get("country") or "").strip().upper(),
        "asn": int(obj.get("asn") or 0) if str(obj.get("asn") or "0").isdigit() else 0,
        "as_name": str(obj.get("as_name") or "").strip(),
        "sensors": int(obj.get("sensors") or 0) if str(obj.get("sensors") or "0").isdigit() else 0,
        "threats": threats,
    }


def _merge_threats(existing: List[Dict[str, Any]], incoming: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_type: Dict[str, Dict[str, Any]] = {}
    for item in existing:
        ttype = str(item.get("type") or "").strip()
        if ttype:
            by_type[ttype] = dict(item)
    for item in incoming:
        ttype = str(item.get("type") or "").strip()
        if not ttype:
            continue
        if ttype not in by_type:
            by_type[ttype] = dict(item)
        else:
            prev = by_type[ttype]
            prev["name"] = item.get("name") or prev.get("name") or ttype
            prev["family"] = item.get("family") or prev.get("family") or ""
            merged_cves = list(dict.fromkeys((prev.get("cves") or _extract_cves(prev.get("cve"))) + (item.get("cves") or _extract_cves(item.get("cve")))))
            prev["cves"] = merged_cves
            prev["cve"] = ", ".join(merged_cves)
            prev["mitre"] = list(dict.fromkeys((prev.get("mitre") or []) + (item.get("mitre") or [])))
            prev["first"] = _earlier_ts(prev.get("first", ""), item.get("first", ""))
            prev["last"] = _later_ts(prev.get("last", ""), item.get("last", ""))
            prev["days"] = max(int(prev.get("days") or 0), int(item.get("days") or 0))
    return list(by_type.values())


def sync_ip_feed(
    feed_id: str = FEED_IP_ACTIVE,
    *,
    force: bool = False,
    token: str = "",
    db_path: str = "",
    max_seconds: int = 120,
) -> Dict[str, Any]:
    """Synchronize NetAPI Active (48h) or Historical (30d) IP feed atomically.

    Deduplicates overlapping IPs between active and historical feeds in `netapi_ips`:
    - `FEED_IP_ACTIVE` sets `is_active=1` for all IPs in the 48h feed and marks previously
      active IPs absent from the new 48h snapshot as `is_active=0` (preserving historical data).
    - `FEED_IP_HISTORICAL` upserts historical IPs with `is_active=0` unless already active,
      merging threats and preserving earliest `first_seen` / latest `last_seen`.
    - Failed or partial downloads NEVER overwrite last-known-good tables.
    """
    if feed_id not in (FEED_IP_ACTIVE, FEED_IP_HISTORICAL):
        raise ValueError(f"Unsupported IP feed_id: {feed_id}")

    import feed_intel

    lock = _FEED_SYNC_LOCKS[feed_id]
    if not lock.acquire(blocking=False):
        return {"ok": True, "skipped": True, "reason": "sync_already_in_progress", "feed_id": feed_id}

    attempted_at = _utc_iso()
    is_active_feed = (feed_id == FEED_IP_ACTIVE)
    url = NETAPI_FEED_URLS[feed_id]
    label = NETAPI_FEED_LABELS[feed_id]

    try:
        if not force and not db_path:
            if not feed_intel._due(feed_id, NETAPI_FEED_INTERVALS[feed_id]):
                return {"ok": True, "skipped": True, "reason": "not_due", "feed_id": feed_id}

        _set_stage(feed_id, "downloading")
        records: Dict[str, Dict[str, Any]] = {}
        parse_errors = 0

        def _handle_line(line: str) -> None:
            nonlocal parse_errors
            if line.startswith("#"):
                return
            try:
                obj = json.loads(line)
            except ValueError:
                parse_errors += 1
                return
            if not isinstance(obj, dict):
                parse_errors += 1
                return
            rec = _normalize_ip_record(obj)
            if not rec:
                parse_errors += 1
                return
            ip = rec["ip"]
            if ip in records:
                prev = records[ip]
                prev["first_seen"] = _earlier_ts(prev["first_seen"], rec["first_seen"])
                prev["last_seen"] = _later_ts(prev["last_seen"], rec["last_seen"])
                prev["sensors"] = max(prev["sensors"], rec["sensors"])
                prev["threats"] = _merge_threats(prev["threats"], rec["threats"])
            else:
                records[ip] = rec

        stream_res = _stream_lines_bounded(
            url,
            token=token,
            max_seconds=max_seconds,
            max_bytes=180 * 1024 * 1024,
            max_lines=600_000,
            on_line=_handle_line,
        )

        # Reject partial or failed downloads — NEVER corrupt last-known-good snapshot!
        if not stream_res.get("ok") or stream_res.get("partial") or not records:
            err = stream_res.get("error") or "No valid IP records parsed from NetAPI feed."
            conn = _db_connect(db_path)
            try:
                _update_sync_meta(
                    conn,
                    feed_id,
                    last_attempted=attempted_at,
                    status="partial" if stream_res.get("partial") else "error",
                    error=err,
                    partial=bool(stream_res.get("partial")),
                )
                conn.commit()
            finally:
                conn.close()
            if not db_path:
                feed_intel._mark_failed(feed_id, label, err)
            return {
                "ok": False,
                "partial": bool(stream_res.get("partial")),
                "feed_id": feed_id,
                "error": err,
                "parsed_before_abort": len(records),
                "parse_errors": parse_errors,
            }

        _set_stage(feed_id, "processing")
        now_str = _utc_iso()
        conn = _db_connect(db_path)
        added = 0
        updated = 0
        expired = 0
        try:
            existing_rows = {
                r["ip"]: dict(r)
                for r in conn.execute("SELECT ip, is_active, first_seen, last_seen, threats_json FROM netapi_ips")
            }

            # Collapse guard: if we already had >100 active IPs and new snapshot dropped >90%, abort safely
            prev_active_count = sum(1 for r in existing_rows.values() if r["is_active"] == 1)
            if is_active_feed and prev_active_count > 100 and len(records) < prev_active_count // 10:
                err = f"Collapse guard tripped: new active IP snapshot ({len(records)}) < 10% of previous ({prev_active_count})."
                _update_sync_meta(conn, feed_id, last_attempted=attempted_at, status="error", error=err)
                conn.commit()
                if not db_path:
                    feed_intel._mark_failed(feed_id, label, err)
                return {"ok": False, "feed_id": feed_id, "error": err}

            conn.execute("BEGIN IMMEDIATE")

            if is_active_feed:
                # Expire previously active IPs that are no longer in the 48h active window (keep as historical!)
                to_expire = [ip for ip, r in existing_rows.items() if r["is_active"] == 1 and ip not in records]
                expired = len(to_expire)
                if to_expire:
                    conn.executemany("UPDATE netapi_ips SET is_active = 0 WHERE ip = ?", [(ip,) for ip in to_expire])
                    conn.executemany("UPDATE netapi_ip_threats SET is_active = 0 WHERE ip = ?", [(ip,) for ip in to_expire])
                    conn.executemany("UPDATE netapi_cve_index SET is_active = 0 WHERE ip = ?", [(ip,) for ip in to_expire])

            ip_batch = []
            threat_batch = []
            cve_batch = []
            ips_to_refresh_threats = []

            for ip, rec in records.items():
                prev = existing_rows.get(ip)
                if prev is None:
                    added += 1
                    merged_threats = rec["threats"]
                    first_seen = rec["first_seen"]
                    last_seen = rec["last_seen"]
                    active_flag = 1 if is_active_feed else 0
                else:
                    updated += 1
                    try:
                        prev_threats = json.loads(prev["threats_json"] or "[]")
                    except ValueError:
                        prev_threats = []
                    merged_threats = _merge_threats(prev_threats, rec["threats"])
                    first_seen = _earlier_ts(prev["first_seen"], rec["first_seen"])
                    last_seen = _later_ts(prev["last_seen"], rec["last_seen"])
                    active_flag = 1 if (is_active_feed or prev["is_active"] == 1) else 0

                ip_batch.append((
                    ip,
                    active_flag,
                    first_seen,
                    last_seen,
                    rec["category"],
                    rec["top_threat"],
                    rec["country"],
                    rec["asn"],
                    rec["as_name"],
                    rec["sensors"],
                    json.dumps(merged_threats, separators=(",", ":")),
                    now_str,
                ))
                ips_to_refresh_threats.append((ip,))
                for t in merged_threats:
                    mitre_json = json.dumps(t.get("mitre") or [], separators=(",", ":"))
                    cve_str = t.get("cve") or ""
                    threat_batch.append((
                        ip,
                        t["type"],
                        t.get("name") or t["type"],
                        t.get("family") or "",
                        cve_str,
                        mitre_json,
                        t.get("first") or first_seen,
                        t.get("last") or last_seen,
                        int(t.get("days") or 0),
                        active_flag,
                    ))
                    for cve_id in (t.get("cves") or _extract_cves(cve_str)):
                        cve_batch.append((
                            cve_id,
                            ip,
                            t["type"],
                            t.get("name") or t["type"],
                            t.get("family") or "",
                            mitre_json,
                            t.get("first") or first_seen,
                            t.get("last") or last_seen,
                            active_flag,
                        ))

            conn.executemany(
                """
                INSERT INTO netapi_ips(
                    ip, is_active, first_seen, last_seen, category, top_threat,
                    country, asn, as_name, sensors, threats_json, synced_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(ip) DO UPDATE SET
                    is_active=excluded.is_active,
                    first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen,
                    category=CASE WHEN excluded.category <> '' THEN excluded.category ELSE netapi_ips.category END,
                    top_threat=CASE WHEN excluded.top_threat <> '' THEN excluded.top_threat ELSE netapi_ips.top_threat END,
                    country=CASE WHEN excluded.country <> '' THEN excluded.country ELSE netapi_ips.country END,
                    asn=CASE WHEN excluded.asn > 0 THEN excluded.asn ELSE netapi_ips.asn END,
                    as_name=CASE WHEN excluded.as_name <> '' THEN excluded.as_name ELSE netapi_ips.as_name END,
                    sensors=MAX(netapi_ips.sensors, excluded.sensors),
                    threats_json=excluded.threats_json,
                    synced_at=excluded.synced_at
                """,
                ip_batch,
            )

            # Prune old threat rows for updated IPs and reinsert merged threat/CVE rows
            conn.executemany("DELETE FROM netapi_ip_threats WHERE ip = ?", ips_to_refresh_threats)
            conn.executemany("DELETE FROM netapi_cve_index WHERE ip = ?", ips_to_refresh_threats)
            if threat_batch:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO netapi_ip_threats(
                        ip, threat_type, threat_name, family, cve, mitre_json,
                        first_seen, last_seen, days, is_active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    threat_batch,
                )
            if cve_batch:
                conn.executemany(
                    """
                    INSERT OR REPLACE INTO netapi_cve_index(
                        cve, ip, threat_type, threat_name, family, mitre_json,
                        first_seen, last_seen, is_active
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    cve_batch,
                )

            _update_sync_meta(
                conn,
                feed_id,
                last_attempted=attempted_at,
                last_succeeded=now_str,
                feed_updated_at=stream_res.get("last_modified") or "",
                status="ok",
                error="",
                indicator_count=len(records),
                added_count=added,
                updated_count=updated,
                expired_count=expired,
                partial=False,
                coverage_note="Last 48 hours active honeypot feed (updated hourly)" if is_active_feed else "Rolling 30-day historical honeypot feed (updated hourly)",
            )
            conn.commit()
        finally:
            conn.close()

        # Sync into feed_intel's feed_sources / feed_indicators for Data Feeds table & export
        if not db_path:
            if is_active_feed:
                feed_indicators = [
                    (
                        "ip",
                        rec["ip"],
                        rec["ip"],
                        rec["top_threat"] or CATEGORY_LABELS.get(rec["category"], "honeypot-attacker"),
                        rec["top_threat"],
                        rec["first_seen"],
                        rec["last_seen"],
                        {
                            "category": rec["category"],
                            "country": rec["country"],
                            "asn": rec["asn"],
                            "as_name": rec["as_name"],
                            "sensors": rec["sensors"],
                            "attribution": NETAPI_ATTRIBUTION,
                        },
                    )
                    for rec in records.values()
                ]
                feed_intel._replace_dataset(feed_id, label, url, feed_indicators, [])
            else:
                # For historical IPs, avoid duplicating active IPs in feed_indicators; record source count/status cleanly
                conn2 = feed_intel.connect()
                try:
                    ts = feed_intel.now_iso()
                    conn2.execute(
                        "UPDATE feed_sources SET name=?, source_url=?, last_attempt=?, last_success=?, status='ok', error='', record_count=? WHERE id=?",
                        (label, url, ts, ts, len(records), feed_id),
                    )
                    conn2.commit()
                finally:
                    conn2.close()

        return {
            "ok": True,
            "feed_id": feed_id,
            "indicator_count": len(records),
            "added": added,
            "updated": updated,
            "expired": expired,
            "parse_errors": parse_errors,
            "feed_updated_at": stream_res.get("last_modified") or "",
            "synced_at": now_str,
        }
    finally:
        _set_stage(feed_id, None)
        lock.release()


def sync_domain_feed(
    feed_id: str = FEED_DOMAINS_ACTIVE,
    *,
    force: bool = False,
    token: str = "",
    db_path: str = "",
    max_seconds: int = 120,
) -> Dict[str, Any]:
    """Synchronize NetAPI Active (`url`, JSONL) or Historical (`url-all`, plain text) compromised domains."""
    if feed_id not in (FEED_DOMAINS_ACTIVE, FEED_DOMAINS_HISTORICAL):
        raise ValueError(f"Unsupported domain feed_id: {feed_id}")

    import feed_intel

    lock = _FEED_SYNC_LOCKS[feed_id]
    if not lock.acquire(blocking=False):
        return {"ok": True, "skipped": True, "reason": "sync_already_in_progress", "feed_id": feed_id}

    attempted_at = _utc_iso()
    is_active_feed = (feed_id == FEED_DOMAINS_ACTIVE)
    url = NETAPI_FEED_URLS[feed_id]
    label = NETAPI_FEED_LABELS[feed_id]

    try:
        if not force and not db_path:
            if not feed_intel._due(feed_id, NETAPI_FEED_INTERVALS[feed_id]):
                return {"ok": True, "skipped": True, "reason": "not_due", "feed_id": feed_id}

        _set_stage(feed_id, "downloading")
        records: Dict[str, Dict[str, str]] = {}
        parse_errors = 0

        def _handle_line(line: str) -> None:
            nonlocal parse_errors
            if line.startswith("#"):
                return
            if is_active_feed:
                try:
                    obj = json.loads(line)
                except ValueError:
                    parse_errors += 1
                    return
                if not isinstance(obj, dict):
                    parse_errors += 1
                    return
                dom = _normalize_domain(str(obj.get("domain") or ""))
                if not dom:
                    parse_errors += 1
                    return
                records[dom] = {
                    "domain": dom,
                    "threat_type": str(obj.get("threat_type") or "").strip(),
                    "evidence": str(obj.get("evidence") or "").strip(),
                    "first_seen": str(obj.get("first_seen") or "").strip(),
                    "last_seen": str(obj.get("last_seen") or "").strip(),
                }
            else:
                # url-all is plain-text one domain per line (do NOT fabricate missing metadata!)
                dom = _normalize_domain(line.split()[0] if line else "")
                if not dom:
                    parse_errors += 1
                    return
                records[dom] = {
                    "domain": dom,
                    "threat_type": "",
                    "evidence": "",
                    "first_seen": "",
                    "last_seen": "",
                }

        stream_res = _stream_lines_bounded(
            url,
            token=token,
            max_seconds=max_seconds,
            max_bytes=160 * 1024 * 1024,
            max_lines=1_200_000,
            on_line=_handle_line,
        )

        if not stream_res.get("ok") or stream_res.get("partial") or not records:
            err = stream_res.get("error") or "No valid domain records parsed from NetAPI feed."
            conn = _db_connect(db_path)
            try:
                _update_sync_meta(
                    conn,
                    feed_id,
                    last_attempted=attempted_at,
                    status="partial" if stream_res.get("partial") else "error",
                    error=err,
                    partial=bool(stream_res.get("partial")),
                )
                conn.commit()
            finally:
                conn.close()
            if not db_path:
                feed_intel._mark_failed(feed_id, label, err)
            return {
                "ok": False,
                "partial": bool(stream_res.get("partial")),
                "feed_id": feed_id,
                "error": err,
                "parse_errors": parse_errors,
            }

        _set_stage(feed_id, "processing")
        now_str = _utc_iso()
        conn = _db_connect(db_path)
        added = 0
        updated = 0
        expired = 0
        try:
            existing_rows = {
                r["domain"]: dict(r)
                for r in conn.execute("SELECT domain, is_active, threat_type, evidence, first_seen, last_seen FROM netapi_domains")
            }

            prev_active_count = sum(1 for r in existing_rows.values() if r["is_active"] == 1)
            if is_active_feed and prev_active_count > 100 and len(records) < prev_active_count // 10:
                err = f"Collapse guard tripped: new active domain snapshot ({len(records)}) < 10% of previous ({prev_active_count})."
                _update_sync_meta(conn, feed_id, last_attempted=attempted_at, status="error", error=err)
                conn.commit()
                if not db_path:
                    feed_intel._mark_failed(feed_id, label, err)
                return {"ok": False, "feed_id": feed_id, "error": err}

            conn.execute("BEGIN IMMEDIATE")
            if is_active_feed:
                to_expire = [d for d, r in existing_rows.items() if r["is_active"] == 1 and d not in records]
                expired = len(to_expire)
                if to_expire:
                    conn.executemany("UPDATE netapi_domains SET is_active = 0 WHERE domain = ?", [(d,) for d in to_expire])

            batch = []
            for dom, rec in records.items():
                prev = existing_rows.get(dom)
                if prev is None:
                    added += 1
                    active_flag = 1 if is_active_feed else 0
                    ttype = rec["threat_type"]
                    evid = rec["evidence"]
                    first_s = rec["first_seen"]
                    last_s = rec["last_seen"]
                else:
                    updated += 1
                    active_flag = 1 if (is_active_feed or prev["is_active"] == 1) else 0
                    ttype = rec["threat_type"] or prev["threat_type"] or ""
                    evid = rec["evidence"] or prev["evidence"] or ""
                    first_s = _earlier_ts(prev["first_seen"], rec["first_seen"])
                    last_s = _later_ts(prev["last_seen"], rec["last_seen"])
                batch.append((dom, active_flag, ttype, evid, first_s, last_s, now_str))

            conn.executemany(
                """
                INSERT INTO netapi_domains(domain, is_active, threat_type, evidence, first_seen, last_seen, synced_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    is_active=excluded.is_active,
                    threat_type=excluded.threat_type,
                    evidence=excluded.evidence,
                    first_seen=excluded.first_seen,
                    last_seen=excluded.last_seen,
                    synced_at=excluded.synced_at
                """,
                batch,
            )
            _update_sync_meta(
                conn,
                feed_id,
                last_attempted=attempted_at,
                last_succeeded=now_str,
                feed_updated_at=stream_res.get("last_modified") or "",
                status="ok",
                error="",
                indicator_count=len(records),
                added_count=added,
                updated_count=updated,
                expired_count=expired,
                partial=False,
                coverage_note="Current compromised domains feed (updated daily)" if is_active_feed else "Historical compromised domains list (plain domain names only; updated daily)",
            )
            conn.commit()
        finally:
            conn.close()

        if not db_path:
            if is_active_feed:
                feed_indicators = [
                    (
                        "domain",
                        rec["domain"],
                        rec["domain"],
                        rec["threat_type"] or "compromised-domain",
                        rec["threat_type"],
                        rec["first_seen"],
                        rec["last_seen"],
                        {
                            "threat_type": rec["threat_type"],
                            "evidence": rec["evidence"],
                            "attribution": NETAPI_ATTRIBUTION,
                        },
                    )
                    for rec in records.values()
                ]
                feed_intel._replace_dataset(feed_id, label, url, feed_indicators, [])
            else:
                conn2 = feed_intel.connect()
                try:
                    ts = feed_intel.now_iso()
                    conn2.execute(
                        "UPDATE feed_sources SET name=?, source_url=?, last_attempt=?, last_success=?, status='ok', error='', record_count=? WHERE id=?",
                        (label, url, ts, ts, len(records), feed_id),
                    )
                    conn2.commit()
                finally:
                    conn2.close()

        return {
            "ok": True,
            "feed_id": feed_id,
            "indicator_count": len(records),
            "added": added,
            "updated": updated,
            "expired": expired,
            "parse_errors": parse_errors,
            "feed_updated_at": stream_res.get("last_modified") or "",
            "synced_at": now_str,
        }
    finally:
        _set_stage(feed_id, None)
        lock.release()


def sync_top1m_feed(
    *,
    force: bool = False,
    token: str = "",
    db_path: str = "",
    max_seconds: int = 120,
) -> Dict[str, Any]:
    """Synchronize NetAPI Top 1M Domains into `netapi_top1m` (strictly separate from malicious feeds)."""
    import feed_intel

    feed_id = FEED_TOP1M
    lock = _FEED_SYNC_LOCKS[feed_id]
    if not lock.acquire(blocking=False):
        return {"ok": True, "skipped": True, "reason": "sync_already_in_progress", "feed_id": feed_id}

    attempted_at = _utc_iso()
    url = NETAPI_FEED_URLS[feed_id]
    label = NETAPI_FEED_LABELS[feed_id]

    try:
        if not force and not db_path:
            if not feed_intel._due(feed_id, NETAPI_FEED_INTERVALS[feed_id]):
                return {"ok": True, "skipped": True, "reason": "not_due", "feed_id": feed_id}

        _set_stage(feed_id, "downloading")
        rows: List[Tuple[str, int]] = []
        parse_errors = 0

        def _handle_line(line: str) -> None:
            nonlocal parse_errors
            if line.lower().startswith("netapi_rank") or line.startswith("#"):
                return
            parts = line.split(",", 1)
            if len(parts) != 2:
                parse_errors += 1
                return
            rank_s, dom_s = parts[0].strip(), parts[1].strip()
            if not rank_s.isdigit():
                parse_errors += 1
                return
            dom = _normalize_domain(dom_s)
            if not dom:
                parse_errors += 1
                return
            rows.append((dom, int(rank_s)))

        stream_res = _stream_lines_bounded(
            url,
            token=token,
            max_seconds=max_seconds,
            max_bytes=80 * 1024 * 1024,
            max_lines=1_050_000,
            on_line=_handle_line,
        )

        if not stream_res.get("ok") or stream_res.get("partial") or not rows:
            err = stream_res.get("error") or "No valid Top 1M CSV entries parsed."
            conn = _db_connect(db_path)
            try:
                _update_sync_meta(
                    conn,
                    feed_id,
                    last_attempted=attempted_at,
                    status="partial" if stream_res.get("partial") else "error",
                    error=err,
                    partial=bool(stream_res.get("partial")),
                )
                conn.commit()
            finally:
                conn.close()
            if not db_path:
                feed_intel._mark_failed(feed_id, label, err)
            return {"ok": False, "partial": bool(stream_res.get("partial")), "feed_id": feed_id, "error": err}

        _set_stage(feed_id, "processing")
        now_str = _utc_iso()
        conn = _db_connect(db_path)
        try:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("DELETE FROM netapi_top1m")
            conn.executemany(
                "INSERT OR REPLACE INTO netapi_top1m(domain, rank, synced_at) VALUES (?, ?, ?)",
                [(dom, rank, now_str) for dom, rank in rows],
            )
            _update_sync_meta(
                conn,
                feed_id,
                last_attempted=attempted_at,
                last_succeeded=now_str,
                feed_updated_at=stream_res.get("last_modified") or "",
                status="ok",
                error="",
                indicator_count=len(rows),
                added_count=len(rows),
                partial=False,
                coverage_note="Contextual popularity ranking only (NOT a benign allowlist or malicious feed).",
            )
            conn.commit()
        finally:
            conn.close()

        # Update feed_sources status WITHOUT inserting into malicious feed_indicators!
        if not db_path:
            conn2 = feed_intel.connect()
            try:
                ts = feed_intel.now_iso()
                conn2.execute(
                    "UPDATE feed_sources SET name=?, source_url=?, last_attempt=?, last_success=?, status='ok', error='', record_count=? WHERE id=?",
                    (label, url, ts, ts, len(rows), feed_id),
                )
                conn2.commit()
            finally:
                conn2.close()

        return {
            "ok": True,
            "feed_id": feed_id,
            "indicator_count": len(rows),
            "parse_errors": parse_errors,
            "feed_updated_at": stream_res.get("last_modified") or "",
            "synced_at": now_str,
        }
    finally:
        _set_stage(feed_id, None)
        lock.release()


def sync_feed(feed_id: str, *, force: bool = False, token: str = "", db_path: str = "") -> Dict[str, Any]:
    if feed_id in (FEED_IP_ACTIVE, FEED_IP_HISTORICAL):
        return sync_ip_feed(feed_id, force=force, token=token, db_path=db_path)
    if feed_id in (FEED_DOMAINS_ACTIVE, FEED_DOMAINS_HISTORICAL):
        return sync_domain_feed(feed_id, force=force, token=token, db_path=db_path)
    if feed_id == FEED_TOP1M:
        return sync_top1m_feed(force=force, token=token, db_path=db_path)
    raise ValueError(f"Unknown NetAPI feed_id: {feed_id}")


def get_sync_status(db_path: str = "") -> Dict[str, Any]:
    conn = _db_connect(db_path)
    try:
        rows = {r["feed_id"]: dict(r) for r in conn.execute("SELECT * FROM netapi_sync_meta")}
        feeds = {}
        for fid in NETAPI_FEED_IDS:
            meta = rows.get(fid) or {}
            feeds[fid] = {
                "feed_id": fid,
                "name": NETAPI_FEED_LABELS[fid],
                "source_url": NETAPI_FEED_URLS[fid],
                "interval_seconds": NETAPI_FEED_INTERVALS[fid],
                "last_attempted": meta.get("last_attempted") or "",
                "last_succeeded": meta.get("last_succeeded") or "",
                "feed_updated_at": meta.get("feed_updated_at") or "",
                "status": meta.get("status") or "never",
                "error": meta.get("error") or "",
                "indicator_count": int(meta.get("indicator_count") or 0),
                "added_count": int(meta.get("added_count") or 0),
                "updated_count": int(meta.get("updated_count") or 0),
                "expired_count": int(meta.get("expired_count") or 0),
                "partial": bool(meta.get("partial")),
                "coverage_note": meta.get("coverage_note") or "",
                "attribution": NETAPI_ATTRIBUTION,
            }
        return {"feeds": feeds, "attribution": NETAPI_ATTRIBUTION, "license": NETAPI_LICENSE}
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Free & Authenticated Targeted API Methods
# ---------------------------------------------------------------------------

def compromised_check(value: str, *, token: str = "") -> Dict[str, Any]:
    """Free reputation check via `/api-json/?method=compromised-check&value=...`."""
    clean = (value or "").strip()
    if not clean:
        return {"ok": False, "status": "invalid_query", "error": "Value is required."}
    res = _http_get_json("/api-json/", {"method": "compromised-check", "value": clean}, token=token, cache_ttl=300, valid=lambda d: isinstance(d.get("listed_now"), bool))
    if not res.get("ok"):
        return res
    data = res.get("data") or {}
    if not isinstance(data.get("listed_now"), bool) or not isinstance(data.get("listed_ever", False), bool):
        return {"ok": False, "status": "provider_unavailable", "error_code": "provider", "error": "NetAPI sent an answer in an unexpected form. The listing is unknown."}
    listed_now, listed_ever = data["listed_now"], bool(data.get("listed_ever"))
    matched_value = data.get("matched_value") or ""
    if listed_now:
        match_status = "matched"
    elif listed_ever:
        match_status = "historical_match"
    else:
        match_status = "no_match"
    return {
        "ok": True,
        "status": match_status,
        "cached": bool(res.get("cached")),
        "collected_at": res.get("collected_at") or "",
        "value": data.get("value") or clean,
        "type": data.get("type") or "",
        "listed_now": listed_now,
        "listed_ever": listed_ever,
        "matched_value": matched_value,
        "parent_domain_match": bool(
            data.get("type") == "domain"
            and matched_value
            and matched_value.lower() != (data.get("value") or clean).lower()
        ),
        "first_seen": data.get("first_seen") or "",
        "last_seen": data.get("last_seen") or "",
        "block_reason": data.get("block_reason") or "",
        "threat_type": data.get("threat_type") or "",
        "registrar": data.get("registrar"),
        "note": data.get("note") or "",
        "lists": data.get("lists") or {},
        "source": data.get("source") or NETAPI_ATTRIBUTION,
    }


def search_new_domains(
    keyword: str,
    *,
    days: int = 7,
    match: str = "contains",
    tld: str = "",
    limit: int = 50,
    token: str = "",
) -> Dict[str, Any]:
    """Free newly registered domain search via `/api-json/?method=search-new`."""
    q = (keyword or "").strip()
    if len(q) < 4:
        return {
            "ok": False,
            "status": "invalid_query",
            "error_code": "query_too_short",
            "error": "NetAPI searches new domains for keywords of at least 4 characters.",
            "lookup_status": "not_applicable",
            "note": "NetAPI searches new domains for keywords of at least 4 characters.",
            "query": q,
            "results": [],
            "count": 0,
        }
    clamped_days = max(1, min(int(days or 7), 7))
    clean_match = "starts" if str(match or "").strip().lower() == "starts" else "contains"
    clean_tld = re.sub(r"[^a-z0-9-]", "", (tld or "").strip().lower().lstrip("."))
    clamped_limit = max(1, min(int(limit or 50), 100))

    params: Dict[str, Any] = {
        "method": "search-new",
        "q": q,
        "days": clamped_days,
        "match": clean_match,
        "limit": clamped_limit,
    }
    if clean_tld:
        params["tld"] = clean_tld

    res = _http_get_json("/api-json/", params, token=token, cache_ttl=300, valid=lambda d: isinstance(d.get("results"), list))
    if not res.get("ok"):
        return {
            "ok": False,
            "status": res.get("status", "provider_unavailable"),
            "http_status": res.get("http_status", 0),
            "error_code": res.get("error_code", ""),
            "retry_after": res.get("retry_after", 0),
            "error": res.get("error", "NetAPI search-new failed."),
            "query": q,
            "results": [],
            "count": 0,
        }
    data = res.get("data") or {}
    raw_results = data.get("results")
    if not isinstance(raw_results, list):
        return {"ok": False, "status": "provider_unavailable", "error_code": "provider", "error": "NetAPI sent an answer in an unexpected form. Its records are unknown.", "query": q, "results": [], "count": 0}
    normalized = []
    for item in raw_results:
        if not isinstance(item, dict):
            continue
        dom = _normalize_domain(str(item.get("domain") or ""))
        if not dom:
            continue
        normalized.append({
            "domain": dom,
            "tld": str(item.get("tld") or dom.rsplit(".", 1)[-1]),
            "added_on": str(item.get("added_on") or ""),
            "classification": "newly_registered_lead",
            "classification_note": "Newly registered domain lead — not confirmed phishing or malicious.",
        })
    return {
        "ok": True,
        "status": "matched" if normalized else "no_match",
        "cached": bool(res.get("cached")),
        "query": data.get("query") or q,
        "match": data.get("match") or clean_match,
        "days": int(data.get("days") or clamped_days),
        "since": str(data.get("since") or ""),
        "tld": data.get("tld") or (clean_tld or None),
        "count": len(normalized),
        "truncated": bool(data.get("truncated")),
        "results": normalized,
        "collected_at": res.get("collected_at") or "",
        **({} if normalized else {"lookup_status": "no_records", "note": f"NetAPI has no domain with this keyword that was registered in the last {clamped_days} days."}),
        "classification": "newly_registered_lead",
        "disclaimer": "Results are newly registered domain leads, not confirmed phishing or malicious domains.",
        "attribution": NETAPI_ATTRIBUTION,
    }


def compromised_zone(tld: str, *, limit: int = 200, token: str = "") -> Dict[str, Any]:
    """Free TLD compromised domains query via `/api2/?method=compromised-zone&zone_tld=TLD`."""
    clean_tld = re.sub(r"[^a-z0-9-]", "", (tld or "").strip().lower().lstrip("."))
    if not clean_tld:
        return {"ok": False, "status": "invalid_query", "error": "Valid TLD is required."}
    url = f"{NETAPI_BASE_URL}/api2/?method=compromised-zone&zone_tld={clean_tld}"
    domains: List[str] = []
    clamped = max(1, min(int(limit or 200), 5000))

    def _on_line(line: str) -> None:
        if line.startswith("#") or len(domains) >= clamped:
            return
        dom = _normalize_domain(line.split()[0])
        if dom:
            domains.append(dom)

    res = _stream_lines_bounded(url, token=resolve_netapi_token(token), max_seconds=20, max_bytes=10 * 1024 * 1024, max_lines=clamped + 50, on_line=_on_line)
    if not res.get("ok") and not domains:
        return {"ok": False, "status": "provider_unavailable", "error": res.get("error", "Zone fetch failed."), "tld": clean_tld, "domains": []}
    return {
        "ok": True,
        "status": "partial" if res.get("partial") else ("matched" if domains else "no_match"),
        "tld": clean_tld,
        "count": len(domains),
        "truncated": bool(res.get("partial") or len(domains) >= clamped),
        "domains": domains,
        "attribution": NETAPI_ATTRIBUTION,
    }


def lookup_domain(domain: str, *, token: str = "") -> Dict[str, Any]:
    """Authenticated domain enrichment via `/api-json/?method=lookup-domain&domain=DOMAIN`."""
    clean = _normalize_domain(domain)
    if not clean:
        return {"ok": False, "status": "invalid_query", "error": "Valid domain is required."}
    tok = resolve_netapi_token(token)
    if not tok:
        return {
            "ok": False,
            "status": "auth_required",
            "error": "NetAPI was not queried, because no token is set. A free account has 50 lookups a day.",
        }
    res = _http_get_json("/api-json/", {"method": "lookup-domain", "domain": clean}, token=tok, cache_ttl=900, max_retries=0)
    if not res.get("ok"):
        return res
    data = res.get("data") or {}
    if not data.get("found"):
        return {
            "ok": True,
            "status": "no_data",
            "cached": bool(res.get("cached")),
            "domain": clean,
            "found": False,
            "note": data.get("note") or "Domain not present in NetAPI enrichment dataset.",
        }
    network = data.get("network") if isinstance(data.get("network"), dict) else {}
    dns_provider = data.get("dns_provider") if isinstance(data.get("dns_provider"), dict) else None
    registrar = data.get("registrar")
    return {
        "ok": True,
        "status": "matched",
        "cached": bool(res.get("cached")),
        "found": True,
        "domain": data.get("domain") or clean,
        "tld": data.get("tld") or "",
        "nameservers": [str(ns) for ns in (data.get("dns") or []) if ns],
        "dns_provider": dns_provider,
        "hostname": data.get("hostname") or "",
        "ip": data.get("ip") or "",
        "ip_country": data.get("ip_country") or "",
        "asn": network.get("asn") or 0,
        "as_name": network.get("name") or "",
        "co_hosted_domain_count": data.get("ip_domains"),
        "top1m_rank": data.get("top1m_rank"),
        "registered_on": data.get("registered_on") or "",
        "expires_on": data.get("expires_on") or "",
        "registrar": registrar,
        "whois_checked_on": data.get("whois_checked_on") or "",
        "last_seen": data.get("last_seen") or "",
        "in_compromised_feed": bool(data.get("in_compromised_feed")),
        "zone_page": data.get("zone_page") or "",
    }


def lookup_ip(ip: str, *, token: str = "", limit: int = 100, page: int = 1) -> Dict[str, Any]:
    """Authenticated reverse IP lookup via `/api-json/?method=lookup-ip&ip=IP`."""
    clean = (ip or "").strip()
    if not _is_valid_ipv4(clean):
        return {"ok": False, "status": "invalid_query", "error": "NetAPI reverse IP lookup supports IPv4 addresses only."}
    tok = resolve_netapi_token(token)
    if not tok:
        return {
            "ok": False,
            "status": "auth_required",
            "error": "NetAPI was not queried, because no token is set. A free account has 50 lookups a day.",
        }
    params = {
        "method": "lookup-ip",
        "ip": clean,
        "limit": max(1, min(int(limit or 100), 1000)),
        "page": max(1, int(page or 1)),
    }
    res = _http_get_json("/api-json/", params, token=tok, cache_ttl=900, max_retries=0)
    if not res.get("ok"):
        return res
    data = res.get("data") or {}
    raw_domains = data.get("domains") or data.get("results") or []
    domains: List[str] = []
    for item in raw_domains:
        if isinstance(item, str):
            d = _normalize_domain(item)
            if d:
                domains.append(d)
        elif isinstance(item, dict):
            d = _normalize_domain(str(item.get("domain") or ""))
            if d:
                domains.append(d)
    found = bool(data.get("found", bool(domains)))
    return {
        "ok": True,
        "status": "matched" if found and domains else "no_data",
        "cached": bool(res.get("cached")),
        "ip": clean,
        "found": found,
        "total": int(data.get("total") or len(domains)),
        "limit": int(data.get("limit") or params["limit"]),
        "page": int(data.get("page") or params["page"]),
        "pages": int(data.get("pages") or (1 if domains else 0)),
        "order": data.get("order") or "",
        "domains": domains,
    }


def account_me(token: str = "") -> Dict[str, Any]:
    """Authenticated account & capability status via `/api-json/?method=me`."""
    tok = resolve_netapi_token(token)
    if not tok:
        return {
            "ok": True,
            "authenticated": False,
            "status": "free_tier_keyless",
            "tier": "anonymous",
            "plan": None,
            "limits": None,
            "free_capabilities": [
                "Compromised IP & Domain reputation checks (compromised-check)",
                "NetAPI Nightwatch active (48h) & historical (30d) honeypot IP feeds",
                "Compromised domains & TLD zone feeds",
                "Newly registered domain keyword search (search-new, 1–7 days)",
                "Top 1M domains ranking (optional contextual feed)",
            ],
            "authenticated_capabilities": [
                "Domain enrichment (nameservers, DNS provider, hosting IP/ASN, registrar, WHOIS dates, co-hosted count)",
                "Reverse IP lookup (domains hosted on IPv4)",
                "Higher search-new & lookup quotas (free account includes 50 lookups/day)",
            ],
            "docs_url": NETAPI_DOCS_URL,
            "attribution": NETAPI_ATTRIBUTION,
        }

    res = _http_get_json("/api-json/", {"method": "me"}, token=tok, cache_ttl=120)
    if not res.get("ok"):
        return {
            "ok": False,
            "authenticated": False,
            "status": res.get("status", "auth_required"),
            "http_status": res.get("http_status", 0),
            "error_code": res.get("error_code", ""),
            "error": res.get("error", "NetAPI token validation failed."),
            "docs_url": NETAPI_DOCS_URL,
        }
    data = res.get("data") or {}
    return {
        "ok": True,
        "authenticated": True,
        "status": "connected",
        "tier": data.get("tier") or "free",
        "plan": data.get("plan"),
        "auth": data.get("auth") or "api_token",
        "limits": data.get("limits") or {},
        "docs_url": NETAPI_DOCS_URL,
        "attribution": NETAPI_ATTRIBUTION,
    }


# ---------------------------------------------------------------------------
# Local Cache Lookups (Zero Network I/O)
# ---------------------------------------------------------------------------

def get_cached_ip(ip: str, db_path: str = "") -> Optional[Dict[str, Any]]:
    clean = (ip or "").strip()
    if not _is_valid_ipv4(clean):
        return None
    conn = _db_connect(db_path)
    try:
        row = conn.execute("SELECT * FROM netapi_ips WHERE ip = ?", (clean,)).fetchone()
        if not row:
            return None
        try:
            threats = json.loads(row["threats_json"] or "[]")
        except ValueError:
            threats = []
        return {
            "ip": row["ip"],
            "is_active": bool(row["is_active"]),
            "first_seen": row["first_seen"] or "",
            "last_seen": row["last_seen"] or "",
            "category": row["category"] or "",
            "category_label": CATEGORY_LABELS.get(row["category"] or "", row["category"] or ""),
            "top_threat": row["top_threat"] or "",
            "country": row["country"] or "",
            "asn": int(row["asn"] or 0),
            "as_name": row["as_name"] or "",
            "sensors": int(row["sensors"] or 0),
            "threats": threats,
            "synced_at": row["synced_at"] or "",
        }
    finally:
        conn.close()


def get_cached_domain(domain: str, db_path: str = "") -> Optional[Dict[str, Any]]:
    """Lookup exact domain or parent domain in local `netapi_domains` cache."""
    clean = _normalize_domain(domain)
    if not clean:
        return None
    parts = clean.split(".")
    candidates = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    conn = _db_connect(db_path)
    try:
        placeholders = ",".join("?" for _ in candidates)
        rows = {
            r["domain"]: dict(r)
            for r in conn.execute(f"SELECT * FROM netapi_domains WHERE domain IN ({placeholders})", candidates)
        }
        for cand in candidates:
            row = rows.get(cand)
            if row:
                ttype = row["threat_type"] or ""
                cls_info = DOMAIN_THREAT_CLASSIFICATIONS.get(ttype)
                return {
                    "domain": clean,
                    "matched_domain": cand,
                    "parent_domain_match": cand != clean,
                    "is_active": bool(row["is_active"]),
                    "threat_type": ttype,
                    "classification_label": cls_info["label"] if cls_info else (ttype or "Historical Listing"),
                    "classification_kind": cls_info["kind"] if cls_info else "historical_only",
                    "evidence": row["evidence"] or "",
                    "first_seen": row["first_seen"] or "",
                    "last_seen": row["last_seen"] or "",
                    "synced_at": row["synced_at"] or "",
                }
        return None
    finally:
        conn.close()


def get_top1m_rank(domain: str, db_path: str = "") -> Optional[int]:
    """Return contextual Top 1M rank for domain or apex parent if `netapi_top1m` is populated."""
    clean = _normalize_domain(domain)
    if not clean:
        return None
    parts = clean.split(".")
    candidates = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    conn = _db_connect(db_path)
    try:
        placeholders = ",".join("?" for _ in candidates)
        rows = {
            r["domain"]: int(r["rank"])
            for r in conn.execute(f"SELECT domain, rank FROM netapi_top1m WHERE domain IN ({placeholders})", candidates)
        }
        for cand in candidates:
            if cand in rows:
                return rows[cand]
        return None
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Composite IOC Enrichment Builders (IPv4, Domain, URL, Keyword)
# ---------------------------------------------------------------------------

def _feed_state(db_path: str, *feed_ids: str) -> Dict[str, Any]:
    """How current the local copies are, for an analyst who reads "not listed"."""
    feeds, now = get_sync_status(db_path)["feeds"], _utc_now()
    out = {}
    for name, feed_id in zip(("active", "historical"), feed_ids):
        meta = feeds[feed_id]
        last = _parse_iso(meta["last_succeeded"])
        state = "never" if not last else "stale" if (now - last).total_seconds() > 2 * meta["interval_seconds"] else "current"
        out[name] = {"state": state, "last_synced": meta["last_succeeded"], "feed_updated_at": meta["feed_updated_at"], "records": meta["indicator_count"], "partial": meta["partial"], "last_attempt_failed": bool(meta["error"])}
    return out


def _with_state(out: Dict[str, Any], live: Dict[str, Any]) -> Dict[str, Any]:
    """Says when nothing is listed and when nothing is known. A local copy alone cannot show that a value is not listed."""
    if out["listed_now"] or out["listed_ever"]:
        return out
    if not live.get("ok"):
        return {**out, "error": live.get("error") or "NetAPI did not answer.", "error_code": live.get("error_code") or "provider", **({"retry_after": live["retry_after"]} if live.get("retry_after") else {})}
    return {**out, "lookup_status": "no_records", "note": f"Not listed by NetAPI. Its lists hold {'attackers seen by honeypots in the last 30 days' if out['indicator_type'] == 'ip' else 'known compromised domains'}. This does not show that the indicator is benign."}


def enrich_ip(ip: str, *, token: str = "", db_path: str = "") -> Dict[str, Any]:
    """Combine free `compromised-check` + local cached honeypot telemetry + optional `lookup-ip`."""
    clean = (ip or "").strip()
    if not _is_valid_ipv4(clean):
        return {
            "provider": "netapi",
            "indicator_type": "ip",
            "value": clean,
            "status": "invalid_query",
            "error": "NetAPI supports IPv4 addresses only.",
            "lookup_status": "not_applicable",
            "note": "NetAPI supports IPv4 addresses only.",
            "attribution": NETAPI_ATTRIBUTION,
        }

    cached = get_cached_ip(clean, db_path=db_path)
    live = compromised_check(clean, token=token)

    threats = (cached or {}).get("threats") or []
    cves = sorted({c for t in threats for c in (t.get("cves") or _extract_cves(t.get("cve")))})
    mitre = sorted({m for t in threats for m in (t.get("mitre") or [])})
    families = sorted({t.get("family") for t in threats if t.get("family")})
    attack_names = list(dict.fromkeys([t.get("name") or t.get("type") for t in threats if t.get("name") or t.get("type")]))

    listed_now = bool(live.get("listed_now")) or bool(cached and cached.get("is_active"))
    listed_ever = bool(live.get("listed_ever")) or bool(cached)

    if listed_now:
        status = "matched"
    elif listed_ever:
        status = "historical_match"
    elif not live.get("ok") and not cached:
        status = live.get("status", "provider_unavailable")
    else:
        status = "no_match"

    return _with_state({
        "provider": "netapi",
        "indicator_type": "ip",
        "value": clean,
        "matched_ip": live.get("matched_value") or (clean if cached else ""),
        "status": status,
        "listed_now": listed_now,
        "listed_ever": listed_ever,
        "first_seen": _earlier_ts((cached or {}).get("first_seen", ""), live.get("first_seen", "")),
        "last_seen": _later_ts((cached or {}).get("last_seen", ""), live.get("last_seen", "")),
        "category": (cached or {}).get("category", ""),
        "category_label": (cached or {}).get("category_label", ""),
        "primary_attack_type": (cached or {}).get("top_threat", ""),
        "attack_names": attack_names,
        "attack_classifications": threats,
        "malware_families": families,
        "cves": cves,
        "mitre": mitre,
        "country": (cached or {}).get("country", ""),
        "asn": (cached or {}).get("asn", 0),
        "as_name": (cached or {}).get("as_name", ""),
        "sensors": (cached or {}).get("sensors", 0),
        "block_reason": live.get("block_reason") or "",
        "evidence": live.get("note") or ("Observed in NetAPI Nightwatch honeypot feed." if cached else ""),
        "cached_feed_hit": bool(cached),
        "live_check_ok": bool(live.get("ok")),
        "live_check_error": "" if live.get("ok") else (live.get("error") or ""),
        "collected_at": live.get("collected_at") or _utc_iso(),
        "cached": bool(live.get("cached")),
        "feed": _feed_state(db_path, FEED_IP_ACTIVE, FEED_IP_HISTORICAL),
        "context_note": "NetAPI Nightwatch reports honeypot attack observations (last 48h active / 30d historical), not confirmed C2 or compromise attribution.",
        "attribution": NETAPI_ATTRIBUTION,
        "reference_url": NETAPI_COMPROMISED_IPS_URL,
    }, live)


def enrich_domain(domain: str, *, token: str = "", db_path: str = "") -> Dict[str, Any]:
    """Combine free `compromised-check` + local `netapi_domains`/`netapi_top1m` + optional `lookup-domain`."""
    clean = _normalize_domain(domain)
    if not clean:
        return {
            "provider": "netapi",
            "indicator_type": "domain",
            "value": (domain or "").strip(),
            "status": "invalid_query",
            "error": "Valid domain name is required.",
            "attribution": NETAPI_ATTRIBUTION,
        }

    cached = get_cached_domain(clean, db_path=db_path)
    live = compromised_check(clean, token=token)
    local_rank = get_top1m_rank(clean, db_path=db_path)

    listed_now = bool(live.get("listed_now")) or bool(cached and cached.get("is_active"))
    listed_ever = bool(live.get("listed_ever")) or bool(cached)
    matched_domain = live.get("matched_value") or (cached or {}).get("matched_domain") or ""
    parent_match = bool(matched_domain and matched_domain.lower() != clean.lower())

    threat_type = live.get("threat_type") or (cached or {}).get("threat_type") or ""
    cls_info = DOMAIN_THREAT_CLASSIFICATIONS.get(threat_type)
    evidence = (cached or {}).get("evidence") or live.get("block_reason") or ""

    if listed_now:
        status = "matched"
    elif listed_ever:
        status = "historical_match"
    elif not live.get("ok") and not cached:
        status = live.get("status", "provider_unavailable")
    else:
        status = "no_match"

    return _with_state({
        "provider": "netapi",
        "indicator_type": "domain",
        "value": clean,
        "status": status,
        "listed_now": listed_now,
        "listed_ever": listed_ever,
        "matched_domain": matched_domain,
        "parent_domain_match": parent_match,
        "threat_type": threat_type,
        "classification_label": cls_info["label"] if cls_info else (threat_type or ("Historical Listing" if listed_ever else "Not Listed")),
        "classification_kind": cls_info["kind"] if cls_info else ("historical_only" if listed_ever else "unlisted"),
        "classification_description": cls_info["description"] if cls_info else "",
        "is_phishing": threat_type == "cert-polska",
        "is_malware_sinkhole": threat_type == "sinkhole-ns",
        "is_related_phishing": threat_type == "related-phishing",
        "evidence": evidence,
        "block_reason": live.get("block_reason") or "",
        "registrar": live.get("registrar"),
        "first_seen": _earlier_ts((cached or {}).get("first_seen", ""), live.get("first_seen", "")),
        "last_seen": _later_ts((cached or {}).get("last_seen", ""), live.get("last_seen", "")),
        "top1m_rank": local_rank,
        "top1m_note": "Top 1M ranking is popularity context only, not proof that a domain is benign." if local_rank else "",
        "collected_at": live.get("collected_at") or _utc_iso(),
        "cached": bool(live.get("cached")),
        "feed": _feed_state(db_path, FEED_DOMAINS_ACTIVE, FEED_DOMAINS_HISTORICAL),
        "cached_feed_hit": bool(cached),
        "live_check_ok": bool(live.get("ok")),
        "live_check_error": "" if live.get("ok") else (live.get("error") or ""),
        "note": live.get("note") or "",
        "attribution": NETAPI_ATTRIBUTION,
        "reference_url": NETAPI_COMPROMISED_DOMAINS_URL,
    }, live)


def enrich_url(url: str, *, token: str = "", db_path: str = "") -> Dict[str, Any]:
    """Normalize URL, extract host, and run NetAPI host/domain reputation check."""
    raw = (url or "").strip()
    parsed = urlparse(raw if "://" in raw else f"http://{raw}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return {
            "provider": "netapi",
            "indicator_type": "url",
            "value": raw,
            "status": "invalid_query",
            "error": "Could not extract a valid IPv4 or domain host from URL.",
            "attribution": NETAPI_ATTRIBUTION,
        }
    if _is_valid_ipv4(host):
        res = enrich_ip(host, token=token, db_path=db_path)
    else:
        res = enrich_domain(host, token=token, db_path=db_path)
    if res["status"] == "invalid_query":
        return {**res, "indicator_type": "url", "submitted_url": raw}
    res["indicator_type"] = "url"
    res["submitted_url"] = raw
    res["extracted_host"] = host
    res["reputation_scope"] = "host_reputation_only"
    res["scope_disclaimer"] = (
        f"NetAPI evaluated host/domain reputation for '{host}', not the full URL path."
    )
    return res


# ---------------------------------------------------------------------------
# Today's Intelligence Analytics (Deduplicated Unique IPs, Time Windows, Freshness)
# ---------------------------------------------------------------------------

def _window_to_hours(range_mode: str, window: Optional[str] = None) -> Tuple[str, int]:
    w = str(window or "").strip().lower()
    if w in ("24h", "today", "1d"):
        return "24h", 24
    if w in ("48h", "2d"):
        return "48h", 48
    if w in ("7d", "week"):
        return "7d", 7 * 24
    if w in ("30d", "month"):
        return "30d", 30 * 24
    rm = str(range_mode or "today").strip().lower()
    if rm in ("today", "24h"):
        return "24h", 24
    if rm in ("48h", "2d"):
        return "48h", 48
    if rm in ("7d", "week"):
        return "7d", 7 * 24
    if rm in ("30d", "month"):
        return "30d", 30 * 24
    return "24h", 24


def get_todays_panel_data(
    range_mode: str = "today",
    *,
    window: Optional[str] = None,
    limit: int = 12,
    db_path: str = "",
) -> Dict[str, Any]:
    """Compute the dedicated Today's Intelligence 'NetAPI — Honeypot Attack Activity' panel.

    Reads ONLY from local synchronized `reputation_feeds.db` (zero blocking network I/O
    on dashboard load). Counts unique IPs strictly separately from attack-type memberships,
    distinguishes newly observed vs returning active IPs, and discloses 48h/30d coverage.
    """
    win_label, hours = _window_to_hours(range_mode, window)
    now = _utc_now()
    cutoff = now - datetime.timedelta(hours=hours)
    cutoff_iso = _utc_iso(cutoff)
    needs_historical = hours > 48

    conn = _db_connect(db_path)
    try:
        meta_rows = {r["feed_id"]: dict(r) for r in conn.execute("SELECT * FROM netapi_sync_meta")}
        active_meta = meta_rows.get(FEED_IP_ACTIVE) or {}
        hist_meta = meta_rows.get(FEED_IP_HISTORICAL) or {}
        primary_meta = hist_meta if (needs_historical and hist_meta.get("last_succeeded")) else active_meta

        # Determine coverage & status accurately
        active_synced = bool(active_meta.get("last_succeeded"))
        hist_synced = bool(hist_meta.get("last_succeeded"))
        is_partial = bool(primary_meta.get("partial"))
        last_error = primary_meta.get("error") or ""
        if not active_synced and not hist_synced:
            sync_status = "error" if (active_meta.get("status") == "error" or hist_meta.get("status") == "error") else "empty"
        elif is_partial:
            sync_status = "partial"
        elif primary_meta.get("status") == "error":
            sync_status = "stale"
        else:
            sync_status = "ok"

        coverage_warnings: List[str] = []
        if needs_historical and not hist_synced:
            coverage_warnings.append(
                f"Requested {win_label} window exceeds the 48-hour active feed; historical 30-day feed has not synchronized yet (showing available 48-hour active data only)."
            )
        elif not needs_historical:
            coverage_warnings.append(
                "Active honeypot feed covers a rolling 48-hour window (updated hourly by NetAPI Nightwatch)."
            )
        else:
            coverage_warnings.append(
                "Historical honeypot feed covers up to 30 days (updated hourly by NetAPI Nightwatch)."
            )
        if is_partial:
            coverage_warnings.append(f"Last synchronization was partial: {last_error}")

        # Query IPs whose actual observation `last_seen` falls within the selected window
        if needs_historical:
            ip_rows = conn.execute(
                "SELECT ip, is_active, first_seen, last_seen, category, top_threat, country, asn, as_name, sensors, threats_json "
                "FROM netapi_ips WHERE last_seen >= ? OR (last_seen = '' AND is_active = 1)",
                (cutoff_iso,),
            ).fetchall()
        else:
            ip_rows = conn.execute(
                "SELECT ip, is_active, first_seen, last_seen, category, top_threat, country, asn, as_name, sensors, threats_json "
                "FROM netapi_ips WHERE (last_seen >= ? OR (last_seen = '' AND is_active = 1)) AND (is_active = 1 OR last_seen >= ?)",
                (cutoff_iso, cutoff_iso),
            ).fetchall()

        unique_ips: Set[str] = set()
        newly_observed_ips: Set[str] = set()
        returning_active_ips: Set[str] = set()
        category_ips: Dict[str, Set[str]] = defaultdict(set)
        country_ips: Dict[str, Set[str]] = defaultdict(set)
        asn_ips: Dict[Tuple[int, str], Set[str]] = defaultdict(set)
        max_sensors = 0
        total_sensor_reports = 0
        earliest_obs = ""
        latest_obs = ""

        # Per-attack aggregation (unique IPs per attack type, never double-counted)
        attacks: Dict[str, Dict[str, Any]] = {}
        family_ips: Dict[str, Set[str]] = defaultdict(set)
        cve_ips: Dict[str, Set[str]] = defaultdict(set)
        mitre_ips: Dict[str, Set[str]] = defaultdict(set)

        for r in ip_rows:
            ip = r["ip"]
            fs = r["first_seen"] or ""
            ls = r["last_seen"] or ""
            ls_dt = _parse_iso(ls)
            if ls_dt and ls_dt < cutoff:
                continue
            unique_ips.add(ip)
            fs_dt = _parse_iso(fs)
            if fs_dt and fs_dt >= cutoff:
                newly_observed_ips.add(ip)
            else:
                returning_active_ips.add(ip)

            if fs:
                earliest_obs = _earlier_ts(earliest_obs, fs)
            if ls:
                latest_obs = _later_ts(latest_obs, ls)

            cat = r["category"] or ""
            if cat:
                category_ips[cat].add(ip)
            cc = r["country"] or ""
            if cc:
                country_ips[cc].add(ip)
            asn_num = int(r["asn"] or 0)
            if asn_num > 0:
                asn_ips[(asn_num, r["as_name"] or f"AS{asn_num}")].add(ip)
            s_cnt = int(r["sensors"] or 0)
            if s_cnt > max_sensors:
                max_sensors = s_cnt
            total_sensor_reports += s_cnt

            try:
                threats = json.loads(r["threats_json"] or "[]")
            except ValueError:
                threats = []

            for t in threats:
                if not isinstance(t, dict):
                    continue
                t_last = t.get("last") or ls
                t_last_dt = _parse_iso(t_last)
                if t_last_dt and t_last_dt < cutoff:
                    continue
                ttype = str(t.get("type") or r["top_threat"] or "unknown").strip()
                tname = str(t.get("name") or ttype).strip()
                fam = str(t.get("family") or "").strip()
                t_cves = t.get("cves") or _extract_cves(t.get("cve"))
                t_mitre = t.get("mitre") or _extract_mitre(t.get("mitre"))
                t_first = t.get("first") or fs

                bucket = attacks.get(ttype)
                if bucket is None:
                    bucket = {
                        "type": ttype,
                        "name": tname,
                        "family": fam,
                        "ips": set(),
                        "cves": set(),
                        "mitre": set(),
                        "first_seen": t_first,
                        "last_seen": t_last,
                        "sensors_max": s_cnt,
                        "sample_ips": [],
                    }
                    attacks[ttype] = bucket
                bucket["ips"].add(ip)
                if len(bucket["sample_ips"]) < 5 and ip not in bucket["sample_ips"]:
                    bucket["sample_ips"].append(ip)
                bucket["cves"].update(t_cves)
                bucket["mitre"].update(t_mitre)
                bucket["first_seen"] = _earlier_ts(bucket["first_seen"], t_first)
                bucket["last_seen"] = _later_ts(bucket["last_seen"], t_last)
                bucket["sensors_max"] = max(bucket["sensors_max"], s_cnt)

                if fam:
                    family_ips[fam].add(ip)
                for c in t_cves:
                    cve_ips[c].add(ip)
                for m in t_mitre:
                    mitre_ips[m].add(ip)

        attack_list = sorted(
            [
                {
                    "type": b["type"],
                    "name": b["name"],
                    "family": b["family"],
                    "unique_ips": len(b["ips"]),
                    "cves": sorted(b["cves"]),
                    "mitre": sorted(b["mitre"]),
                    "first_seen": b["first_seen"],
                    "last_seen": b["last_seen"],
                    "sensors_max": b["sensors_max"],
                    "sample_ips": b["sample_ips"],
                }
                for b in attacks.values()
            ],
            key=lambda x: (-x["unique_ips"], x["name"].lower()),
        )

        classifications = [
            {
                "code": code,
                "label": CATEGORY_LABELS.get(code, code),
                "unique_ips": len(ips),
            }
            for code, ips in sorted(category_ips.items(), key=lambda kv: -len(kv[1]))
        ]
        families_summary = [
            {"family": fam, "unique_ips": len(ips)}
            for fam, ips in sorted(family_ips.items(), key=lambda kv: -len(kv[1]))
        ]
        cves_summary = [
            {"cve": cve, "unique_ips": len(ips)}
            for cve, ips in sorted(cve_ips.items(), key=lambda kv: -len(kv[1]))
        ]
        mitre_summary = [
            {"technique": m, "unique_ips": len(ips)}
            for m, ips in sorted(mitre_ips.items(), key=lambda kv: -len(kv[1]))
        ]
        top_countries = [
            {"country": cc, "unique_ips": len(ips)}
            for cc, ips in sorted(country_ips.items(), key=lambda kv: -len(kv[1]))[:10]
        ]
        top_asns = [
            {"asn": asn_num, "as_name": as_name, "unique_ips": len(ips)}
            for (asn_num, as_name), ips in sorted(asn_ips.items(), key=lambda kv: -len(kv[1]))[:10]
        ]

        return {
            "source": "NetAPI",
            "name": "NetAPI — Honeypot Attack Activity",
            "window": win_label,
            "supported_windows": ["24h", "48h", "7d", "30d"],
            "status": sync_status,
            "partial": is_partial,
            "error": last_error if sync_status in ("error", "partial", "stale") else "",
            "unique_attacking_ips": len(unique_ips),
            "newly_observed_ips": len(newly_observed_ips),
            "returning_active_ips": len(returning_active_ips),
            "attack_type_count": len(attack_list),
            "max_reporting_sensors": max_sensors,
            "total_sensor_sightings": total_sensor_reports,
            "first_observed": earliest_obs,
            "last_observed": latest_obs,
            "classifications": classifications,
            "attacks": attack_list[: max(1, int(limit or 12))],
            "all_attacks_count": len(attack_list),
            "malware_families": families_summary[:12],
            "cves": cves_summary[:15],
            "mitre": mitre_summary[:15],
            "top_countries": top_countries,
            "top_asns": top_asns,
            "feed_updated_at": primary_meta.get("feed_updated_at") or active_meta.get("feed_updated_at") or "",
            "last_sync_at": primary_meta.get("last_succeeded") or active_meta.get("last_succeeded") or "",
            "last_attempted_at": primary_meta.get("last_attempted") or active_meta.get("last_attempted") or "",
            "coverage_disclosure": " ".join(coverage_warnings),
            "incomplete_coverage": bool(needs_historical and not hist_synced),
            "attribution": NETAPI_ATTRIBUTION,
            "license": NETAPI_LICENSE,
            "source_url": NETAPI_COMPROMISED_IPS_URL,
            "metric_note": "Counts represent unique observed attacking IP addresses, not total attack events.",
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Vulnerability Intelligence — Exact CVE Honeypot Activity Correlation
# ---------------------------------------------------------------------------

def get_cve_honeypot_activity(cve_id: str, *, db_path: str = "") -> Dict[str, Any]:
    """Correlate explicit CVE identifiers from NetAPI `threats[].cve` records.

    NEVER infers CVEs from ambiguous attack names. Preserves distinction between
    honeypot exploitation attempts vs confirmed in-the-wild exploitation / CISA KEV.
    """
    m = CVE_RE.search(str(cve_id or ""))
    if not m:
        return {"ok": False, "cve": str(cve_id or ""), "observed": False, "error": "Invalid CVE identifier."}
    cve = m.group(0).upper()
    conn = _db_connect(db_path)
    try:
        rows = conn.execute(
            """
            SELECT c.ip, c.threat_type, c.threat_name, c.family, c.mitre_json,
                   c.first_seen, c.last_seen, c.is_active,
                   i.country, i.asn, i.as_name, i.sensors, i.category
            FROM netapi_cve_index c
            LEFT JOIN netapi_ips i ON i.ip = c.ip
            WHERE c.cve = ?
            """,
            (cve,),
        ).fetchall()

        meta = conn.execute("SELECT feed_updated_at, last_succeeded FROM netapi_sync_meta WHERE feed_id = ?", (FEED_IP_ACTIVE,)).fetchone()
        feed_updated = (meta["feed_updated_at"] or meta["last_succeeded"]) if meta else ""

        if not rows:
            return {
                "ok": True,
                "cve": cve,
                "observed": False,
                "status": "not_observed",
                "unique_attacking_ips": 0,
                "active_48h_ips": 0,
                "attack_classifications": [],
                "malware_families": [],
                "mitre": [],
                "top_countries": [],
                "top_asns": [],
                "window_trends": {"24h": 0, "48h": 0, "7d": 0, "30d": 0},
                "sample_ips": [],
                "feed_updated_at": feed_updated,
                "attribution": NETAPI_ATTRIBUTION,
                "context_note": "No exploitation attempts for this CVE were observed in cached NetAPI Nightwatch honeypot feeds.",
            }

        now = _utc_now()
        cutoffs = {
            "24h": now - datetime.timedelta(hours=24),
            "48h": now - datetime.timedelta(hours=48),
            "7d": now - datetime.timedelta(days=7),
            "30d": now - datetime.timedelta(days=30),
        }
        window_ips: Dict[str, Set[str]] = {k: set() for k in cutoffs}
        unique_ips: Set[str] = set()
        active_ips: Set[str] = set()
        attacks: Dict[str, Dict[str, Any]] = {}
        families: Set[str] = set()
        mitre: Set[str] = set()
        countries: Dict[str, Set[str]] = defaultdict(set)
        asns: Dict[Tuple[int, str], Set[str]] = defaultdict(set)
        max_sensors = 0
        earliest = ""
        latest = ""

        for r in rows:
            ip = r["ip"]
            unique_ips.add(ip)
            if r["is_active"]:
                active_ips.add(ip)
            fs = r["first_seen"] or ""
            ls = r["last_seen"] or ""
            earliest = _earlier_ts(earliest, fs)
            latest = _later_ts(latest, ls)
            ls_dt = _parse_iso(ls)
            if ls_dt:
                for wk, cdt in cutoffs.items():
                    if ls_dt >= cdt:
                        window_ips[wk].add(ip)
            elif r["is_active"]:
                window_ips["48h"].add(ip)
                window_ips["7d"].add(ip)
                window_ips["30d"].add(ip)

            ttype = r["threat_type"]
            if ttype not in attacks:
                attacks[ttype] = {"type": ttype, "name": r["threat_name"] or ttype, "family": r["family"] or "", "ips": set()}
            attacks[ttype]["ips"].add(ip)
            if r["family"]:
                families.add(r["family"])
            try:
                mitre.update(json.loads(r["mitre_json"] or "[]"))
            except ValueError:
                pass
            if r["country"]:
                countries[r["country"]].add(ip)
            if r["asn"] and int(r["asn"]) > 0:
                asns[(int(r["asn"]), r["as_name"] or f"AS{r['asn']}")].add(ip)
            max_sensors = max(max_sensors, int(r["sensors"] or 0))

        return {
            "ok": True,
            "cve": cve,
            "observed": True,
            "status": "active_attempts_observed" if active_ips else "historical_attempts_observed",
            "unique_attacking_ips": len(unique_ips),
            "active_48h_ips": len(active_ips),
            "first_seen": earliest,
            "last_seen": latest,
            "max_reporting_sensors": max_sensors,
            "attack_classifications": [
                {"type": a["type"], "name": a["name"], "family": a["family"], "unique_ips": len(a["ips"])}
                for a in sorted(attacks.values(), key=lambda x: -len(x["ips"]))
            ],
            "malware_families": sorted(families),
            "mitre": sorted(mitre),
            "top_countries": [
                {"country": cc, "unique_ips": len(ips)}
                for cc, ips in sorted(countries.items(), key=lambda kv: -len(kv[1]))[:8]
            ],
            "top_asns": [
                {"asn": a, "as_name": n, "unique_ips": len(ips)}
                for (a, n), ips in sorted(asns.items(), key=lambda kv: -len(kv[1]))[:8]
            ],
            "window_trends": {k: len(v) for k, v in window_ips.items()},
            "sample_ips": sorted(unique_ips)[:10],
            "feed_updated_at": feed_updated,
            "attribution": NETAPI_ATTRIBUTION,
            "context_note": (
                "Honeypot exploitation attempts observed by NetAPI Nightwatch sensors. "
                "This is an independent telemetry signal and does not confirm successful compromise or CISA KEV status."
            ),
        }
    finally:
        conn.close()


def get_cve_activity_map(cve_ids: Optional[Iterable[str]] = None, *, db_path: str = "") -> Dict[str, Dict[str, Any]]:
    """Fast summary map `{cve: {unique_ips, active_ips, last_seen, attack_names}}` for CVE lists."""
    conn = _db_connect(db_path)
    try:
        if cve_ids is not None:
            clean = [c.upper() for c in cve_ids if CVE_RE.match(str(c or ""))]
            if not clean:
                return {}
            placeholders = ",".join("?" for _ in clean)
            rows = conn.execute(
                f"SELECT cve, COUNT(DISTINCT ip) AS ips, SUM(CASE WHEN is_active=1 THEN 1 ELSE 0 END) AS active_hits, "
                f"MAX(last_seen) AS last_seen, GROUP_CONCAT(DISTINCT threat_name) AS names "
                f"FROM netapi_cve_index WHERE cve IN ({placeholders}) GROUP BY cve",
                clean,
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT cve, COUNT(DISTINCT ip) AS ips, SUM(CASE WHEN is_active=1 THEN 1 ELSE 0 END) AS active_hits, "
                "MAX(last_seen) AS last_seen, GROUP_CONCAT(DISTINCT threat_name) AS names "
                "FROM netapi_cve_index GROUP BY cve"
            ).fetchall()
        return {
            r["cve"]: {
                "cve": r["cve"],
                "unique_attacking_ips": int(r["ips"] or 0),
                "active": bool(r["active_hits"]),
                "last_seen": r["last_seen"] or "",
                "attack_names": [n for n in (r["names"] or "").split(",") if n][:5],
                "attribution": NETAPI_ATTRIBUTION,
            }
            for r in rows
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Malware & Tools Knowledge Base Correlation
# ---------------------------------------------------------------------------

def get_malware_honeypot_activity(
    name: str,
    aliases: Optional[Iterable[str]] = None,
    *,
    db_path: str = "",
) -> Dict[str, Any]:
    """Match explicit NetAPI threat/malware labels against an existing malware family name & aliases.

    Does NOT create new malware families, infer threat actors, or label attacking IPs as C2.
    """
    terms: List[str] = []
    for raw in [name] + list(aliases or []):
        clean = re.sub(r"[^a-z0-9]+", " ", str(raw or "").lower()).strip()
        if len(clean) >= 4:  # avoid short ambiguous tokens like 'bot', 'ssh', 'rat'
            terms.append(clean)
    terms = list(dict.fromkeys(terms))
    if not terms:
        return {"ok": True, "matched": False, "unique_ips": 0, "attribution": NETAPI_ATTRIBUTION}

    conn = _db_connect(db_path)
    try:
        rows = conn.execute(
            "SELECT ip, threat_type, threat_name, family, cve, mitre_json, first_seen, last_seen, is_active "
            "FROM netapi_ip_threats"
        ).fetchall()
        matched_ips: Set[str] = set()
        active_ips: Set[str] = set()
        matched_labels: Set[str] = set()
        attack_types: Dict[str, Set[str]] = defaultdict(set)
        cves: Set[str] = set()
        mitre: Set[str] = set()
        earliest = ""
        latest = ""

        patterns = [re.compile(rf"\b{re.escape(t)}\b", re.IGNORECASE) for t in terms]
        for r in rows:
            haystack = f"{r['threat_type']} {r['threat_name']} {r['family']}".replace("-", " ").replace("_", " ")
            if not any(p.search(haystack) for p in patterns):
                continue
            ip = r["ip"]
            matched_ips.add(ip)
            if r["is_active"]:
                active_ips.add(ip)
            matched_labels.add(r["threat_name"] or r["threat_type"])
            attack_types[r["threat_type"]].add(ip)
            cves.update(_extract_cves(r["cve"]))
            try:
                mitre.update(json.loads(r["mitre_json"] or "[]"))
            except ValueError:
                pass
            earliest = _earlier_ts(earliest, r["first_seen"] or "")
            latest = _later_ts(latest, r["last_seen"] or "")

        if not matched_ips:
            return {"ok": True, "matched": False, "unique_ips": 0, "attribution": NETAPI_ATTRIBUTION}

        return {
            "ok": True,
            "matched": True,
            "matched_labels": sorted(matched_labels),
            "attack_types": [
                {"type": t, "unique_ips": len(ips)}
                for t, ips in sorted(attack_types.items(), key=lambda kv: -len(kv[1]))
            ],
            "unique_ips": len(matched_ips),
            "active_48h_ips": len(active_ips),
            "first_seen": earliest,
            "last_seen": latest,
            "cves": sorted(cves),
            "mitre": sorted(mitre),
            "sample_ips": sorted(matched_ips)[:8],
            "attribution": NETAPI_ATTRIBUTION,
            "context_note": (
                "Observed honeypot scanning/exploitation activity matching this malware label. "
                "Observed attacking IPs are not automatically C2 servers or threat-actor attribution."
            ),
        }
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# TI Case Manager / IOC Registry Bulk Local Feed Matcher
# ---------------------------------------------------------------------------

def _cached_keys(table: str, column: str, values: Iterable[str], db_path: str) -> set:
    """Which of the values are in a saved feed table. One connection for all of them."""
    wanted, found = list(values), set()
    conn = _db_connect(db_path)
    try:
        for start in range(0, len(wanted), 500):
            chunk = wanted[start:start + 500]
            found.update(row[0] for row in conn.execute(f"SELECT {column} FROM {table} WHERE {column} IN ({','.join('?' * len(chunk))})", chunk))
    finally:
        conn.close()
    return found


def bulk_match_iocs(iocs: Iterable[Dict[str, Any]], *, db_path: str = "") -> Dict[str, Any]:
    """Match a list of IOCs (`[{type, value}]`) against locally cached NetAPI feeds without network I/O."""
    matches: List[Dict[str, Any]] = []
    checked = 0
    iocs = [item for item in iocs if isinstance(item, dict)]
    values = {str(item.get("value") or "").strip() for item in iocs}
    known_ips = _cached_keys("netapi_ips", "ip", {value for value in values if _is_valid_ipv4(value)}, db_path)
    parents: Dict[str, List[str]] = {}
    for name in {_normalize_domain(value) for value in values if value} - {""}:
        parts = name.split(".")
        parents[name] = [".".join(parts[i:]) for i in range(len(parts) - 1)]
    known_domains = _cached_keys("netapi_domains", "domain", {name for names in parents.values() for name in names}, db_path)
    for item in iocs:
        itype = str(item.get("type") or item.get("ioc_type") or "").strip().lower()
        val = str(item.get("value") or "").strip()
        if not val:
            continue
        checked += 1
        if itype in ("ip", "ipv4") or _is_valid_ipv4(val):
            hit = get_cached_ip(val, db_path=db_path) if val in known_ips else None
            if hit:
                threats = hit.get("threats") or []
                matches.append({
                    "type": "ip",
                    "value": val,
                    "status": "matched" if hit["is_active"] else "historical_match",
                    "listed_now": hit["is_active"],
                    "listed_ever": True,
                    "first_seen": hit["first_seen"],
                    "last_seen": hit["last_seen"],
                    "primary_attack_type": hit["top_threat"],
                    "attack_names": list(dict.fromkeys([t.get("name") or t.get("type") for t in threats if t.get("name") or t.get("type")])),
                    "malware_families": sorted({t.get("family") for t in threats if t.get("family")}),
                    "cves": sorted({c for t in threats for c in (t.get("cves") or _extract_cves(t.get("cve")))}),
                    "mitre": sorted({m for t in threats for m in (t.get("mitre") or [])}),
                    "country": hit["country"],
                    "asn": hit["asn"],
                    "as_name": hit["as_name"],
                    "sensors": hit["sensors"],
                    "attribution": NETAPI_ATTRIBUTION,
                })
        elif itype in ("domain", "url", "hostname"):
            dom = _normalize_domain(val)
            if dom and known_domains.intersection(parents.get(dom, ())):
                hit = get_cached_domain(dom, db_path=db_path)
                if hit:
                    matches.append({
                        "type": itype if itype in ("domain", "url") else "domain",
                        "value": val,
                        "matched_domain": hit["matched_domain"],
                        "parent_domain_match": hit["parent_domain_match"],
                        "status": "matched" if hit["is_active"] else "historical_match",
                        "listed_now": hit["is_active"],
                        "listed_ever": True,
                        "threat_type": hit["threat_type"],
                        "classification_label": hit["classification_label"],
                        "evidence": hit["evidence"],
                        "first_seen": hit["first_seen"],
                        "last_seen": hit["last_seen"],
                        "scope_disclaimer": f"Host/domain reputation for '{dom}'." if itype == "url" else "",
                        "attribution": NETAPI_ATTRIBUTION,
                    })
    return {
        "ok": True,
        "checked": checked,
        "matched_count": len(matches),
        "matches": matches,
        "attribution": NETAPI_ATTRIBUTION,
    }
