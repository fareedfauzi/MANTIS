"""Ransomware Monitor service.

Passive, read-only aggregation for ransomware activity views. Provider data is
normalized before the UI sees it, and provenance is preserved on every object.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from contextlib import contextmanager
import hashlib
import json
import logging
import os
import re
import shutil
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Tuple

import requests

logger = logging.getLogger("ransomware_monitor")

try:
    from intel_query import (
        query_ransomware_live_group,
        query_ransomware_live_group_victims,
        query_ransomware_live_recent_victims,
        query_ransomware_live_ransom_notes,
        query_ransomware_live_negotiations,
        query_ransomware_live_iocs,
    )
except Exception:  # pragma: no cover - import safety for isolated tests
    query_ransomware_live_group = None
    query_ransomware_live_group_victims = None
    query_ransomware_live_recent_victims = None
    query_ransomware_live_ransom_notes = None
    query_ransomware_live_negotiations = None
    query_ransomware_live_iocs = None


try:
    from . import ransom_notes_db
except Exception:
    try:
        import ransom_notes_db
    except Exception:
        ransom_notes_db = None

RANSOMLOOK_BASE = os.environ.get("RANSOMLOOK_API_BASE", "https://www.ransomlook.io/api").rstrip("/")
RWLIVE_PRO_BASE = os.environ.get("RANSOMWARE_LIVE_PRO_BASE_URL", "https://api-pro.ransomware.live").rstrip("/")
THREATLABZ_NOTES_REPO = os.environ.get("THREATLABZ_RANSOMWARE_NOTES_REPO", "ThreatLabz/ransomware_notes").strip()
THREATLABZ_NOTES_BRANCH = os.environ.get("THREATLABZ_RANSOMWARE_NOTES_BRANCH", "main").strip() or "main"
USER_AGENT = "MANTIS-Ransomware-Monitor/1.0 passive threat-intelligence client"

_CACHE: Dict[Tuple[Any, ...], Dict[str, Any]] = {}
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
WATCHLIST_PATH = os.path.join(DATA_DIR, "ransomware_monitor_watchlist.json")
SNAPSHOT_DIR = os.environ.get(
    "MANTIS_RANSOMWARE_SNAPSHOT_DIR",
    os.path.join(DATA_DIR, "ransomware_snapshots"),
)
try:
    SNAPSHOT_INTERVAL_SECONDS = max(
        3600, int(os.environ.get("MANTIS_RANSOMWARE_SNAPSHOT_INTERVAL", "86400") or 86400)
    )
except ValueError:
    SNAPSHOT_INTERVAL_SECONDS = 86400
_SNAPSHOT_LOCK = threading.RLock()
_WATCHLIST_LOCK = threading.RLock()
_REFRESH_CONTEXT = threading.local()
_PROVIDER_STATE: Dict[str, Dict[str, Any]] = {}
_LAST_RWLIVE_KEY = ""
RESTRICTED = "restricted"  # below it, one folder for each credential that read from API-PRO


def remember_key(key: str) -> None:
    """For the scheduled refresh on a workstation, also that the key was removed. On a Team Server the key of one analyst is never used for others."""
    global _LAST_RWLIVE_KEY
    import deployment_config
    if not deployment_config.is_server_mode():
        _LAST_RWLIVE_KEY = key


_SNAPSHOT_STOP = threading.Event()
_SNAPSHOT_THREAD: threading.Thread | None = None

COUNTRY_REGIONS = {
    "US": ("United States", "North America"), "CA": ("Canada", "North America"), "MX": ("Mexico", "North America"),
    "BR": ("Brazil", "Latin America"), "AR": ("Argentina", "Latin America"), "CL": ("Chile", "Latin America"),
    "CO": ("Colombia", "Latin America"), "PE": ("Peru", "Latin America"), "VE": ("Venezuela", "Latin America"),
    "GB": ("United Kingdom", "Europe"), "UK": ("United Kingdom", "Europe"), "IE": ("Ireland", "Europe"),
    "FR": ("France", "Europe"), "DE": ("Germany", "Europe"), "IT": ("Italy", "Europe"), "ES": ("Spain", "Europe"),
    "PT": ("Portugal", "Europe"), "NL": ("Netherlands", "Europe"), "BE": ("Belgium", "Europe"), "CH": ("Switzerland", "Europe"),
    "AT": ("Austria", "Europe"), "SE": ("Sweden", "Europe"), "NO": ("Norway", "Europe"), "DK": ("Denmark", "Europe"),
    "FI": ("Finland", "Europe"), "PL": ("Poland", "Europe"), "CZ": ("Czechia", "Europe"), "RO": ("Romania", "Europe"),
    "UA": ("Ukraine", "Europe"), "RU": ("Russia", "Europe"), "TR": ("Turkey", "Middle East"),
    "CN": ("China", "Asia-Pacific"), "JP": ("Japan", "Asia-Pacific"), "KR": ("South Korea", "Asia-Pacific"),
    "IN": ("India", "Asia-Pacific"), "SG": ("Singapore", "Asia-Pacific"), "MY": ("Malaysia", "Asia-Pacific"),
    "ID": ("Indonesia", "Asia-Pacific"), "TH": ("Thailand", "Asia-Pacific"), "VN": ("Vietnam", "Asia-Pacific"),
    "PH": ("Philippines", "Asia-Pacific"), "AU": ("Australia", "Asia-Pacific"), "NZ": ("New Zealand", "Asia-Pacific"),
    "TW": ("Taiwan", "Asia-Pacific"), "HK": ("Hong Kong", "Asia-Pacific"),
    "AE": ("United Arab Emirates", "Middle East"), "SA": ("Saudi Arabia", "Middle East"), "IL": ("Israel", "Middle East"),
    "QA": ("Qatar", "Middle East"), "KW": ("Kuwait", "Middle East"),
    "ZA": ("South Africa", "Africa"), "NG": ("Nigeria", "Africa"), "EG": ("Egypt", "Africa"), "KE": ("Kenya", "Africa"),
    "MA": ("Morocco", "Africa"), "GH": ("Ghana", "Africa"),
}
COUNTRY_NAME_TO_CODE = {name.lower(): code for code, (name, _) in COUNTRY_REGIONS.items()}
COUNTRY_NAME_TO_CODE.update({
    "united states of america": "US", "usa": "US", "u.s.": "US", "u.s.a.": "US",
    "great britain": "GB", "england": "GB", "russian federation": "RU",
    "south korea": "KR", "republic of korea": "KR", "uae": "AE",
})


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _safe_text(value: Any, limit: int = 4000) -> str:
    if value is None or value is False:
        return ""
    if isinstance(value, str):
        out = value.strip()
    elif isinstance(value, (int, float)):
        out = str(value)
    elif isinstance(value, dict):
        for key in ("name", "victim", "post_title", "title", "domain", "website", "url", "slug", "fqdn", "value"):
            out = _safe_text(value.get(key), limit)
            if out:
                return out
        out = ""
    elif isinstance(value, list):
        out = ", ".join([x for x in (_safe_text(v, 160) for v in value) if x])
    else:
        out = str(value).strip()
    out = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", out)
    return out[:limit]


def _listify(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("posts", "victims", "data", "results", "groups", "notes", "items", "rows", "iocs", "negotiations"):
            if isinstance(value.get(key), list):
                return value[key]
        if not value.get("error"):
            return [value]
    return []


def _parse_date(value: Any) -> datetime | None:
    text = _safe_text(value, 120)
    if not text:
        return None
    text = text.replace("Z", "+00:00")
    for candidate in (text, text[:19], text[:10]):
        try:
            dt = datetime.fromisoformat(candidate)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            continue
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y", "%Y/%m/%d"):
        try:
            return datetime.strptime(text[:26], fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _date_text(value: Any) -> str:
    dt = _parse_date(value)
    if dt:
        return dt.isoformat().replace("+00:00", "Z")
    return _safe_text(value, 120)


def _domain_from_url(value: str) -> str:
    text = (value or "").strip()
    if not text:
        return ""
    try:
        host = urllib.parse.urlsplit(text if "://" in text else f"http://{text}").hostname or ""
        return host.lower().removeprefix("www.")
    except ValueError:
        return ""


def country_info(value: str) -> Dict[str, str]:
    text = _safe_text(value, 120)
    if not text:
        return {"country": "", "country_code": "", "region": "Unknown"}
    code = text.upper()
    if code in COUNTRY_REGIONS:
        name, region = COUNTRY_REGIONS[code]
        return {"country": name, "country_code": "GB" if code == "UK" else code, "region": region}
    code = COUNTRY_NAME_TO_CODE.get(text.lower())
    if code and code in COUNTRY_REGIONS:
        name, region = COUNTRY_REGIONS[code]
        return {"country": name, "country_code": "GB" if code == "UK" else code, "region": region}
    return {"country": text, "country_code": "", "region": "Unknown"}


def _enrich_country(row: Dict[str, Any]) -> Dict[str, Any]:
    info = country_info(row.get("country") or row.get("country_code") or "")
    out = dict(row)
    out["country"] = info["country"] or row.get("country", "")
    out["country_code"] = info["country_code"]
    out["region"] = info["region"]
    return out


def _cache_get(key: Tuple[Any, ...], ttl: int) -> Any:
    entry = _CACHE.get(key)
    if not entry:
        return None
    if time.time() - float(entry.get("time", 0)) > ttl:
        _CACHE.pop(key, None)
        return None
    return entry.get("data")


def _cache_set(key: Tuple[Any, ...], data: Any) -> Any:
    _CACHE[key] = {"time": time.time(), "data": data}
    return data


def _utc_text() -> str:
    return _now().isoformat().replace("+00:00", "Z")


def _snapshot_identity(kind: str, provider: str, path: str, params: Dict[str, Any] | None = None) -> str:
    identity = {
        "kind": kind,
        "provider": provider,
        "path": path,
        "params": sorted((str(k), str(v)) for k, v in (params or {}).items()),
    }
    return hashlib.sha256(json.dumps(identity, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


def _snapshot_paths(category: str, snapshot_id: str) -> Tuple[str, str]:
    day = _now().date().isoformat()
    latest = os.path.join(SNAPSHOT_DIR, category, "latest", f"{snapshot_id}.json")
    daily = os.path.join(SNAPSHOT_DIR, category, day, f"{snapshot_id}.json")
    return latest, daily


def _atomic_json_write(path: str, payload: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    temp_path = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(temp_path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, separators=(",", ":"))
    os.replace(temp_path, path)


def _save_snapshot(category: str, snapshot_id: str, envelope: Dict[str, Any]) -> None:
    latest, daily = _snapshot_paths(category, snapshot_id)
    with _SNAPSHOT_LOCK:
        _atomic_json_write(latest, envelope)
        _atomic_json_write(daily, envelope)


def _drop_snapshot(category: str, snapshot_id: str) -> None:
    root = os.path.join(SNAPSHOT_DIR, category)
    with _SNAPSHOT_LOCK:
        for day in os.listdir(root) if os.path.isdir(root) else []:
            try:
                os.remove(os.path.join(root, day, f"{snapshot_id}.json"))
            except OSError:
                pass


def _load_snapshot(category: str, snapshot_id: str) -> Dict[str, Any] | None:
    latest, _ = _snapshot_paths(category, snapshot_id)
    candidates = [latest]
    category_root = os.path.join(SNAPSHOT_DIR, category)
    if os.path.isdir(category_root):
        for day in sorted((name for name in os.listdir(category_root) if name != "latest"), reverse=True):
            candidates.append(os.path.join(category_root, day, f"{snapshot_id}.json"))
    with _SNAPSHOT_LOCK:
        for path in candidates:
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    envelope = json.load(handle)
                if isinstance(envelope, dict) and "data" in envelope:
                    return envelope
            except (OSError, ValueError, TypeError):
                continue
    return None


def _provider_snapshot_save(kind: str, provider: str, path: str, params: Dict[str, Any], data: Any) -> None:
    snapshot_id = _snapshot_identity(kind, provider, path, params)
    _save_snapshot("providers", snapshot_id, {
        "version": 1,
        "kind": kind,
        "provider": provider,
        "path": path,
        "params": params,
        "fetched_at": _utc_text(),
        "data": data,
    })


def _provider_snapshot_load(kind: str, provider: str, path: str, params: Dict[str, Any]) -> Any:
    snapshot_id = _snapshot_identity(kind, provider, path, params)
    envelope = _load_snapshot("providers", snapshot_id)
    if not envelope:
        return None
    _PROVIDER_STATE[provider] = {
        "provider": provider,
        "status": "snapshot",
        "snapshot_at": envelope.get("fetched_at", ""),
        "message": f"Live API unavailable; using snapshot from {envelope.get('fetched_at', 'an earlier run')}",
    }
    _REFRESH_CONTEXT.used_fallback = True
    return envelope.get("data")


@contextmanager
def _live_refresh_scope():
    previous_force = getattr(_REFRESH_CONTEXT, "force", False)
    previous_seen = getattr(_REFRESH_CONTEXT, "seen", None)
    previous_fallback = getattr(_REFRESH_CONTEXT, "used_fallback", False)
    _REFRESH_CONTEXT.force = True
    _REFRESH_CONTEXT.seen = set()
    _REFRESH_CONTEXT.used_fallback = False
    try:
        yield
    finally:
        _REFRESH_CONTEXT.force = previous_force
        _REFRESH_CONTEXT.seen = previous_seen
        if previous_force:
            _REFRESH_CONTEXT.used_fallback = previous_fallback or getattr(_REFRESH_CONTEXT, "used_fallback", False)


def drop_scope(scope: str) -> None:
    """Forgets what was read with one credential. The provider can send it again to whoever still has access."""
    if re.fullmatch(r"[0-9a-f]{16}-[0-9a-f]{24}", scope or ""):
        with _SNAPSHOT_LOCK:
            shutil.rmtree(os.path.join(SNAPSHOT_DIR, RESTRICTED, scope), ignore_errors=True)
        for key in [k for k in list(_CACHE) if scope in k]:
            _CACHE.pop(key, None)


def _provider_error(provider: str, message: str, **flags: Any) -> Dict[str, Any]:
    return {"provider": provider, "status": "error", "message": _safe_text(message, 300), **flags}


def _http_get(provider: str, base: str, path: str, params: Dict[str, Any] | None = None,
              headers: Dict[str, str] | None = None, ttl: int = 600, timeout: int = 25, scope: str = "") -> Any:
    params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    headers = {"Accept": "application/json", "User-Agent": USER_AGENT, **(headers or {})}
    secret = str(headers.get("X-API-KEY") or headers.get("Authorization") or "")
    # What a provider sends for a key belongs to its holder: never on disk here, and never an answer to anybody else.
    fingerprint = scope or hashlib.sha256(secret.encode()).hexdigest()
    saved = (lambda: None) if secret else (lambda: _provider_snapshot_load("json", provider, path, params))
    key = (provider, path, tuple(sorted((str(k), str(v)) for k, v in params.items())), fingerprint)
    request_identity = (provider, path, tuple(sorted((str(k), str(v)) for k, v in params.items())))
    force = bool(getattr(_REFRESH_CONTEXT, "force", False))
    seen = getattr(_REFRESH_CONTEXT, "seen", None)
    bypass_cache = force and isinstance(seen, set) and request_identity not in seen
    if isinstance(seen, set):
        seen.add(request_identity)
    cached = None if bypass_cache else _cache_get(key, ttl)
    if cached is not None:
        return cached
    try:
        resp = requests.get(f"{base}{path}", params=params, headers=headers, timeout=timeout)
    except requests.exceptions.Timeout:
        fallback = saved()
        return fallback if fallback is not None else _provider_error(provider, "request timeout", timeout=True)
    except Exception as exc:
        logger.warning("%s request failed: %s", provider, type(exc).__name__)  # the message can quote the address
        fallback = saved()
        return fallback if fallback is not None else _provider_error(provider, "the source could not be reached")
    if resp.status_code == 200:
        try:
            data = resp.json()
            if not secret:
                _provider_snapshot_save("json", provider, path, params, data)
            _PROVIDER_STATE[provider] = {"provider": provider, "status": "ok", "fetched_at": _utc_text()}
            return _cache_set(key, data)
        except ValueError:
            fallback = saved()
            return fallback if fallback is not None else _provider_error(provider, "non-JSON response")
    fallback = saved()
    if fallback is not None:
        return fallback
    if resp.status_code in {401, 403}:
        return _provider_error(provider, "authentication failed", auth_error=True)
    if resp.status_code == 404:
        return _provider_error(provider, "record not found", not_found=True)
    if resp.status_code == 429:
        return _provider_error(provider, "rate limit exceeded", rate_limited=True)
    if 500 <= resp.status_code < 600:
        return _provider_error(provider, f"provider unavailable (HTTP {resp.status_code})", provider_unavailable=True)
    return _provider_error(provider, f"request failed (HTTP {resp.status_code})")


def _ransomlook(path: str, params: Dict[str, Any] | None = None, ttl: int = 600) -> Any:
    return _http_get("RansomLook", RANSOMLOOK_BASE, path, params=params, ttl=ttl)


def _rwlive(path: str, api_key: str = "", params: Dict[str, Any] | None = None, ttl: int = 900) -> Any:
    import ransomware_intel
    key, scope, _ = ransomware_intel.access(api_key)
    if not key:
        return _provider_error("Ransomware.live", "No ransomware.live API-PRO key provided", missing_key=True)
    return _http_get("Ransomware.live", RWLIVE_PRO_BASE, path, params=params, headers={"X-API-KEY": key}, ttl=ttl, scope=scope)


def _github_blob_url(path: str) -> str:
    encoded = urllib.parse.quote(path, safe="/")
    return f"https://github.com/{THREATLABZ_NOTES_REPO}/blob/{THREATLABZ_NOTES_BRANCH}/{encoded}"


def _source_status(provider: str, data: Any) -> Dict[str, Any]:
    if isinstance(data, dict) and data.get("status") == "error":
        return {**data, "provider": data.get("provider") or provider}
    if isinstance(data, dict) and data.get("error"):
        flags = {k: v for k, v in data.items() if k not in {"error", "raw"}}
        return _provider_error(provider, data.get("error"), **flags)
    return dict(_PROVIDER_STATE.get(provider) or {"provider": provider, "status": "ok"})


def _merge_sources(existing: List[str], source: str) -> List[str]:
    return list(dict.fromkeys([*(existing or []), source]))


def normalize_victim(item: Any, source: str) -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    raw_group = item.get("group_name") or item.get("group") or item.get("gang")
    website = _safe_text(item.get("website") or item.get("post_website") or item.get("domain"))
    discovered = _date_text(item.get("discovered") or item.get("date") or item.get("created_at") or item.get("updated_at"))
    victim = {
        "id": _safe_text(item.get("id") or item.get("victim_id") or item.get("post_id")) or hashlib.sha1(repr(item).encode("utf-8")).hexdigest()[:16],
        "name": _safe_text(item.get("post_title") or item.get("victim") or item.get("title") or item.get("name")),
        "domain": _domain_from_url(website),
        "website": website,
        "group": _safe_text(raw_group),
        "country": _safe_text(item.get("country") or item.get("country_code") or item.get("countrycode")),
        "sector": _safe_text(item.get("sector") or item.get("activity") or item.get("industry")),
        "discovered_at": discovered,
        "attack_at": _date_text(item.get("attackdate") or item.get("attack_date")),
        "published_at": _date_text(item.get("published") or item.get("post_date")),
        "deadline_at": _date_text(item.get("deadline") or item.get("deadline_at") or item.get("publication_deadline")),
        "status": _safe_text(item.get("status") or item.get("leak_status")),
        "description": _safe_text(item.get("description") or item.get("post_description")),
        "ransom_amount": item.get("ransom_amount") or item.get("ransom") or "",
        "leak_size": item.get("leak_size") or item.get("data_size") or "",
        "screenshot": _safe_text(item.get("screenshot") or item.get("screenshot_url")),
        "infostealer": item.get("infostealer") or "",
        "press": item.get("press") or "",
        "permalink": _safe_text(item.get("permalink") or item.get("source_url") or item.get("url")),
        "source": source,
        "sources": [source],
        "source_url": _safe_text(item.get("source_url") or item.get("permalink") or item.get("link") or item.get("url") or item.get("claim_url")),
        "raw_provider_id": _safe_text(item.get("id") or item.get("victim_id")),
        "raw": item,
    }
    return _enrich_country(victim)


def normalize_negotiation(item: Any, source: str, group: str = "") -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    messages = item.get("messages") if isinstance(item.get("messages"), list) else []
    victim = _safe_text(item.get("victim") or item.get("organization") or item.get("company") or item.get("target"))
    group_name = _safe_text(item.get("group") or item.get("group_name") or item.get("name") or group)
    message_count = item.get("message_count") or item.get("messages_count") or item.get("count") or item.get("chats") or item.get("negotiation_count") or len(messages)
    gid = _safe_text(item.get("id") or item.get("chat_id") or item.get("case_id")) or (group_name if message_count and not messages else "")
    return {
        "id": gid or hashlib.sha1(repr(item).encode("utf-8")).hexdigest()[:16],
        "group": group_name,
        "victim": victim,
        "started": _date_text(item.get("started") or item.get("start") or item.get("created_at") or item.get("date")),
        "ended": _date_text(item.get("ended") or item.get("end") or item.get("updated_at") or item.get("closed_at")),
        "initial_demand": item.get("initialransom") or item.get("initial_demand") or item.get("initial") or "",
        "final_demand": item.get("negotiatedransom") or item.get("final_demand") or item.get("final") or "",
        "paid": item.get("paid") if item.get("paid") is not None else "",
        "message_count": message_count,
        "status": _safe_text(item.get("status")) or ("PAID" if item.get("paid") is True else ""),
        "messages": messages,
        "source": source,
        "sources": [source],
        "raw": item.get("metadata") if isinstance(item.get("metadata"), dict) else item,
    }


def normalize_infrastructure(item: Any, group: str, source: str) -> Dict[str, Any]:
    if isinstance(item, str):
        item = {"slug": item}
    if not isinstance(item, dict):
        return {}
    address = _safe_text(item.get("address") or item.get("slug") or item.get("url") or item.get("fqdn") or item.get("value"))
    typ = _safe_text(item.get("type") or item.get("kind") or item.get("role")).upper()
    if not typ:
        typ = "ONION SITE" if ".onion" in address.lower() else ("CLEARNET" if address else "UNKNOWN")
    available = item.get("available")
    status = _safe_text(item.get("status")).upper()
    if not status:
        status = "ACTIVE" if available is True else ("INACTIVE" if available is False else "UNKNOWN")
    return {
        "id": hashlib.sha1(f"{group}|{address}|{source}".encode("utf-8")).hexdigest()[:16],
        "group": group,
        "type": typ,
        "address": address,
        "status": status,
        "first_seen": _date_text(item.get("first_seen") or item.get("firstseen")),
        "last_seen": _date_text(item.get("last_seen") or item.get("lastseen")),
        "last_checked": _date_text(item.get("last_checked") or item.get("updated_at")),
        "source": source,
        "sources": [source],
    }


def _text_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [text for text in (_safe_text(item, 160) for item in value) if text]
    text = _safe_text(value, 600)
    if not text:
        return []
    return [part.strip() for part in re.split(r"[,;|]", text) if part.strip()]


def _paginate(rows: List[Dict[str, Any]], page: int = 1, page_size: int = 50) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    page = max(1, int(page or 1))
    page_size = max(1, min(int(page_size or 50), 200))
    total = len(rows)
    start = (page - 1) * page_size
    return rows[start:start + page_size], {"page": page, "page_size": page_size, "total": total, "pages": max(1, (total + page_size - 1) // page_size)}


def _read_watchlist() -> List[Dict[str, Any]]:
    try:
        with open(WATCHLIST_PATH, "r", encoding="utf-8") as f:
            data = json.load(f)
    except OSError:
        return []
    except ValueError:
        return []
    if isinstance(data, dict):
        data = data.get("entries", [])
    if not isinstance(data, list):
        return []
    out = []
    for item in data:
        if isinstance(item, dict) and item.get("id") and item.get("type") and item.get("value"):
            out.append({
                "id": _safe_text(item.get("id"), 80),
                "type": _safe_text(item.get("type"), 40),
                "value": _safe_text(item.get("value"), 300),
                "label": _safe_text(item.get("label"), 300),
                "enabled": item.get("enabled") is not False,
                "created_at": _date_text(item.get("created_at")) or _now().isoformat().replace("+00:00", "Z"),
            })
    return out


def _write_watchlist(entries: List[Dict[str, Any]]) -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    payload = {"entries": entries, "updated_at": _now().isoformat().replace("+00:00", "Z")}
    tmp = f"{WATCHLIST_PATH}.tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    os.replace(tmp, WATCHLIST_PATH)


def watchlist_add(entry_type: str, value: str, label: str = "", enabled: bool = True) -> Dict[str, Any]:
    entry_type = _safe_text(entry_type, 40).lower().replace("_", "-")
    value = _safe_text(value, 300)
    label = _safe_text(label, 300)
    if entry_type not in {"group", "keyword", "domain", "country", "sector"}:
        raise ValueError("Watchlist type must be group, keyword, domain, country, or sector.")
    if not value:
        raise ValueError("Watchlist value is required.")
    if entry_type == "domain":
        value = _domain_from_url(value) or value.lower()
    if entry_type == "country":
        info = country_info(value)
        value = info["country_code"] or info["country"]
        label = label or info["country"]
    entry_id = hashlib.sha1(f"{entry_type}|{value.lower()}".encode("utf-8")).hexdigest()[:16]
    entry = {
        "id": entry_id,
        "type": entry_type,
        "value": value,
        "label": label,
        "enabled": bool(enabled),
        "created_at": _now().isoformat().replace("+00:00", "Z"),
    }
    with _WATCHLIST_LOCK:
        _write_watchlist([*(e for e in _read_watchlist() if e.get("id") != entry_id), entry])
    return entry


def watchlist_delete(entry_id: str) -> Dict[str, Any]:
    entry_id = _safe_text(entry_id, 80)
    with _WATCHLIST_LOCK:
        entries = _read_watchlist()
        kept = [e for e in entries if e.get("id") != entry_id]
        if len(kept) != len(entries):
            _write_watchlist(kept)
    return {"deleted": len(kept) != len(entries), "id": entry_id}


def _watch_match(entry: Dict[str, Any], victim: Dict[str, Any]) -> str:
    typ = entry.get("type")
    value = _safe_text(entry.get("value"), 300).lower()
    if not value:
        return ""
    if typ == "group" and value == (victim.get("group") or "").lower():
        return "group"
    if typ == "domain":
        domain = (victim.get("domain") or _domain_from_url(victim.get("website") or "")).lower()
        if domain and (value == domain or domain.endswith(f".{value}")):
            return "domain"
    if typ == "country":
        watched = country_info(value)
        actual = country_info(victim.get("country") or victim.get("country_code") or "")
        if watched["country_code"] and watched["country_code"] == actual["country_code"]:
            return "country"
        if watched["country"].lower() and watched["country"].lower() == actual["country"].lower():
            return "country"
    if typ == "sector" and value in (victim.get("sector") or "").lower():
        return "sector"
    if typ == "keyword":
        haystack = " ".join(_safe_text(victim.get(k), 1000).lower() for k in ("name", "domain", "website", "group", "country", "sector", "description"))
        if value in haystack:
            return "keyword"
    return ""


# The claims, groups and their history live in ransomware_intel; these names stay for other modules.
def recent_victims(days: int = 30, rwlive_key: str = "") -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    import ransomware_intel
    return ransomware_intel.legacy_victims(days, rwlive_key)


def groups(days: int = 30, rwlive_key: str = "") -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    import ransomware_intel
    return ransomware_intel.legacy_groups(days, rwlive_key)


def group_profile(name: str, rwlive_key: str = "", days: int = 365) -> Dict[str, Any]:
    import ransomware_intel
    return ransomware_intel.group_profile({"group": name, "rwlive_key": rwlive_key, "days": days})


def infrastructure_page(params: Dict[str, Any]) -> Dict[str, Any]:
    rows = []
    sources = []
    group_rows, sources = groups(30, params.get("rwlive_key") or "")
    selected_group = params.get("group") or ""
    candidates = [g for g in group_rows if not selected_group or (g.get("name") or "").lower() == selected_group.lower()]
    # One remote profile request per group: fetching up to 80 of them in series
    # held this endpoint open for minutes (measured >180s). Fetch them in
    # parallel and stop at a wall-clock budget; anything slower is skipped
    # rather than blocking the page.
    key = params.get("rwlive_key") or ""
    budget = float(os.environ.get("MANTIS_INFRA_PAGE_BUDGET_S", "45"))
    deadline = time.monotonic() + max(5.0, budget)
    page_no = int(params.get("page") or 1)
    page_size = int(params.get("page_size") or 50)
    has_filters = any(params.get(k) for k in ("q", "type", "status", "source"))
    # Filters are applied after collection, so they need every group; an
    # unfiltered request only needs enough rows to fill the requested page.
    target_rows = None if has_filters else max(1, page_no) * page_size

    def _fetch(group_name: str) -> List[Dict[str, Any]]:
        try:
            return group_profile(group_name, key, 30).get("infrastructure") or []
        except Exception:
            return []

    pool = ThreadPoolExecutor(max_workers=8, thread_name_prefix="ransom-infra")
    try:
        futures = [pool.submit(_fetch, g.get("name") or "") for g in candidates[:80]]
        for fut in as_completed(futures, timeout=max(1.0, deadline - time.monotonic())):
            try:
                rows.extend(fut.result())
            except Exception:
                continue
            if target_rows is not None and len(rows) >= target_rows:
                break
    except TimeoutError:
        logger.warning("infrastructure page budget of %.0fs exhausted; %d group profiles skipped",
                       budget, max(0, len(candidates[:80]) - len(rows)))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    q = (params.get("q") or "").lower()
    typ = (params.get("type") or "").lower()
    status = (params.get("status") or "").lower()
    source = (params.get("source") or "").lower()
    if q:
        rows = [r for r in rows if q in " ".join([r.get("group", ""), r.get("type", ""), r.get("address", "")]).lower()]
    if typ:
        rows = [r for r in rows if typ in (r.get("type") or "").lower()]
    if status:
        rows = [r for r in rows if status in (r.get("status") or "").lower()]
    if source:
        rows = [r for r in rows if source in (r.get("source") or "").lower()]
    page, pagination = _paginate(rows, page_no, page_size)
    return {"sources": sources, "infrastructure": page, "pagination": pagination}


def negotiations_page(params: Dict[str, Any]) -> Dict[str, Any]:
    rows = []
    sources = []
    api_key = params.get("rwlive_key") or ""
    q = (params.get("q") or "").strip()
    group = (params.get("group") or "").strip() or q
    if query_ransomware_live_negotiations:
        result = query_ransomware_live_negotiations(group, getattr(api_key, "key", api_key), limit=int(params.get("limit") or 100), offset=0)
        sources.append(_source_status("Ransomware.live Negotiations", result))
        if isinstance(result, dict) and not result.get("error") and not result.get("status") == "error":
            rows.extend([n for n in (normalize_negotiation(x, "Ransomware.live", group) for x in result.get("negotiations", [])) if n.get("id")])
    else:
        sources.append(_provider_error("Ransomware.live Negotiations", "Negotiation provider is not available"))

    ql = q.lower()
    status = (params.get("status") or "").lower()
    if ql:
        rows = [r for r in rows if ql in " ".join(_safe_text(r.get(k), 500).lower() for k in ("group", "victim", "id", "status"))]
    if status:
        rows = [r for r in rows if status in (r.get("status") or "").lower()]
    rows.sort(key=lambda r: r.get("started") or r.get("ended") or "", reverse=True)
    page, pagination = _paginate(rows, int(params.get("page") or 1), int(params.get("page_size") or 50))
    return {"sources": sources, "negotiations": page, "pagination": pagination}


def actors_page(params: Dict[str, Any]) -> Dict[str, Any]:
    data = _ransomlook("/actors/", ttl=3600)
    rows = []
    if not (isinstance(data, dict) and data.get("status") == "error"):
        for item in _listify(data):
            if isinstance(item, dict):
                groups = []
                for key in ("groups", "associated_groups", "ransomware_groups", "gangs", "operations", "families"):
                    groups.extend(_text_list(item.get(key)))
                forums = []
                for key in ("forums", "associated_forums", "markets", "channels"):
                    forums.extend(_text_list(item.get(key)))
                rows.append({
                    "name": _safe_text(item.get("name")),
                    "aliases": _text_list(item.get("aliases") or item.get("aka") or item.get("altname")),
                    "associated_groups": list(dict.fromkeys(groups)),
                    "associated_forums": list(dict.fromkeys(forums)),
                    "role": _safe_text(item.get("role") or item.get("type")),
                    "description": _safe_text(item.get("description") or item.get("bio") or item.get("summary")),
                    "first_seen": _date_text(item.get("first_seen") or item.get("firstseen") or item.get("created_at")),
                    "last_seen": _date_text(item.get("last_seen") or item.get("lastseen") or item.get("updated_at")),
                    "profile_url": _safe_text(item.get("url") or item.get("link") or item.get("profile_url")),
                    "source": "RansomLook",
                    "raw": item,
                })
    q = (params.get("q") or "").lower()
    if q:
        rows = [r for r in rows if q in " ".join([r.get("name", ""), " ".join(r.get("aliases") or [])]).lower()]
    page, pagination = _paginate(rows, int(params.get("page") or 1), int(params.get("page_size") or 50))
    return {"sources": [_source_status("RansomLook Actors", data)], "actors": page, "pagination": pagination}


def press_8k_page(params: Dict[str, Any]) -> Dict[str, Any]:
    api_key = params.get("rwlive_key") or ""
    country = _safe_text(params.get("country") or "", 20).upper()
    q = _safe_text(params.get("q") or "", 160).lower()
    sources = []

    press_raw = _rwlive("/press/recent", api_key, params={"country": country}, ttl=1800)
    sources.append(_source_status("Ransomware.live Press", press_raw))
    press_rows = []
    if not (isinstance(press_raw, dict) and press_raw.get("status") == "error"):
        for item in _listify(press_raw):
            if isinstance(item, dict):
                row = {
                    "title": _safe_text(item.get("title") or item.get("organization") or item.get("victim") or item.get("domain")),
                    "organization": _safe_text(item.get("organization") or item.get("victim") or item.get("company")),
                    "country": _safe_text(item.get("country")),
                    "sector": _safe_text(item.get("sector") or item.get("activity")),
                    "date": _date_text(item.get("date") or item.get("published") or item.get("added")),
                    "domain": _safe_text(item.get("domain") or item.get("website")),
                    "ransomware_link": _safe_text(item.get("ransomware_link") or item.get("permalink")),
                    "source_url": _safe_text(item.get("source_url") or item.get("url") or item.get("link")),
                    "infostealer": item.get("infostealer") or "",
                    "source": "Ransomware.live",
                    "raw": item,
                }
                if row["title"] or row["organization"]:
                    press_rows.append(_enrich_country(row))

    if q:
        press_rows = [r for r in press_rows if q in " ".join(_safe_text(r.get(k), 600).lower() for k in ("title", "organization", "country", "sector", "domain", "source_url"))]
    return {"sources": sources, "press": press_rows[:100]}


def detection_iocs_page(params: Dict[str, Any]) -> Dict[str, Any]:
    api_key = params.get("rwlive_key") or ""
    group = _safe_text(params.get("group") or params.get("q") or "", 120)
    ioc_type = _safe_text(params.get("ioc_type") or params.get("type") or "", 40).lower()
    sources = []
    if group:
        yara_raw = _rwlive(f"/yara/{urllib.parse.quote(group, safe='')}", api_key, ttl=3600)
        ioc_raw = _rwlive(f"/iocs/{urllib.parse.quote(group, safe='')}", api_key, params={"type": ioc_type}, ttl=3600)
    else:
        yara_raw = _rwlive("/yara", api_key, ttl=3600)
        ioc_raw = _rwlive("/iocs", api_key, params={"type": ioc_type}, ttl=3600)
    sources.append(_source_status("Ransomware.live YARA", yara_raw))
    sources.append(_source_status("Ransomware.live IOCs", ioc_raw))

    yara_rows = []
    if not (isinstance(yara_raw, dict) and yara_raw.get("status") == "error"):
        for item in _listify(yara_raw):
            if isinstance(item, dict):
                yara_rows.append({
                    "group": _safe_text(item.get("group") or item.get("name") or group),
                    "filename": _safe_text(item.get("filename") or item.get("file") or item.get("rule")),
                    "count": item.get("count") or item.get("rules") or "",
                    "content": _safe_text(item.get("content") or item.get("text"), 20000),
                    "raw": item,
                })
            elif item:
                yara_rows.append({"group": _safe_text(item), "filename": "", "count": "", "content": "", "raw": item})

    ioc_rows = []
    if not (isinstance(ioc_raw, dict) and ioc_raw.get("status") == "error"):
        if isinstance(ioc_raw, dict) and any(isinstance(v, list) for v in ioc_raw.values()):
            for typ, values in ioc_raw.items():
                if isinstance(values, list):
                    for value in values[:500]:
                        ioc_rows.append({"group": group, "type": _safe_text(typ), "value": _safe_text(value, 2000), "raw": value})
        for item in _listify(ioc_raw):
            if isinstance(item, dict):
                ioc_rows.append({
                    "group": _safe_text(item.get("group") or item.get("name") or group),
                    "type": _safe_text(item.get("type") or item.get("ioc_type")),
                    "count": item.get("count") or item.get("total") or "",
                    "value": _safe_text(item.get("value") or item.get("ioc") or item.get("indicator"), 2000),
                    "raw": item,
                })
            elif item:
                ioc_rows.append({"group": group, "type": ioc_type, "value": _safe_text(item, 2000), "raw": item})
    return {"sources": sources, "group": group, "yara": yara_rows[:200], "iocs": ioc_rows[:500]}


def csirt_stats_page(params: Dict[str, Any]) -> Dict[str, Any]:
    api_key = params.get("rwlive_key") or ""
    country = _safe_text(params.get("country") or params.get("q") or "", 20).upper()
    sources = []
    stats_raw = _rwlive("/stats", api_key, ttl=1800)
    sectors_raw = _rwlive("/listsectors", api_key, ttl=3600)
    sources.append(_source_status("Ransomware.live Stats", stats_raw))
    sources.append(_source_status("Ransomware.live Sectors", sectors_raw))
    csirt_raw = []
    if country:
        csirt_raw = _rwlive(f"/csirt/{urllib.parse.quote(country, safe='')}", api_key, ttl=86400)
        sources.append(_source_status("Ransomware.live CSIRT", csirt_raw))
    sectors = []
    if not (isinstance(sectors_raw, dict) and sectors_raw.get("status") == "error"):
        for item in _listify(sectors_raw):
            if isinstance(item, dict):
                sectors.append({"sector": _safe_text(item.get("sector") or item.get("name") or item.get("activity")), "count": item.get("count") or item.get("victims") or ""})
            elif item:
                sectors.append({"sector": _safe_text(item), "count": ""})
    contacts = []
    if country and not (isinstance(csirt_raw, dict) and csirt_raw.get("status") == "error"):
        for item in _listify(csirt_raw):
            if isinstance(item, dict):
                contacts.append({
                    "name": _safe_text(item.get("name") or item.get("team") or item.get("organization")),
                    "country": _safe_text(item.get("country") or country),
                    "email": _safe_text(item.get("email") or item.get("contact")),
                    "phone": _safe_text(item.get("phone")),
                    "website": _safe_text(item.get("website") or item.get("url")),
                    "source": _safe_text(item.get("source") or item.get("provider")),
                    "raw": item,
                })
    return {"sources": sources, "stats": stats_raw if isinstance(stats_raw, dict) else {}, "sectors": sectors[:300], "csirt": contacts, "country": country}


def ttps_vulnerabilities_page(params: Dict[str, Any]) -> Dict[str, Any]:
    rows_ttp = []
    rows_vuln = []
    source_statuses = []
    group_rows, source_statuses = groups(30, params.get("rwlive_key") or "")
    for group in group_rows[:40]:
        raw = _rwlive(f"/groups/{urllib.parse.quote(group.get('name') or '', safe='')}", params.get("rwlive_key") or "", ttl=3600)
        if isinstance(raw, dict) and raw.get("status") == "error":
            continue
        for ttp in raw.get("ttps", []) if isinstance(raw, dict) and isinstance(raw.get("ttps"), list) else []:
            if isinstance(ttp, dict):
                rows_ttp.append({"group": group.get("name"), "technique_id": _safe_text(ttp.get("id") or ttp.get("technique_id")),
                                 "technique_name": _safe_text(ttp.get("name") or ttp.get("technique")),
                                 "tactic": _safe_text(ttp.get("tactic")), "source": "Ransomware.live"})
        for vuln in raw.get("vulnerabilities", []) if isinstance(raw, dict) and isinstance(raw.get("vulnerabilities"), list) else []:
            if isinstance(vuln, dict):
                rows_vuln.append({"cve": _safe_text(vuln.get("cve") or vuln.get("id")), "group": group.get("name"),
                                  "description": _safe_text(vuln.get("description")), "first_seen": _date_text(vuln.get("first_seen")),
                                  "last_seen": _date_text(vuln.get("last_seen")), "source": "Ransomware.live"})
    return {"sources": source_statuses, "ttps": rows_ttp, "vulnerabilities": rows_vuln}


def watchlist_page(params: Dict[str, Any]) -> Dict[str, Any]:
    entries = _read_watchlist()
    victims, sources = recent_victims(int(params.get("days") or 30), params.get("rwlive_key") or "")
    matches = []
    for entry in entries:
        if entry.get("enabled") is False:
            continue
        for victim in victims:
            field = _watch_match(entry, victim)
            if field:
                matches.append({"entry": entry, "matched_field": field, "victim": _enrich_country(victim)})
    matches.sort(key=lambda m: m["victim"].get("discovered_at") or "", reverse=True)
    page, pagination = _paginate(matches, int(params.get("page") or 1), int(params.get("page_size") or 50))
    return {"sources": sources, "entries": entries, "matches": page, "pagination": pagination}


def _page_snapshot_params(page_name: str, params: Dict[str, Any]) -> Dict[str, Any]:
    clean = {
        str(key): value for key, value in params.items()
        if key not in {"rwlive_key", "force_refresh", "rebuild_snapshot"} and value not in (None, "")
    }
    import ransomware_intel
    clean["access"] = ransomware_intel.access(params.get("rwlive_key") or "").scope  # pages of earlier versions have no access and are not read
    clean["page_name"] = page_name
    return clean


def _page_builder(page_name: str, params: Dict[str, Any]):
    effective = dict(params)
    builders = {
        "infrastructure": lambda: infrastructure_page(effective),
        "negotiations": lambda: negotiations_page(effective),
        "actors": lambda: actors_page(effective),
        "ttps-vulnerabilities": lambda: ttps_vulnerabilities_page(effective),
        "press-8k": lambda: press_8k_page(effective),
        "detection-iocs": lambda: detection_iocs_page(effective),
        "csirt-stats": lambda: csirt_stats_page(effective),
        "watchlist": lambda: watchlist_page(effective),
    }
    if page_name not in builders:
        raise ValueError(f"Unknown ransomware monitor page: {page_name}")
    return builders[page_name]


def _snapshot_response(data: Any, mode: str, snapshot_at: str, message: str = "") -> Any:
    if not isinstance(data, dict):
        return data
    out = dict(data)
    out["_snapshot"] = {
        "mode": mode,
        "snapshot_at": snapshot_at,
        "message": message,
    }
    return out


def serve_page(page_name: str, params: Dict[str, Any] | None = None, force_refresh: bool = False,
               rebuild_snapshot: bool = False) -> Dict[str, Any]:
    """Serve a fast persisted page result, refreshing only when explicitly requested.

    Startup and the daily scheduler call this with ``force_refresh=True``. Normal
    navigation reads the latest successful page snapshot immediately.
    """
    import ransomware_intel
    params = dict(params or {})
    params["rwlive_key"] = ransomware_intel.access(params.get("rwlive_key") or "")
    if page_name in ransomware_intel.PAGES:
        return ransomware_intel.PAGES[page_name]({**params, "force_refresh": bool(force_refresh)})
    clean_params = _page_snapshot_params(page_name, params)
    scope = clean_params["access"]
    snapshot_id = _snapshot_identity("page", "MANTIS", page_name, clean_params)
    on_disk = not scope or ransomware_intel.may_cache_on_disk()
    category = os.path.join(RESTRICTED, scope, "pages") if scope else "pages"
    previous = _load_snapshot(category, snapshot_id) if on_disk else _cache_get((scope, "page", snapshot_id), SNAPSHOT_INTERVAL_SECONDS)
    if previous and not force_refresh and not rebuild_snapshot and page_name != "watchlist":  # an entry that was just added must be in it
        return _snapshot_response(
            previous.get("data", {}), "cache", previous.get("fetched_at", ""),
            "Served from the latest daily snapshot",
        )

    def build() -> Tuple[Dict[str, Any], bool]:
        _REFRESH_CONTEXT.used_fallback = False
        result = _page_builder(page_name, params)()
        return result, bool(getattr(_REFRESH_CONTEXT, "used_fallback", False))

    try:
        if force_refresh and not getattr(_REFRESH_CONTEXT, "force", False):
            with _live_refresh_scope():
                result, used_fallback = build()
        else:
            result, used_fallback = build()
    except Exception:
        logger.exception("Ransomware snapshot build failed for %s", page_name)
        if previous:
            return _snapshot_response(
                previous.get("data", {}), "stale", previous.get("fetched_at", ""),
                "Refresh failed; using the last successful snapshot",
            )
        raise

    sources = result.get("sources", []) if isinstance(result, dict) else []
    any_failed = any(
        source.get("status") == "error" for source in sources if isinstance(source, dict)
    )
    denied = any(source.get("auth_error") for source in sources if isinstance(source, dict))
    if any_failed and previous and scope and not denied:
        return _snapshot_response(
            previous.get("data", {}), "stale", previous.get("fetched_at", ""),
            "A live provider failed; using the last complete snapshot",
        )

    fetched_at = _utc_text()
    envelope = {
        "version": 1,
        "kind": "page",
        "page": page_name,
        "params": clean_params,
        "fetched_at": fetched_at,
        "data": result,
    }
    if denied:
        _drop_snapshot(category, snapshot_id)
        _CACHE.pop((scope, "page", snapshot_id), None)  # an answer without the denied source is not what this credential may read later
    elif on_disk:
        _save_snapshot(category, snapshot_id, envelope)
    else:
        _cache_set((scope, "page", snapshot_id), envelope)
    mode = "stale" if used_fallback else "live"
    message = "Live refresh used one or more saved provider snapshots" if used_fallback else "Live providers refreshed successfully"
    return _snapshot_response(result, mode, fetched_at, message)


def refresh_daily_snapshots(reason: str = "scheduled") -> Dict[str, Any]:
    """Refresh the ransomware intelligence data in the background."""
    import ransomware_intel
    logger.info("Starting ransomware intelligence %s refresh", reason)
    results = ransomware_intel.refresh_all()
    logger.info("Ransomware intelligence %s refresh complete: %s", reason, results)
    return results


def _snapshot_scheduler_loop() -> None:
    refresh_daily_snapshots("startup")
    while not _SNAPSHOT_STOP.wait(SNAPSHOT_INTERVAL_SECONDS):
        refresh_daily_snapshots("daily")


def start_snapshot_scheduler() -> None:
    global _SNAPSHOT_THREAD
    if _SNAPSHOT_THREAD and _SNAPSHOT_THREAD.is_alive():
        return
    _SNAPSHOT_STOP.clear()
    _SNAPSHOT_THREAD = threading.Thread(
        target=_snapshot_scheduler_loop,
        name="ransomware-daily-snapshots",
        daemon=True,
    )
    _SNAPSHOT_THREAD.start()


def stop_snapshot_scheduler() -> None:
    _SNAPSHOT_STOP.set()
