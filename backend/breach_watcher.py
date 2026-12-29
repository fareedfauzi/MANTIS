"""Breach Watcher Engine: Multi-source Data Breach & Leak Monitoring module for MANTIS.

Aggregates intelligence from:
1. DailyDarkWeb (RSS) - https://dailydarkweb.net/feed/
2. HaveIBeenPwned Breaches (RSS & API v3) - https://haveibeenpwned.com/feed/breaches/ & https://haveibeenpwned.com/api/v3/
3. DataBreaches.net (RSS) - https://databreaches.net/feed/
4. DarkWebInformer (RSS) - https://darkwebinformer.com/rss/
5. Securenza CTI (RSS) - https://news.securenza.be/rss.xml
6. Infostealers Stats (GitHub Dataset) - https://raw.githubusercontent.com/infostealers-stats/data-breach/main/README.md
7. RecentBreaches API - https://recentbreaches.com/developers
8. DataBreach.watch API - https://databreach.watch/api
9. Leak-Lookup API - https://leak-lookup.com/api/search
"""

import html
import json
import logging
import os
import re
import threading
import time
from email.utils import parsedate_to_datetime
from urllib.parse import quote
from typing import Any, Dict, List, Optional
from concurrent.futures import ThreadPoolExecutor
import feedparser
import requests

import data_safety

logger = logging.getLogger("mantis.breach_watcher")

HTTP_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Accept": "application/json, application/rss+xml, application/xml, text/html, */*",
}

HIBP_FEED = "HaveIBeenPwned"

# Cache structure to avoid hammering APIs
FEED_SOURCES = ("DailyDarkWeb", HIBP_FEED, "DataBreaches.net", "DarkWebInformer", "RecentBreaches", "RecentBreaches Leaks", "DataBreach.watch")

CACHE_TTL_SECONDS = 600  # 10 minutes
_cache_store = {
    "feed_items": [],
    "feed_items_ts": 0,
    "hibp_breaches": [],
    "hibp_breaches_ts": 0,
    "hibp_latest": {},
    "hibp_latest_ts": 0,
    "hibp_dataclasses": [],
    "hibp_dataclasses_ts": 0,
}


_refresh_lock = threading.Lock()


def _published_sort_key(value: Any) -> float:
    """Normalise RFC-822 and ISO-8601 date strings to a timestamp so mixed feeds sort correctly."""
    text = str(value or "").strip()
    if not text:
        return 0.0
    try:
        return parsedate_to_datetime(text).timestamp()
    except (TypeError, ValueError, IndexError):
        pass
    from datetime import datetime, timezone
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00").replace(" ", "T", 1))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.timestamp()
    except ValueError:
        pass
    match = re.search(r"(\d{4})-(\d{2})-(\d{2})", text)
    if match:
        try:
            return datetime(int(match.group(1)), int(match.group(2)), int(match.group(3)), tzinfo=timezone.utc).timestamp()
        except ValueError:
            return 0.0
    return 0.0


def _iso_date(value: Any) -> str:
    """ISO form of a feed date. Date-only values stay date-only; unreadable values are kept as text."""
    text = str(value or "").strip()
    if not text or re.fullmatch(r"\d{4}-\d{2}-\d{2}", text):
        return text
    stamp = _published_sort_key(text)
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp)) if stamp else text


# How well a report is established. Extortion listings and forum posts are claims by the attacker.
CONFIRMED = "confirmed"    # the organization or a regulator reported it, or HIBP verified the data
REPORTED = "reported"      # described in news coverage; not assessed further
UNVERIFIED = "unverified"  # claimed by a threat actor or an unnamed source

_CLAIM_WORDS = re.compile(r"\b(alleg(?:ed|edly|ing)|claim(?:s|ed|ing)?|purported(?:ly)?|reportedly|listed by|for sale|selling|access sale)\b", re.I)


def _news_verification(title: str, summary: str) -> str:
    return UNVERIFIED if _CLAIM_WORDS.search(f"{title} {summary}") else REPORTED


def _clean_text(val: Any, limit: int = 400) -> str:
    text = re.sub(r"<[^>]+>", " ", str(val or ""))
    text = html.unescape(text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:limit]


def _listify(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        for key in ("breaches", "leaks", "items", "results", "data", "value"):
            nested = value.get(key)
            if isinstance(nested, list):
                return nested
    return []


def _join_summary_parts(parts: List[Any], limit: int = 500) -> str:
    cleaned = [_clean_text(part, 160) for part in parts if _clean_text(part, 160)]
    return _clean_text(" | ".join(cleaned), limit)


def _format_list(values: Any, limit: int = 6) -> str:
    if not values:
        return ""
    if isinstance(values, list):
        return ", ".join(_clean_text(v, 80) for v in values[:limit] if _clean_text(v, 80))
    return _clean_text(values, 160)


# ---------------------------------------------------------------------------
# 1. Feed Fetchers (RSS & GitHub Markdown)
# ---------------------------------------------------------------------------
def _fetch_rss_feed(source_name: str, url: str) -> List[Dict[str, Any]]:
    items = []
    try:
        resp = requests.get(url, headers=HTTP_HEADERS, timeout=10)
        if resp.status_code != 200:
            logger.warning(f"Feed {source_name} HTTP {resp.status_code}")
            return items
        parsed = feedparser.parse(resp.content)
        for entry in getattr(parsed, "entries", [])[:30]:
            title = _clean_text(getattr(entry, "title", ""), 250)
            summary = _clean_text(
                getattr(entry, "summary", "") or getattr(entry, "description", ""),
                500
            )
            pub = str(getattr(entry, "published", "") or getattr(entry, "updated", "") or "")
            link = getattr(entry, "link", "") or url
            item = {
                "source": source_name,
                "title": title or source_name,
                "summary": summary,
                "published": _iso_date(pub),
                "url": link,
                "type": "rss",
                "verification": _news_verification(title, summary),
            }
            if source_name == HIBP_FEED:
                # "Example - 1,234 breached accounts"
                match = re.match(r"(.+?) - ([\d,]+) breached accounts?$", title)
                if match:
                    item["organization"] = match.group(1)
                    item["accounts"] = int(match.group(2).replace(",", ""))
                item["hibp_name"] = link.rstrip("/").rsplit("/", 1)[-1]
            items.append(item)
    except Exception as exc:
        logger.warning(f"Error fetching RSS {source_name}: {exc}")
    return items


def _fetch_infostealers_github() -> List[Dict[str, Any]]:
    """Deprecated: brittle README markdown table scraping removed in favor of structured feeds."""
    return []


def _listing_actor(title: Any) -> str:
    match = re.search(r"\blisted by (.+?)(?: ransomware(?: group)?| extortion group| group)?$", _clean_text(title, 250), re.I)
    return match.group(1).strip() if match else ""


def _organization_key(name: Any) -> str:
    text = re.sub(r"[^\w\s]", " ", str(name or "").lower())
    words = [w for w in text.split() if w not in _COMPANY_SUFFIXES]
    return " ".join(words)


_COMPANY_SUFFIXES = {"inc", "llc", "ltd", "limited", "corp", "corporation", "co", "plc", "gmbh", "sa", "ag", "the", "usa"}
_GROUP_WINDOW_SECONDS = 45 * 86400
_PROVENANCE = ("source", "title", "summary", "published", "url", "verification")


def group_reports(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Merges reports of one incident: the same link, or the same organization within 45 days.

    Reports that name two different threat actors stay separate, because one organization can be hit twice.
    Every original report is kept in `reports`.
    """
    groups: List[Dict[str, Any]] = []
    by_url: Dict[str, Dict[str, Any]] = {}
    by_org: Dict[str, List[Dict[str, Any]]] = {}
    for item in items:
        url, org = item.get("url") or "", _organization_key(item.get("organization"))
        when, actor = _published_sort_key(item.get("published")), (item.get("actor") or "").lower()
        group = by_url.get(url) if url else None  # a missing link identifies nothing
        if group is None and len(org) >= 3:
            group = next((g for g in by_org.get(org, [])
                          if abs(_published_sort_key(g["published"]) - when) <= _GROUP_WINDOW_SECONDS
                          and (not actor or not g.get("actor") or g["actor"].lower() == actor)), None)
        report = {key: item.get(key, "") for key in _PROVENANCE}
        if group is None:
            group = {**item, "reports": [report]}
            groups.append(group)
        else:
            group["reports"].append(report)
            for key in ("organization", "actor", "country", "sector", "data_exposed", "accounts", "hibp_name"):
                if not group.get(key) and item.get(key):
                    group[key] = item[key]
            if item.get("verification") == CONFIRMED:
                group["verification"] = CONFIRMED
        if url:
            by_url.setdefault(url, group)
        if len(org) >= 3 and group not in by_org.setdefault(org, []):
            by_org[org].append(group)
    return groups


def _fetch_recentbreaches() -> List[Dict[str, Any]]:
    items = []
    try:
        resp = requests.get("https://recentbreaches.com/api/breaches?limit=50", headers=HTTP_HEADERS, timeout=12)
        if resp.status_code != 200:
            logger.warning(f"RecentBreaches breaches HTTP {resp.status_code}")
        else:
            for record in _listify(resp.json())[:50]:
                if not isinstance(record, dict):
                    continue
                org = record.get("organization") or record.get("company") or ""
                severity = record.get("severity") or ""
                tier = record.get("tier") or ""
                industry = record.get("industry") or ""
                country = record.get("country") or ""
                exposed = record.get("data_exposed") or ""
                items.append({
                    "source": "RecentBreaches",
                    "title": _clean_text(record.get("title") or org or "Recent breach", 250),
                    "summary": _join_summary_parts([
                        org and f"Organization: {org}",
                        severity and f"Severity: {severity}",
                        tier and f"Tier: {tier}",
                        industry and f"Industry: {industry}",
                        country and f"Country: {country}",
                        exposed and f"Data exposed: {exposed}",
                    ]),
                    "published": _clean_text(record.get("date") or record.get("updated") or "", 80),
                    "url": record.get("url") or record.get("company_url") or "https://recentbreaches.com/",
                    "type": "api",
                    "organization": _clean_text(org, 160),
                    "actor": _listing_actor(record.get("title")),
                    "country": _clean_text(country, 80),
                    "sector": _clean_text(industry, 80),
                    "data_exposed": _clean_text(_format_list(exposed), 200),
                    "verification": CONFIRMED if str(tier).lower() in ("verified", "confirmed") else UNVERIFIED,
                })
    except Exception as exc:
        logger.warning(f"Error fetching RecentBreaches breaches: {exc}")

    try:
        resp = requests.get("https://recentbreaches.com/api/leaks", headers=HTTP_HEADERS, timeout=12)
        if resp.status_code != 200:
            logger.warning(f"RecentBreaches leaks HTTP {resp.status_code}")
        else:
            for record in _listify(resp.json())[:50]:
                if not isinstance(record, dict):
                    continue
                victim = record.get("victim") or ""
                group = record.get("group") or ""
                title = f"{victim} listed by {group}" if victim and group else victim or group or "Recent extortion leak listing"
                items.append({
                    "source": "RecentBreaches Leaks",
                    "title": _clean_text(title, 250),
                    "summary": _join_summary_parts([
                        group and f"Group: {group}",
                        record.get("sector") and f"Sector: {record.get('sector')}",
                        record.get("country") and f"Country: {record.get('country')}",
                        record.get("claim") and f"Claim: {record.get('claim')}",
                        record.get("status") and f"Status: {record.get('status')}",
                        record.get("listed_ago") and f"Listed: {record.get('listed_ago')}",
                    ]),
                    "published": _clean_text(record.get("listed") or record.get("updated") or "", 80),
                    "url": record.get("url") or record.get("source_url") or "https://recentbreaches.com/",
                    "type": "api",
                    "organization": _clean_text(victim, 160),
                    "actor": _clean_text(group, 80),
                    "country": _clean_text(record.get("country"), 80),
                    "sector": "" if str(record.get("sector") or "").lower() == "not found" else _clean_text(record.get("sector"), 80),
                    "data_exposed": _clean_text(record.get("claim"), 200),
                    "verification": UNVERIFIED,
                })
    except Exception as exc:
        logger.warning(f"Error fetching RecentBreaches leaks: {exc}")

    return items


def _fetch_databreach_watch() -> List[Dict[str, Any]]:
    items = []
    url = "https://databreach.watch/api/public/v1/breaches?limit=25"
    headers = dict(HTTP_HEADERS)
    api_key = os.getenv("DATABREACH_WATCH_API_KEY", "").strip()
    if api_key:
        headers["X-LegalPulse-Key"] = api_key

    try:
        resp = requests.get(url, headers=headers, timeout=12)
        if resp.status_code != 200:
            logger.warning(f"DataBreach.watch HTTP {resp.status_code}")
            return items
        for record in _listify(resp.json())[:50]:
            if not isinstance(record, dict):
                continue
            company = record.get("company") or record.get("organization") or ""
            data_types = _format_list(record.get("data_types"))
            states = _format_list(record.get("states_affected"))
            items.append({
                "source": "DataBreach.watch",
                "title": _clean_text(company or record.get("title") or "Data Breach Watch record", 250),
                "summary": _join_summary_parts([
                    record.get("summary"),
                    record.get("sector") and f"Sector: {record.get('sector')}",
                    data_types and f"Data types: {data_types}",
                    states and f"States affected: {states}",
                    record.get("certainty_level") and f"Certainty: {record.get('certainty_level')}",
                    record.get("status") and f"Status: {record.get('status')}",
                ]),
                "published": _clean_text(record.get("date_discovered") or record.get("last_updated") or "", 80),
                "url": record.get("permalink") or (f"https://databreach.watch/breach/{record.get('id')}" if record.get("id") else "https://databreach.watch/"),
                "type": "api",
                "organization": _clean_text(company, 160),
                "sector": _clean_text(record.get("sector"), 80),
                "data_exposed": data_types,
                "verification": CONFIRMED if re.search(r"regulat|attorney general|filing", str(record.get("summary") or ""), re.I) else REPORTED,
            })
    except Exception as exc:
        logger.warning(f"Error fetching DataBreach.watch: {exc}")
    return items


def fetch_all_breach_feeds(force_refresh: bool = False) -> List[Dict[str, Any]]:
    now = time.time()
    if not force_refresh and _cache_store["feed_items"] and (now - _cache_store["feed_items_ts"] < CACHE_TTL_SECONDS):
        return _cache_store["feed_items"]

    with _refresh_lock:
        now = time.time()
        if not force_refresh and _cache_store["feed_items"] and (now - _cache_store["feed_items_ts"] < CACHE_TTL_SECONDS):
            return _cache_store["feed_items"]
        return _refresh_feed_items(now)


def _refresh_feed_items(now: float) -> List[Dict[str, Any]]:
    feeds_to_fetch = [
        ("DailyDarkWeb", "https://dailydarkweb.net/feed/"),
        (HIBP_FEED, "https://haveibeenpwned.com/feed/breaches/"),
        ("DataBreaches.net", "https://databreaches.net/feed/"),
        ("DarkWebInformer", "https://darkwebinformer.com/rss/"),
        # Securenza CTI is already collected in cti_articles.db; omitted here to avoid duplicate polling.
    ]

    all_items = []
    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(_fetch_rss_feed, name, url) for name, url in feeds_to_fetch]
        futures.append(pool.submit(_fetch_recentbreaches))
        futures.append(pool.submit(_fetch_databreach_watch))

        for f in futures:
            try:
                all_items.extend(f.result())
            except Exception:
                pass

    if not all_items and _cache_store["feed_items"]:
        # Every upstream failed: keep serving stale data and retry soon instead of wiping the feed.
        _cache_store["feed_items_ts"] = now - CACHE_TTL_SECONDS + 60
        return _cache_store["feed_items"]

    all_items.sort(key=lambda x: _published_sort_key(x.get("published")), reverse=True)
    _cache_store["feed_items"] = all_items
    _cache_store["feed_items_ts"] = now
    return all_items


def _apply_hibp_verification(items: List[Dict[str, Any]]) -> None:
    """HIBP marks whether it verified a breach. An unreachable catalog is asked for at most once per cache period."""
    if not _cache_store["hibp_breaches"] and time.time() - _cache_store.get("hibp_attempt_ts", 0) > CACHE_TTL_SECONDS:
        _cache_store["hibp_attempt_ts"] = time.time()
        get_hibp_breaches()
    flags = {str(b.get("Name")): b.get("IsVerified") for b in _cache_store["hibp_breaches"] if isinstance(b, dict)}
    for item in items:
        flag = flags.get(item.get("hibp_name"))
        if flag is not None:
            item["verification"] = CONFIRMED if flag else UNVERIFIED


def get_breach_feed(page: int = 1, page_size: int = 20, query: str = "", source_filter: str = "",
                    refresh: bool = False, verification: str = "") -> Dict[str, Any]:
    """Incidents, newest first. Related reports are grouped and listed under `reports`."""
    raw = [dict(i) for i in fetch_all_breach_feeds(force_refresh=refresh)]
    _apply_hibp_verification(raw)
    sources: Dict[str, int] = {}
    for item in raw:
        sources[item["source"]] = sources.get(item["source"], 0) + 1
    items = group_reports(raw)

    if query:
        q = query.lower()
        items = [i for i in items if q in " ".join(
            [str(i.get(k) or "") for k in ("organization", "actor", "country", "sector")]
            + [f"{r['title']} {r['summary']} {r['source']}" for r in i["reports"]]).lower()]
    if source_filter:
        sf = source_filter.lower()
        items = [i for i in items if any(sf == r["source"].lower() for r in i["reports"])]
    counts = {level: sum(i["verification"] == level for i in items) for level in (CONFIRMED, REPORTED, UNVERIFIED)}
    if verification:
        items = [i for i in items if i["verification"] == verification]

    total = len(items)
    page = max(1, page)
    page_size = max(1, min(page_size, 100))
    pages = (total + page_size - 1) // page_size if total > 0 else 1
    page = min(page, pages)
    offset = (page - 1) * page_size
    return {
        "items": items[offset:offset + page_size],
        "sources": sources,
        "reports": len(raw),
        "counts": counts,
        "unavailable_sources": [name for name in FEED_SOURCES if name not in sources],
        "pagination": {"page": page, "page_size": page_size, "total": total, "pages": pages},
    }


# ---------------------------------------------------------------------------
# 2. HaveIBeenPwned API v3 Integration
# ---------------------------------------------------------------------------
class ProviderUnavailable(Exception):
    """A provider could not be reached and nothing is cached."""


def get_hibp_breaches(search: str = "", force_refresh: bool = False, require: bool = False) -> List[Dict[str, Any]]:
    now = time.time()
    if force_refresh or not _cache_store["hibp_breaches"] or (now - _cache_store["hibp_breaches_ts"] > CACHE_TTL_SECONDS):
        try:
            r = requests.get("https://haveibeenpwned.com/api/v3/breaches", headers=HTTP_HEADERS, timeout=12)
            if r.status_code == 200 and isinstance(r.json(), list):
                _cache_store["hibp_breaches"] = r.json()
                _cache_store["hibp_breaches_ts"] = now
                _cache_store["hibp_failed"] = False
                _keep_catalog(_cache_store["hibp_breaches"], now)
            else:
                _cache_store["hibp_failed"] = True
                logger.warning(f"HIBP breaches HTTP {r.status_code}")
        except Exception as exc:
            _cache_store["hibp_failed"] = True
            logger.warning(f"Error fetching HIBP breaches: {exc}")

    breaches = _cache_store["hibp_breaches"] or []
    if not breaches and require:
        raise ProviderUnavailable("HaveIBeenPwned could not be reached. Try again later.")
    if search:
        s = search.lower()
        breaches = [
            b for b in breaches
            if isinstance(b, dict) and (
                s in str(b.get("Name") or "").lower()
                or s in str(b.get("Title") or "").lower()
                or s in str(b.get("Domain") or "").lower()
                or any(s in str(dc).lower() for dc in (b.get("DataClasses") or []))
            )
        ]
    return breaches


# HIBP publishes the list of breaches under CC BY 4.0, which allows keeping it with its source. The other sources of this
# module name no such license, so their reports stay in memory only.
CATALOG_FIELDS = ("Name", "Title", "Domain", "BreachDate", "AddedDate", "IsVerified")
CATALOG_SOURCE = {"source": "Have I Been Pwned", "url": "https://haveibeenpwned.com", "license": "CC BY 4.0"}


def _catalog_path() -> str:
    return os.path.join(data_safety.DATA_DIR, "state", "hibp_breaches.json")


def _keep_catalog(breaches: List[Any], loaded_at: float) -> None:
    """Saves names, domains and dates of the breaches for the time after a restart. No description, no account."""
    path, part = _catalog_path(), f"{_catalog_path()}.{os.getpid()}.{threading.get_ident()}.part"
    rows = [{k: b.get(k) for k in CATALOG_FIELDS} for b in breaches if isinstance(b, dict) and b.get("Name")]
    if not rows:
        return
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(part, "w", encoding="utf-8") as handle:
            json.dump({**CATALOG_SOURCE, "loaded_at": loaded_at, "breaches": rows}, handle, ensure_ascii=False)
        os.replace(part, path)
    except OSError as exc:
        logger.warning("The list of breaches could not be saved (%s)", type(exc).__name__)


def _kept_catalog() -> tuple:
    """(breaches, time of loading, whether the file could be read). A missing file is no error."""
    try:
        with open(_catalog_path(), encoding="utf-8") as handle:
            kept = json.load(handle)
        return [b for b in kept["breaches"] if isinstance(b, dict)], float(kept["loaded_at"]), True
    except FileNotFoundError:
        return [], 0, True
    except (OSError, ValueError, TypeError, KeyError) as exc:
        logger.warning("The saved list of breaches could not be read (%s)", type(exc).__name__)
        return [], 0, False


def stored_reports() -> Dict[str, Any]:
    """Breach reports that MANTIS holds now, and the domains HIBP names for its breaches. Never sends a request.

    `parts` says for the HIBP list and for the news whether they are loaded, not_loaded or unavailable (asked without an answer), and since when."""
    loaded, since, readable = [b for b in _cache_store["hibp_breaches"] or [] if isinstance(b, dict)], _cache_store["hibp_breaches_ts"], True
    if not loaded:
        loaded, since, readable = _kept_catalog()
    breaches = {str(b.get("Name")): b for b in loaded}
    items = [dict(i) for i in _cache_store["feed_items"] or []]
    for item in items:
        item["domain"] = str((breaches.get(str(item.get("hibp_name") or "")) or {}).get("Domain") or "").lower()
    state = lambda found, asked: "loaded" if found else "unavailable" if asked else "not_loaded"
    return {"items": items, "breaches": list(breaches.values()), "parts": {
        "catalog": {"state": state(breaches, _cache_store.get("hibp_failed") or not readable), "loaded_at": since if breaches else 0, "records": len(breaches)},
        "news": {"state": state(items, _cache_store["feed_items_ts"]), "loaded_at": _cache_store["feed_items_ts"] if items else 0, "records": len(items)}}}


def get_hibp_latest(force_refresh: bool = False) -> Dict[str, Any]:
    now = time.time()
    if force_refresh or not _cache_store["hibp_latest"] or (now - _cache_store["hibp_latest_ts"] > CACHE_TTL_SECONDS):
        try:
            r = requests.get("https://haveibeenpwned.com/api/v3/latestBreach", headers=HTTP_HEADERS, timeout=10)
            if r.status_code == 200:
                _cache_store["hibp_latest"] = r.json()
                _cache_store["hibp_latest_ts"] = now
        except Exception as exc:
            logger.warning(f"Error fetching HIBP latest breach: {exc}")
    return _cache_store["hibp_latest"] or {}


def get_hibp_dataclasses() -> List[str]:
    now = time.time()
    if not _cache_store["hibp_dataclasses"] or (now - _cache_store["hibp_dataclasses_ts"] > CACHE_TTL_SECONDS):
        try:
            r = requests.get("https://haveibeenpwned.com/api/v3/dataClasses", headers=HTTP_HEADERS, timeout=10)
            if r.status_code == 200:
                _cache_store["hibp_dataclasses"] = r.json()
                _cache_store["hibp_dataclasses_ts"] = now
        except Exception as exc:
            logger.warning(f"Error fetching HIBP dataclasses: {exc}")
    return _cache_store["hibp_dataclasses"] or []


def get_hibp_breach_by_name(name: str) -> Dict[str, Any]:
    clean_name = (name or "").strip()
    if not clean_name or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", clean_name):
        return {}
    try:
        r = requests.get(f"https://haveibeenpwned.com/api/v3/breach/{quote(clean_name, safe='')}", headers=HTTP_HEADERS, timeout=10)
        if r.status_code == 200:
            return r.json()
    except Exception as exc:
        logger.warning(f"Error fetching HIBP breach {name}: {exc}")
    return {}


# ---------------------------------------------------------------------------
# 3. Leak-Lookup API Integration
# ---------------------------------------------------------------------------
LEAK_LOOKUP_URL = "https://leak-lookup.com/api/search"
LEAK_LOOKUP_BYTES, LEAK_LOOKUP_NAMES = 4_000_000, 500
_LEAK_LOOKUP_PAUSE: Dict[str, Any] = {}  # holds only how long Leak-Lookup asked to wait, never an answer


def leak_lookup_domains() -> List[str]:
    """The domains of the own organization, listed by the administrator in MANTIS_LEAKLOOKUP_DOMAINS after checking the contract with Leak-Lookup. Empty: turned off."""
    found = {part.strip().lower().rstrip(".") for part in os.environ.get("MANTIS_LEAKLOOKUP_DOMAINS", "").split(",")}
    return sorted(d for d in found if re.fullmatch(r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}", d))


def leak_lookup_status(key: str = "") -> Dict[str, Any]:
    import intel_query
    domains = leak_lookup_domains()
    source = "own" if key else "shared" if domains and intel_query.has_server_key("leaklookup") else ""
    return {"enabled": bool(domains), "domains": domains, "key": source}


def search_leak_lookup(query: str, query_type: str = "domain", key: str = "") -> Dict[str, Any]:
    """In which breach databases Leak-Lookup lists an authorized domain. Only the names leave this function.

    Records, accounts and passwords in the answer are dropped before anything else sees them, and nothing is saved."""
    import intel_query
    domains, domain = leak_lookup_domains(), (query or "").strip().lower().rstrip(".")
    if not domains:
        return {"error": "Leak-Lookup checks are turned off on this installation.", "error_code": "disabled"}
    if (query_type or "domain").strip().lower() != "domain":
        return {"error": "Only domains of your organization can be checked.", "error_code": "not_authorized"}
    if domain not in domains:
        return {"error": "This domain is not on the list of domains that your administrator authorized.", "error_code": "not_authorized"}
    label = "Leak-Lookup"

    def send(secret: str) -> Any:
        return intel_query._bounded_get(LEAK_LOOKUP_URL, LEAK_LOOKUP_BYTES, 20, method="post", data={"key": secret, "type": "domain", "query": domain}, headers={"User-Agent": "MANTIS", "Accept": "application/json"})

    def read(resp: Any, payload: Any) -> Dict[str, Any] | None:
        if resp.status_code == 200 and not isinstance(payload, dict):
            return intel_query._unreadable(label)
        said = payload.get("message") if isinstance(payload, dict) else ""
        said = said if isinstance(said, str) else ""
        if resp.status_code == 200 and str(payload.get("error")).lower() == "false":
            return None if isinstance(payload.get("message"), dict) or not said and not payload.get("message") else intel_query._unexpected(label)
        problem = intel_query._provider_error(label, resp.status_code, said, key, intel_query._retry_after(resp))
        return {**problem, "error": problem["error"].split(f" {label} answered:")[0]}  # the text of the provider can repeat what was searched

    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        names = {re.sub(r"\s+", " ", name).strip() for name in payload.get("message") or {} if isinstance(name, str)}
        names = sorted((n for n in names if re.fullmatch(r"[\w .,&+()'/:-]{1,100}", n)), key=str.lower)
        return {"domain": domain, "listed": bool(payload.get("message")), "total": len(payload.get("message") or {}), "databases": names[:LEAK_LOOKUP_NAMES]}

    found = intel_query._provider_request("leaklookup", label, key, _LEAK_LOOKUP_PAUSE, domain, 1.0, send, read, None, shape)
    return {k: found[k] for k in ("error", "error_code", "retry_after", "domain", "listed", "total", "databases") if k in found} | {"source": label, "checked_at": found.get("_collected_at", "")}


# ---------------------------------------------------------------------------
# 4. Overall Breach Stats Summary
# ---------------------------------------------------------------------------
def get_breach_stats(refresh: bool = False) -> Dict[str, Any]:
    feeds = fetch_all_breach_feeds(force_refresh=refresh)
    hibp = get_hibp_breaches(force_refresh=refresh)
    latest = get_hibp_latest(force_refresh=refresh)

    total_pwned = sum(int(b.get("PwnCount") or 0) for b in hibp if isinstance(b, dict)) if hibp else 0

    return {
        "total_feed_records": len(feeds),
        "total_hibp_breaches": len(hibp),
        "total_pwned_accounts": total_pwned,
        "latest_breach_name": latest.get("Title") or latest.get("Name") or "N/A",
        "latest_breach_pwn_count": latest.get("PwnCount") or 0,
        "monitored_sources": [*FEED_SOURCES],
    }
