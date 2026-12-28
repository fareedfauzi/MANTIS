"""Native keyless Offensive AI Intelligence feed and local lookup provider.

Both the daily aggregated infrastructure feed and curated incident IOCs are
stored in MANTIS' reputation database. Matches are contextual intelligence,
not proof of maliciousness, common ownership, or a currently live exposure.
"""
from __future__ import annotations

import collections
import concurrent.futures
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import logging
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, List, Optional
from urllib.parse import urlsplit, urlunsplit

import requests
import yaml

import feed_intel as feeds
from local_dataset import dataset

logger = logging.getLogger("mantis.offensive_ai_intel")
SOURCE_ID = "offensive_ai_intel"
SOURCE_NAME = "Offensive AI Intelligence"
SITE_URL = "https://fareedfauzi.github.io/offensive-ai-intel/detections/ioc/"
FEED_URL = SITE_URL + "feed.json"
PROJECT_URL = "https://fareedfauzi.github.io/offensive-ai-intel/"
CURATED_URL = PROJECT_URL + "downloads/iocs.json"
ARTICLES_URL = "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/articles.yaml"
TOOLS_URL = "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/tools.yaml"
ACTORS_URL = "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/threat-actors.yaml"
LICENSE_URL = "https://github.com/fareedfauzi/offensive-ai-intel/blob/main/LICENSE"
REFRESH_SECONDS = 24 * 3600
TIMEOUT = 60
ATTRIBUTION = "Offensive AI Intelligence (MIT); retain the publisher's per-record upstream source attribution."

HISTORY_SCHEMA = """
CREATE TABLE IF NOT EXISTS offensive_ai_snapshots (
 id INTEGER PRIMARY KEY AUTOINCREMENT, synchronized_at TEXT NOT NULL,
 feed_published_at TEXT DEFAULT '', record_count INTEGER NOT NULL,
 added_count INTEGER NOT NULL DEFAULT 0, updated_count INTEGER NOT NULL DEFAULT 0,
 removed_count INTEGER NOT NULL DEFAULT 0, stats_json TEXT NOT NULL DEFAULT '{}',
 snapshot_gzip BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS offensive_ai_changes (
 id INTEGER PRIMARY KEY AUTOINCREMENT, snapshot_id INTEGER NOT NULL,
 change_type TEXT NOT NULL, indicator_type TEXT NOT NULL,
 normalized_value TEXT NOT NULL, before_json TEXT DEFAULT '', after_json TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS offensive_ai_datasets (
 id TEXT PRIMARY KEY, payload_gzip BLOB, etag TEXT DEFAULT '', last_modified TEXT DEFAULT '',
 published_at TEXT DEFAULT '', record_count INTEGER NOT NULL DEFAULT 0,
 last_attempt TEXT DEFAULT '', last_success TEXT DEFAULT '', error TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS offensive_ai_history (
 scope TEXT NOT NULL, day TEXT NOT NULL, values_json TEXT NOT NULL, PRIMARY KEY (scope, day));
CREATE INDEX IF NOT EXISTS idx_oai_snapshots_time ON offensive_ai_snapshots(synchronized_at DESC);
CREATE INDEX IF NOT EXISTS idx_oai_changes_snapshot ON offensive_ai_changes(snapshot_id, change_type);
"""
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)
_refresh_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# One entry for each feed that MANTIS uses. The provider also offers text and CSV copies of the
# same records; they are not loaded. Research, actors and the framework catalog have no documented endpoint and come
# from the data folder of the project's repository. (id, name, address, size limit)
DATASETS = (
    ("infrastructure", "Infrastructure observations", FEED_URL, 25),
    ("indicators", "Incident indicators", CURATED_URL, 20),
    ("artifacts", "Artifacts", PROJECT_URL + "detections/artifacts.json", 10),
    ("detections", "Detection rules", PROJECT_URL + "downloads/detection-library/index.json", 25),
    ("summary", "Source history", PROJECT_URL + "downloads/infrastructure-summary.json", 5),
    ("research", "Research", ARTICLES_URL, 20),
    ("frameworks", "Framework catalog", TOOLS_URL, 5),
    ("actors", "Threat actors in research", ACTORS_URL, 20),
)
CORE = ("infrastructure", "indicators", "research", "actors")
_ROWS = {"infrastructure": "indicators", "artifacts": "artifacts", "detections": "rules", "summary": "sources"}


def _parse(dataset: str, body: bytes) -> Any:
    """Decode a response and reject one that does not have the documented form."""
    data = yaml.safe_load(body) if dataset in {"research", "actors", "frameworks"} else json.loads(body.decode("utf-8"))
    rows = data.get(_ROWS[dataset]) if dataset in _ROWS and isinstance(data, dict) else data
    if not isinstance(rows, list) or not rows or not isinstance(rows[0], dict):
        raise ValueError("unexpected schema")
    if dataset == "indicators":  # published defanged
        data = [{**row, "indicator": str(row.get("indicator") or "").replace("[.]", ".").replace("[:]", ":").replace("hxxp", "http")} for row in data if isinstance(row, dict)]
    return data


def _rows(dataset: str, data: Any) -> list:
    return data[_ROWS[dataset]] if dataset in _ROWS else data


def _fetch(url: str, limit: int, etag: str = "", modified: str = ""):
    """Conditional request with one retry. Returns (body or None when unchanged, headers)."""
    headers = {"User-Agent": feeds.UA, **({"If-None-Match": etag} if etag else {}), **({"If-Modified-Since": modified} if modified else {})}
    for attempt in (1, 2):
        try:
            response = requests.get(url, timeout=TIMEOUT, headers=headers, allow_redirects=False)
            if response.status_code < 500 or attempt == 2:
                break
        except (requests.exceptions.Timeout, requests.exceptions.ConnectionError):
            if attempt == 2:
                raise
        time.sleep(1)
    if response.status_code == 304:
        return None, response.headers
    if response.status_code != 200:
        raise requests.exceptions.HTTPError(f"HTTP {response.status_code}")
    if not response.content or len(response.content) > limit * 1024 * 1024:
        raise ValueError("empty or oversized upstream response")
    return response.content, response.headers


def _problem(exc: Exception) -> str:
    """A reason for the page, without the address or the raw error."""
    if isinstance(exc, requests.exceptions.Timeout):
        return "The source did not answer in time."
    if isinstance(exc, requests.exceptions.HTTPError):
        return "The source refused the request."
    if isinstance(exc, requests.exceptions.RequestException):
        return "The source could not be reached."
    return "The source sent data that MANTIS could not read."


def _stored(conn, dataset: str) -> Any:
    row = conn.execute("SELECT payload_gzip FROM offensive_ai_datasets WHERE id=?", (dataset,)).fetchone()
    try:
        return json.loads(gzip.decompress(row[0])) if row and row[0] else None
    except (OSError, ValueError):
        return None


def _sync_dataset(dataset: str, url: str, limit: int) -> dict:
    """Update one dataset. A failure keeps the last good copy and does not affect the others."""
    conn = feeds.connect()
    try:
        known = conn.execute("SELECT etag, last_modified, payload_gzip IS NOT NULL AS saved, record_count FROM offensive_ai_datasets WHERE id=?", (dataset,)).fetchone()
        now, saved = _now(), bool(known and known["saved"])
        conn.execute("INSERT INTO offensive_ai_datasets (id, last_attempt) VALUES (?,?) ON CONFLICT(id) DO UPDATE SET last_attempt=excluded.last_attempt", (dataset, now))
        conn.commit()
        try:
            body, headers = _fetch(url, limit, known["etag"] if saved else "", known["last_modified"] if saved else "")
            if body is None:
                conn.execute("UPDATE offensive_ai_datasets SET last_success=?, error='' WHERE id=?", (now, dataset))
                conn.commit()
                return {"ok": True, "changed": False}
            data = _json_safe(_parse(dataset, body))
            count = len(_rows(dataset, data))
            if saved and known["record_count"] > 100 and count < known["record_count"] // 10:
                raise ValueError("record count collapsed")
            changed = not saved or _stored(conn, dataset) != data
            published = str(data.get("updatedAt") or "") if isinstance(data, dict) else ""
            conn.execute("UPDATE offensive_ai_datasets SET payload_gzip=?, etag=?, last_modified=?, published_at=?, record_count=?, last_success=?, error='' WHERE id=?",
                         (gzip.compress(json.dumps(data, ensure_ascii=False).encode(), 6), headers.get("ETag") or "", headers.get("Last-Modified") or "", published, count, now, dataset))
            conn.commit()
            return {"ok": True, "changed": changed}
        except (requests.exceptions.RequestException, ValueError, yaml.YAMLError) as exc:
            logger.warning("Offensive AI dataset %s was not updated: %s", dataset, type(exc).__name__)
            conn.execute("UPDATE offensive_ai_datasets SET error=? WHERE id=?", (_problem(exc), dataset))
            conn.commit()
            return {"ok": False, "changed": False, "error": _problem(exc)}
    finally:
        conn.close()


def _save_history(conn, statistics: dict | None = None, published: str = "") -> None:
    """Daily totals, by the date that the source published. They outlive the full snapshots."""
    for row in conn.execute("SELECT feed_published_at, synchronized_at, stats_json FROM offensive_ai_snapshots ORDER BY id").fetchall():
        day = (row["feed_published_at"] or row["synchronized_at"])[:10]
        conn.execute("INSERT OR IGNORE INTO offensive_ai_history VALUES ('mantis', ?, ?)", (day, json.dumps(_totals(json.loads(row["stats_json"] or "{}")))))
    if statistics:
        conn.execute("INSERT OR REPLACE INTO offensive_ai_history VALUES ('mantis', ?, ?)", ((published or _now())[:10], json.dumps(_totals(statistics))))
    for source in (_stored(conn, "summary") or {}).get("sources") or []:
        for entry in source.get("history") or [] if isinstance(source, dict) else []:
            values = {k: v for k, v in entry.items() if isinstance(v, int)} if isinstance(entry, dict) else {}
            if values and re.fullmatch(r"\d{4}-\d\d-\d\d", str(entry.get("date"))):
                conn.execute("INSERT OR REPLACE INTO offensive_ai_history VALUES (?,?,?)", (f"source:{source.get('id')}", entry["date"], json.dumps(values)))


def _totals(statistics: dict) -> dict:
    evidence = statistics.get("evidence") or {}
    totals = {"ips": evidence.get("Aggregated Feed Association"), "incidents": evidence.get("Curated Incident IOC"), "countries": len(statistics.get("country") or {}) or None}
    return {**{k: v for k, v in totals.items() if v is not None}, **{k: v for k, v in (statistics.get("catalog") or {}).items() if v is not None}}


def _strings(value: Any) -> list[str]:
    values = value if isinstance(value, list) else ([] if value in (None, "") else [value])
    return sorted({str(item).strip() for item in values if str(item).strip()}, key=str.casefold)


def _json_safe(value: Any) -> Any:
    """Convert YAML date objects and other scalar extensions to JSON values."""
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def normalize(value: str, kind: str = "") -> tuple[str, str]:
    raw, requested = str(value or "").strip(), str(kind or "").lower()
    if requested in {"ip", "ipv4", "ipv6"} or not requested:
        try:
            return "ip", str(ipaddress.ip_address(raw))
        except ValueError:
            pass
    if requested in {"url", "uri"} or "://" in raw:
        try:
            parsed = urlsplit(raw)
            if parsed.scheme.lower() in {"http", "https"} and parsed.hostname:
                host = parsed.hostname.lower().rstrip(".")
                port = f":{parsed.port}" if parsed.port else ""
                return "url", urlunsplit((parsed.scheme.lower(), host + port, parsed.path or "/", parsed.query, ""))
        except (ValueError, UnicodeError):
            return "", ""
    domain = raw.lower().rstrip(".")
    if (requested in {"domain", "host", "hostname"} or not requested) and _DOMAIN_RE.fullmatch(domain):
        return "domain", domain
    if requested in {"cidr", "network"}:
        try:
            return "cidr", str(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            pass
    return "", ""


def _research(article: dict, actors: dict[str, dict]) -> dict:
    actor_rows = []
    for actor_id in _strings(article.get("actors")):
        actor = actors.get(actor_id, {})
        actor_rows.append({
            "id": actor_id, "name": actor.get("name") or actor_id,
            "aliases": _strings(actor.get("aliases")), "actor_type": actor.get("actor_type") or "",
            "motivation": actor.get("motivation") or "", "references": _strings(actor.get("references")),
        })
    return {
        "id": article.get("id") or "", "title": article.get("title") or "",
        "publisher": article.get("publisher") or "", "published_at": str(article.get("date") or ""),
        "url": article.get("url") or "", "description": article.get("description") or "",
        "evidence_type": article.get("evidence_type") or "",
        "frameworks_or_tools": _strings(article.get("tools")) + _strings(article.get("ai_tools")),
        "threat_actors": actor_rows,
    }


def merge(feed: dict, curated: list[dict], articles: list[dict], actors: list[dict]) -> dict[tuple[str, str], dict]:
    catalog = {str(row.get("id")): {"id": row.get("id"), "name": row.get("name"), "url": row.get("url")}
               for row in feed.get("sources") or [] if isinstance(row, dict) and row.get("id")}
    article_map = {str(row.get("id")): row for row in articles if isinstance(row, dict) and row.get("id")}
    actor_map = {str(row.get("id")): row for row in actors if isinstance(row, dict) and row.get("id")}
    records: dict[tuple[str, str], dict] = {}
    for row in feed.get("indicators") or []:
        if not isinstance(row, dict):
            continue
        kind, norm = normalize(row.get("indicator"), "ip")
        if not kind:
            continue
        source_ids = _strings(row.get("sources"))
        records[(kind, norm)] = {
            "indicator": norm, "indicator_type": kind,
            "evidence_classifications": ["Aggregated Feed Association", "Framework Infrastructure Observation"],
            "aggregated": {
                "asn": f"AS{row['asn']}" if row.get("asn") not in (None, "") else "",
                "asn_number": row.get("asn"), "asn_name": row.get("name") or "",
                "country": row.get("country") or "", "frameworks": _strings(row.get("frameworks")),
                "sources": [catalog.get(source_id, {"id": source_id, "name": source_id, "url": ""}) for source_id in source_ids],
                "services": row.get("services") if isinstance(row.get("services"), (list, dict)) else [],
                "feed_published_at": feed.get("updatedAt") or "", "feed_version": feed.get("version"),
                "asn_source": feed.get("asnSource") or {}, "credit": feed.get("credit") or "",
            },
            "curated_incidents": [],
        }
    for row in curated:
        if not isinstance(row, dict):
            continue
        kind, norm = normalize(row.get("indicator"), row.get("type"))
        if not kind:
            continue
        record = records.setdefault((kind, norm), {"indicator": norm, "indicator_type": kind,
            "evidence_classifications": [], "aggregated": {}, "curated_incidents": []})
        record["evidence_classifications"].append("Curated Incident IOC")
        article = article_map.get(str(row.get("article") or ""), {})
        supporting_ids = _strings(row.get("supporting_articles"))
        record["curated_incidents"].append({
            "id": row.get("id") or "", "campaign": row.get("campaign") or "",
            "incident_context": row.get("context") or article.get("description") or "",
            "analyst_notes": row.get("notes") or "", "first_seen": str(row.get("first_seen") or ""),
            "date_added": str(row.get("date_added") or ""),
            "reference": row.get("reference") or article.get("url") or "",
            "supporting_article_ids": supporting_ids,
            "supporting_articles": [_research(article_map[item], actor_map) for item in supporting_ids if item in article_map],
            "network": row.get("network") if isinstance(row.get("network"), dict) else {},
            "research": _research(article, actor_map) if article else {},
        })
    for record in records.values():
        record["evidence_classifications"] = sorted(set(record["evidence_classifications"]))
        record["provider"], record["source_url"] = SOURCE_NAME, SITE_URL
        record["attribution"] = ATTRIBUTION
        record["license"] = {"name": "MIT", "url": LICENSE_URL}
    return {key: _json_safe(record) for key, record in records.items()}


def _stats(records: Iterable[dict]) -> dict:
    counters = {name: collections.Counter() for name in ("type", "country", "framework", "source", "evidence")}
    for record in records:
        counters["type"][record.get("indicator_type") or "unknown"] += 1
        for item in record.get("evidence_classifications") or []:
            counters["evidence"][item] += 1
        aggregated = record.get("aggregated") or {}
        if aggregated.get("country"):
            counters["country"][aggregated["country"]] += 1
        for item in aggregated.get("frameworks") or []:
            counters["framework"][item] += 1
        for item in aggregated.get("sources") or []:
            counters["source"][item.get("name") or item.get("id") or "unknown"] += 1
    return {name: dict(counter.most_common()) for name, counter in counters.items()}


def _existing(conn) -> dict[tuple[str, str], dict]:
    result = {}
    for row in conn.execute("SELECT indicator_type, normalized_value, metadata_json FROM feed_indicators WHERE source=?", (SOURCE_ID,)):
        try:
            result[(row["indicator_type"], row["normalized_value"])] = json.loads(row["metadata_json"] or "{}")
        except ValueError:
            result[(row["indicator_type"], row["normalized_value"])] = {}
    return result


def _digest(record: dict) -> str:
    return hashlib.sha256(json.dumps(record, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _change_summary(record: dict | None) -> dict | None:
    """Keep change rows useful and small; full records remain in the snapshot."""
    if not record:
        return None
    aggregated = record.get("aggregated") or {}
    return {
        "indicator": record.get("indicator"), "indicator_type": record.get("indicator_type"),
        "evidence_classifications": record.get("evidence_classifications") or [],
        "aggregated": {
            "asn": aggregated.get("asn") or "", "asn_name": aggregated.get("asn_name") or "",
            "country": aggregated.get("country") or "", "frameworks": aggregated.get("frameworks") or [],
            "sources": aggregated.get("sources") or [], "feed_published_at": aggregated.get("feed_published_at") or "",
            "feed_version": aggregated.get("feed_version"),
        },
        "curated_incidents": [{"id": item.get("id"), "campaign": item.get("campaign"),
            "first_seen": item.get("first_seen"), "reference": item.get("reference"),
            "research": {"title": (item.get("research") or {}).get("title"),
                         "url": (item.get("research") or {}).get("url"),
                         "threat_actors": (item.get("research") or {}).get("threat_actors") or []}}
            for item in record.get("curated_incidents") or []],
    }


def refresh(force: bool = False) -> dict:
    """Single-flight entry point shared by startup and manual refreshes."""
    if not _refresh_lock.acquire(blocking=False):
        return {"ok": True, "reason": "sync-in-progress", "syncing": True}
    try:
        return _refresh(force)
    finally:
        _refresh_lock.release()


def _refresh(force: bool = False) -> dict:
    if not force and not feeds._due(SOURCE_ID, REFRESH_SECONDS):
        return {"ok": True, "reason": "fresh", **overview()}
    try:
        feeds.init_db()
        conn = feeds.connect()
        try:
            conn.executescript(HISTORY_SCHEMA)
        finally:
            conn.close()
        feeds._set_sync_stage("downloading datasets")
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
            results = dict(zip((d[0] for d in DATASETS), pool.map(lambda d: _sync_dataset(d[0], d[2], d[3]), DATASETS)))
        failed = [d[1] for d in DATASETS if not results[d[0]]["ok"]]
        conn = feeds.connect()
        try:
            feed, curated, articles, actors = (_stored(conn, name) for name in CORE)
            have = conn.execute("SELECT COUNT(*) FROM feed_indicators WHERE source=?", (SOURCE_ID,)).fetchone()[0]
            _save_history(conn)
            conn.commit()
            if not results["infrastructure"]["ok"] or not feed:
                feeds._mark_failed(SOURCE_ID, SOURCE_NAME, results["infrastructure"].get("error") or "The source sent no data.")
                return {"ok": False, "reason": results["infrastructure"].get("error"), "failed": failed, "kept_last_good": bool(have)}
            if have and not any(results[name]["changed"] for name in CORE):
                # Nothing new: no second snapshot of the same records.
                stamp = feeds.now_iso()
                conn.execute("UPDATE feed_sources SET last_success=?, last_attempt=?, status='healthy', error='' WHERE id=?", (stamp, stamp, SOURCE_ID))
                conn.commit()
                return {"ok": True, "records": have, "added": 0, "updated": 0, "removed": 0, "unchanged": True, "failed": failed}
        finally:
            conn.close()
        curated, articles, actors = curated or [], articles or [], actors or []
        records = merge(feed, curated, articles, actors)
        if len(records) < 100:
            raise ValueError(f"suspiciously small merged dataset ({len(records)})")
        conn = feeds.connect()
        try:
            conn.executescript(HISTORY_SCHEMA)
            before = _existing(conn)
        finally:
            conn.close()
        now = _now()
        indicators = []
        for (kind, norm), record in records.items():
            aggregated = record.get("aggregated") or {}
            dates = [item.get("first_seen") or item.get("date_added") for item in record.get("curated_incidents") or []]
            indicators.append((kind, record["indicator"], norm, "offensive-ai-intelligence", "contextual",
                               min((item for item in dates if item), default=""),
                               aggregated.get("feed_published_at") or now, record))
        result = feeds._replace_dataset(SOURCE_ID, SOURCE_NAME, FEED_URL, indicators, [])
        if not result.get("ok"):
            return result
        added, removed = sorted(set(records) - set(before)), sorted(set(before) - set(records))
        updated = sorted(key for key in set(records) & set(before) if _digest(records[key]) != _digest(before[key]))
        statistics = _stats(records.values())
        statistics["catalog"] = _catalog_counts()
        packed = gzip.compress(json.dumps({"synchronized_at": now, "feed_published_at": feed.get("updatedAt"),
                                           "records": list(records.values())}, ensure_ascii=False).encode(), 6)
        conn = feeds.connect()
        try:
            conn.executescript(HISTORY_SCHEMA)
            cursor = conn.execute("INSERT INTO offensive_ai_snapshots (synchronized_at, feed_published_at, record_count, added_count, updated_count, removed_count, stats_json, snapshot_gzip) VALUES (?,?,?,?,?,?,?,?)",
                                  (now, feed.get("updatedAt") or "", len(records), len(added), len(updated), len(removed), json.dumps(statistics), packed))
            snapshot_id = cursor.lastrowid
            change_values = []
            for change_type, keys in (("added", added), ("updated", updated), ("removed", removed)):
                for kind, norm in keys:
                    before_summary = _change_summary(before.get((kind, norm)))
                    after_summary = _change_summary(records.get((kind, norm)))
                    change_values.append((snapshot_id, change_type, kind, norm,
                        json.dumps(before_summary, ensure_ascii=False, separators=(",", ":")) if before_summary else "",
                        json.dumps(after_summary, ensure_ascii=False, separators=(",", ":")) if after_summary else ""))
            _save_history(conn, statistics, feed.get("updatedAt") or "")
            conn.executemany("INSERT INTO offensive_ai_changes (snapshot_id, change_type, indicator_type, normalized_value, before_json, after_json) VALUES (?,?,?,?,?,?)", change_values)
            stale = [row[0] for row in conn.execute("SELECT id FROM offensive_ai_snapshots ORDER BY id DESC LIMIT -1 OFFSET 90")]
            if stale:
                marks = ",".join("?" for _ in stale)
                conn.execute(f"DELETE FROM offensive_ai_changes WHERE snapshot_id IN ({marks})", stale)
                conn.execute(f"DELETE FROM offensive_ai_snapshots WHERE id IN ({marks})", stale)
            conn.commit()
        finally:
            conn.close()
        return {"ok": True, "records": len(records), "added": len(added), "updated": len(updated),
                "removed": len(removed), "feed_published_at": feed.get("updatedAt") or "", "synchronized_at": now, "failed": failed}
    except Exception as exc:
        feeds._mark_failed(SOURCE_ID, SOURCE_NAME, _problem(exc))
        logger.exception("Offensive AI Intelligence synchronization failed")
        return {"ok": False, "reason": type(exc).__name__, "kept_last_good": True}


def _keyword_reasons(record: dict, needles: Iterable[str]) -> list[dict]:
    """The fields that name one of the words. Every field that matched is a reason of its own."""
    aggregated = record.get("aggregated") or {}
    terms = [("Framework", name) for name in aggregated.get("frameworks") or []]
    terms += [("Upstream source", item.get("name") or "") for item in aggregated.get("sources") or []]
    for incident in record.get("curated_incidents") or []:
        terms += [("Campaign", incident.get("campaign") or ""), ("Analyst notes", incident.get("analyst_notes") or "")]
        research = incident.get("research") or {}
        terms += [("Framework or tool in research", name) for name in research.get("frameworks_or_tools") or []]
        for actor in research.get("threat_actors") or []:
            terms += [("Threat actor", actor.get("name") or "")] + [("Actor alias", name) for name in actor.get("aliases") or []]
    seen, out = set(), []
    for field, term in terms:
        text = str(term)
        if text and (field, text) not in seen and any(needle in text.casefold() for needle in needles):
            seen.add((field, text))
            out.append({"field": field, "value": text[:200]})
    return out


def _like(text: str) -> str:
    """A pattern for the stored JSON. Characters that JSON or LIKE writes differently match anything, and the record is checked afterwards."""
    return "%" + re.sub(r"[^A-Za-z0-9 .:/@-]+", "%", text) + "%"


def _spellings(raw: str) -> list[str]:
    """The word, and the other spellings of a framework with this name in the catalog of the project."""
    needles = [raw.casefold()]
    try:
        names = current_view()["names"]
        key = names.key(raw)
        if key:
            needles += [name.casefold() for name in [names.names[key], *names.spellings.get(key, []), str((names.catalog.get(key) or {}).get("id") or "")] if len(name) > 2]
    except Exception:
        logging.getLogger("mantis.aof").debug("framework names unavailable", exc_info=True)
    return list(dict.fromkeys(needles))


def lookup(value: str, kind: str = "", limit: int = 200) -> dict:
    """Local records for an indicator, an AS number, an address range or a word. Exact values use the index and read no other record."""
    _ensure_tables()
    raw, limit = str(value or "").strip(), max(1, min(int(limit or 200), 1000))
    query_kind, norm = normalize(raw, kind) if raw else ("", "")
    keyword = (kind or "").lower() in {"keyword", "framework", "campaign", "actor", "source"} or not query_kind
    results, total = [], 0

    def add(row: Any, matched_by: str, reasons: list[dict] | None = None) -> None:
        nonlocal total
        total += 1
        if len(results) < limit:
            record = json.loads(row["metadata_json"] or "{}")
            record["matched_by"] = matched_by
            if reasons:
                record["match_reasons"] = reasons
            results.append(record)
    fields = "SELECT indicator_type, normalized_value, metadata_json FROM feed_indicators"
    conn = feeds.connect()
    try:
        source = conn.execute("SELECT enabled, last_success, status, record_count FROM feed_sources WHERE id=?", (SOURCE_ID,)).fetchone()
        if source and not source["enabled"]:
            return {"provider": SOURCE_NAME, "query": raw, "matches": [], "count": 0, "total": 0, "disabled": True, "dataset": dataset(source["last_success"], source["record_count"], state="disabled")}
        exact = f"{fields} WHERE indicator_type=? AND normalized_value=? AND source=?"
        seen = set()
        if query_kind and query_kind != "cidr":
            for row in conn.execute(exact, (query_kind, norm, SOURCE_ID)):
                seen.add((row["indicator_type"], row["normalized_value"]))
                add(row, "exact")
        if query_kind == "url":
            for row in conn.execute(exact, ("domain", urlsplit(norm).hostname or "", SOURCE_ID)):
                add(row, "url-host")
        if re.fullmatch(r"(?i)AS\d+", raw):
            number = raw[2:]
            for row in conn.execute(f"{fields} WHERE source=? AND metadata_json LIKE ?", (SOURCE_ID, f"%{number}%")):
                record = json.loads(row["metadata_json"] or "{}")
                asns = [(record.get("aggregated") or {}).get("asn") or "", *(f"AS{(item.get('network') or {}).get('asn')}" for item in record.get("curated_incidents") or [])]
                if raw.upper() in {str(item).upper() for item in asns}:
                    add(row, "asn")
        elif "/" in raw and query_kind != "url":
            try:
                network = ipaddress.ip_network(raw, strict=False)
            except ValueError:
                network = None
            members = [r[0] for r in conn.execute("SELECT normalized_value FROM feed_indicators WHERE source=? AND indicator_type='ip'", (SOURCE_ID,)) if network and ipaddress.ip_address(r[0]) in network]
            for at in range(0, len(members), 500):
                part = members[at:at + 500]
                for row in conn.execute(f"{fields} WHERE indicator_type='ip' AND normalized_value IN ({','.join('?' * len(part))}) AND source=?", (*part, SOURCE_ID)):
                    add(row, "cidr-membership")
        elif raw and keyword:
            needles = _spellings(raw)
            for row in conn.execute(f"{fields} WHERE source=? AND ({' OR '.join(['metadata_json LIKE ?'] * len(needles))})", (SOURCE_ID, *map(_like, needles))):
                if (row["indicator_type"], row["normalized_value"]) in seen:
                    continue
                reasons = _keyword_reasons(json.loads(row["metadata_json"] or "{}"), needles)
                if reasons:
                    add(row, "keyword", reasons)
    finally:
        conn.close()
    synced = source["last_success"] + "Z" if source and source["last_success"] else ""
    return {"provider": SOURCE_NAME, "query": raw, "query_type": query_kind or "keyword",
            "matches": results, "count": len(results), "total": total, "contextual_only": True,
            "warning": "Contextual published intelligence; not proof of maliciousness, ownership, or a live exposure.",
            "synchronized_at": synced, "status": source["status"] if source else "never-synced",
            "dataset": dataset(synced, source["record_count"] if source and synced else 0, STALE_SECONDS / 3600)}


def bulk_lookup(values: Iterable[str], limit: int = 5000) -> dict:
    feeds.init_db()
    unique = list(dict.fromkeys(str(item).strip() for item in values if str(item).strip()))[:limit]
    requested: dict[tuple[str, str], list[str]] = collections.defaultdict(list)
    for raw in unique:
        kind, norm = normalize(raw)
        if kind:
            requested[(kind, norm)].append(raw)
        if kind == "url":
            host = urlsplit(norm).hostname or ""
            if host:
                requested[("domain", host)].append(raw)
    found: dict[str, list[dict]] = collections.defaultdict(list)
    historical: dict[str, list[dict]] = collections.defaultdict(list)
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
        source_status = conn.execute("SELECT enabled,last_success FROM feed_sources WHERE id=?", (SOURCE_ID,)).fetchone()
        if source_status and not source_status["enabled"]:
            return {"provider": SOURCE_NAME, "checked": len(unique), "matched": 0, "matches": [], "disabled": True}
        by_kind: dict[str, list[str]] = collections.defaultdict(list)
        for kind, norm in requested:
            by_kind[kind].append(norm)
        # One type per query: with a list of (type AND value) pairs SQLite reads every row of the source instead of the index.
        for kind, chunk in ((kind, norms[start:start + 500]) for kind, norms in by_kind.items() for start in range(0, len(norms), 500)):
            where = f"indicator_type=? AND normalized_value IN ({','.join('?' * len(chunk))})"
            params: list[str] = [SOURCE_ID, kind, *chunk]
            for row in conn.execute(f"SELECT indicator_type, normalized_value, metadata_json FROM feed_indicators WHERE source=? AND ({where})", params):
                record = json.loads(row["metadata_json"] or "{}")
                for raw in requested[(row["indicator_type"], row["normalized_value"])]:
                    if record not in found[raw]: found[raw].append(record)
            for row in conn.execute(f"SELECT indicator_type,normalized_value,before_json FROM offensive_ai_changes WHERE change_type='removed' AND ({where}) ORDER BY id DESC", params[1:]):
                record = json.loads(row["before_json"] or "{}")
                for raw in requested[(row["indicator_type"], row["normalized_value"])]:
                    if not found.get(raw) and record not in historical[raw]:
                        historical[raw].append(record)
        source = source_status
    finally:
        conn.close()
    version = source["last_success"] + "Z" if source and source["last_success"] else ""
    matches = [{"indicator": raw, "records": found[raw], "feed_version": version} for raw in unique if found.get(raw)]
    historical_matches = [{"indicator": raw, "records": historical[raw], "status": "no-longer-listed"}
                          for raw in unique if historical.get(raw) and not found.get(raw)]
    return {"provider": SOURCE_NAME, "checked": len(unique), "matched": len(matches), "matches": matches,
            "historical_matches": historical_matches, "contextual_only": True, "synchronized_at": version}


def overview() -> dict:
    feeds.init_db()
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
        source = conn.execute("SELECT * FROM feed_sources WHERE id=?", (SOURCE_ID,)).fetchone()
        snapshot = conn.execute("SELECT * FROM offensive_ai_snapshots ORDER BY id DESC LIMIT 1").fetchone()
    finally:
        conn.close()
    result = dict(source) if source else {}
    if snapshot:
        result.update({"feed_published_at": snapshot["feed_published_at"], "synchronized_at": snapshot["synchronized_at"],
                       "added": snapshot["added_count"], "updated": snapshot["updated_count"],
                       "removed": snapshot["removed_count"], "statistics": json.loads(snapshot["stats_json"] or "{}")})
    result.update({"id": SOURCE_ID, "name": SOURCE_NAME, "site_url": SITE_URL, "feed_url": FEED_URL,
                   "curated_url": CURATED_URL, "attribution": ATTRIBUTION, "contextual_only": True})
    return result


def changes(change_type: str = "", limit: int = 200, snapshot_id: int = 0) -> dict:
    feeds.init_db()
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
        if not snapshot_id:
            row = conn.execute("SELECT id FROM offensive_ai_snapshots ORDER BY id DESC LIMIT 1").fetchone()
            snapshot_id = row[0] if row else 0
        params: list[Any] = [snapshot_id]
        where = "snapshot_id=?"
        if change_type in {"added", "updated", "removed"}:
            where += " AND change_type=?"; params.append(change_type)
        params.append(max(1, min(int(limit or 200), 1000)))
        rows = conn.execute(f"SELECT * FROM offensive_ai_changes WHERE {where} ORDER BY id LIMIT ?", params).fetchall()
    finally:
        conn.close()
    output = []
    for row in rows:
        item = dict(row)
        item["before"] = json.loads(item.pop("before_json") or "null")
        item["after"] = json.loads(item.pop("after_json") or "null")
        output.append(item)
    return {"snapshot_id": snapshot_id, "changes": output, "count": len(output)}


def snapshots(limit: int = 30) -> dict:
    feeds.init_db()
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
        rows = conn.execute("SELECT id, synchronized_at, feed_published_at, record_count, added_count, updated_count, removed_count, stats_json FROM offensive_ai_snapshots ORDER BY id DESC LIMIT ?",
                            (max(1, min(int(limit or 30), 90)),)).fetchall()
    finally:
        conn.close()
    output = []
    for row in rows:
        item = dict(row); item["statistics"] = json.loads(item.pop("stats_json") or "{}"); output.append(item)
    return {"snapshots": output, "count": len(output)}


def export_rows(format: str = "json", *, limit: Optional[int] = None, offset: int = 0, indicator_type: str = ""):
    """Stream active records memory-efficiently with optional filtering and pagination.

    Preserves complete export by default when limit is None.
    """
    feeds.init_db()
    conn = feeds.connect(check_same_thread=False)
    try:
        sql = "SELECT value, indicator_type, metadata_json FROM feed_indicators WHERE source=?"
        params: List[Any] = [SOURCE_ID]
        itype = (indicator_type or "").strip().lower()
        if itype:
            sql += " AND lower(indicator_type)=?"
            params.append(itype)
        sql += " ORDER BY indicator_type, normalized_value"
        if limit is not None and limit > 0:
            sql += " LIMIT ? OFFSET ?"
            params.extend([int(limit), max(0, int(offset or 0))])
        cur = conn.execute(sql, tuple(params))
        if format == "json":
            chunk = ["["]
            chunk_len = 1
            first = True
            for row in cur:
                piece = row["metadata_json"] or "{}"
                if not first:
                    chunk.append(",")
                    chunk_len += 1
                first = False
                chunk.append(piece)
                chunk_len += len(piece)
                if chunk_len >= 65536:
                    yield "".join(chunk)
                    chunk = []
                    chunk_len = 0
            chunk.append("]")
            yield "".join(chunk)
            return
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(("indicator", "type", "evidence_classifications", "asn", "asn_name", "country",
                         "frameworks", "sources", "services_json", "campaigns", "actors", "references",
                         "feed_published_at", "synchronized_at", "full_record_json"))
        yield buffer.getvalue(); buffer.seek(0); buffer.truncate()
        status = overview()
        for row in cur:
            record = json.loads(row["metadata_json"] or "{}")
            aggregated = record.get("aggregated") or {}
            incidents = record.get("curated_incidents") or []
            actors = sorted({actor.get("name") for item in incidents for actor in (item.get("research") or {}).get("threat_actors", []) if actor.get("name")})
            references = sorted({item.get("reference") for item in incidents if item.get("reference")})
            writer.writerow((row["value"], row["indicator_type"], "|".join(record.get("evidence_classifications") or []),
                             aggregated.get("asn") or "", aggregated.get("asn_name") or "", aggregated.get("country") or "",
                             "|".join(aggregated.get("frameworks") or []),
                             "|".join(item.get("name") or item.get("id") or "" for item in aggregated.get("sources") or []),
                             json.dumps(aggregated.get("services") or [], ensure_ascii=False),
                             "|".join(sorted({item.get("campaign") for item in incidents if item.get("campaign")})),
                             "|".join(actors), "|".join(references), aggregated.get("feed_published_at") or "",
                             status.get("synchronized_at") or "", json.dumps(record, ensure_ascii=False)))
            if buffer.tell() >= 64 * 1024:
                yield buffer.getvalue(); buffer.seek(0); buffer.truncate()
        if buffer.tell():
            yield buffer.getvalue()
    finally:
        conn.close()


def framework_summaries() -> dict[str, dict]:
    """Framework-level cached counts for C2 & Tool Exposure profiles."""
    feeds.init_db()
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
        rows = conn.execute("SELECT metadata_json FROM feed_indicators WHERE source=?", (SOURCE_ID,)).fetchall()
        latest = conn.execute("SELECT id FROM offensive_ai_snapshots ORDER BY id DESC LIMIT 1").fetchone()
        change_rows = conn.execute("SELECT change_type,before_json,after_json FROM offensive_ai_changes WHERE snapshot_id=?", (latest[0],)).fetchall() if latest else []
    finally:
        conn.close()
    summaries: dict[str, dict] = {}
    for row in rows:
        record = json.loads(row["metadata_json"] or "{}")
        aggregated = record.get("aggregated") or {}
        for framework in aggregated.get("frameworks") or []:
            key = re.sub(r"[^a-z0-9]", "", framework.casefold())
            item = summaries.setdefault(key, {"framework": framework, "unique_ip_count": 0,
                "sources": collections.Counter(), "countries": collections.Counter(),
                "asns": collections.Counter(), "feed_published_at": ""})
            item["unique_ip_count"] += 1
            item["feed_published_at"] = max(item["feed_published_at"], aggregated.get("feed_published_at") or "")
            if aggregated.get("country"): item["countries"][aggregated["country"]] += 1
            if aggregated.get("asn"): item["asns"][aggregated["asn"]] += 1
            for source in aggregated.get("sources") or []:
                item["sources"][source.get("name") or source.get("id") or "unknown"] += 1
    for item in summaries.values():
        item["sources"] = dict(item["sources"].most_common())
        item["countries"] = dict(item["countries"].most_common())
        item["asns"] = dict(item["asns"].most_common())
        item["contextual_only"] = True
        item["recent_additions"] = 0
        item["recent_removals"] = 0
    for change in change_rows:
        payload = json.loads(change["after_json"] or change["before_json"] or "{}")
        for framework in (payload.get("aggregated") or {}).get("frameworks") or []:
            key = re.sub(r"[^a-z0-9]", "", framework.casefold())
            if key not in summaries:
                summaries[key] = {"framework": framework, "unique_ip_count": 0, "sources": {}, "countries": {},
                                  "asns": {}, "feed_published_at": "", "contextual_only": True,
                                  "recent_additions": 0, "recent_removals": 0}
            if change["change_type"] == "added":
                summaries[key]["recent_additions"] += 1
            elif change["change_type"] == "removed":
                summaries[key]["recent_removals"] += 1
    return summaries


# ---- AOF Intelligence: overview ----
STALE_SECONDS = 48 * 3600
_view_lock = threading.Lock()
_view: dict[str, Any] = {}


def framework_key(name: Any) -> str:
    """Case, spaces and punctuation do not make another framework. Similar names stay separate."""
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


class Frameworks:
    """The documented catalog of the project, and the names of software detected on infrastructure.

    Another spelling is accepted only when it is the catalog id, or when the catalog name itself
    gives it, as in "CAI (Cybersecurity AI)". Labels that only describe an activity, such as
    "ARTEX-associated activity", are not frameworks.
    """

    def __init__(self, feed: dict, summary: dict, catalog: list):
        self.catalog = {framework_key(t["name"]): t for t in catalog if isinstance(t, dict) and framework_key(t.get("name"))}
        self.alias: dict[str, str] = {}
        given = collections.defaultdict(set)
        for key, tool in self.catalog.items():
            given[framework_key(tool.get("id"))].add(key)
            parts = re.fullmatch(r"(.+?) \((.+)\)", str(tool["name"]))
            # "ARTEX-Pro (wpsec)" names the maintainer of a derivative there, not another spelling.
            for part in (parts.groups()[:1] if "derivative" in str(tool.get("category")).lower() else parts.groups()) if parts else ():
                given[framework_key(part)].add(key)
        self.alias = {name: next(iter(keys)) for name, keys in given.items() if name and len(keys) == 1 and name not in self.catalog}
        spellings: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        for row in feed.get("indicators") or []:
            for name in _strings(row.get("frameworks")) if isinstance(row, dict) else []:
                spellings[self._plain(name)][name] += 1
        for source in summary.get("sources") or []:
            for item in ((source.get("lastGood") or {}).get("summary") or {}).get("frameworks") or []:
                if isinstance(item, dict) and item.get("name"):
                    spellings[self._plain(item["name"])][str(item["name"])] += 1
        self.names = {key: str(tool["name"]) for key, tool in self.catalog.items()}
        self.names.update({key: found.most_common(1)[0][0] for key, found in spellings.items() if key and key not in self.names})
        self.spellings = {key: [n for n in found if n != self.names.get(key)] for key, found in spellings.items()}

    def _plain(self, name: Any) -> str:
        key = framework_key(name)
        return self.alias.get(key, key)

    def key(self, name: Any) -> str:
        """The framework with this name, or an empty text."""
        key = self._plain(name)
        return key if key in self.names else ""

    def keys(self, labels: Any) -> list[str]:
        """Frameworks in a list of labels. A label such as "ARTEX / AntiFox" names both."""
        return list(dict.fromkeys(key for label in _strings(labels) for part in ([label] if self.key(label) else label.split(" / ")) if (key := self.key(part))))


def _load() -> dict:
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
        return {name: _stored(conn, name) for name, *_ in DATASETS}
    finally:
        conn.close()


def _catalog_counts() -> dict:
    data = _load()
    artifacts, rules = (data["artifacts"] or {}).get("artifacts"), (data["detections"] or {}).get("rules")
    return {"tracked": len(Frameworks(data["infrastructure"] or {}, data["summary"] or {}, data["frameworks"] or []).names) or None,
            "artifacts": len(artifacts) if artifacts else None, "rules": len(rules) if rules else None}


def _count(rows: Iterable[Any], limit: int = 0) -> list[dict]:
    return [{"name": name, "count": count} for name, count in collections.Counter(rows).most_common(limit or None)]


def _infrastructure(rows: list[dict], names: Frameworks, sources: dict[str, dict]) -> dict:
    """Counts of unique addresses. One address can have several frameworks and sources."""
    from ransomware_intel import country_of
    countries = collections.Counter(str(r["country"]).upper() for r in rows if r.get("country"))
    networks = collections.Counter((r["asn"], r.get("name") or "") for r in rows if r.get("asn"))
    found = collections.Counter(key for r in rows for key in names.keys(r.get("frameworks")))
    reported = collections.Counter(source for r in rows for source in _strings(r.get("sources")))
    return {
        "total": len(rows),
        "countries": [{"country_code": code, "name": country_of(code)[1] or code, "count": n} for code, n in countries.most_common()],
        "networks": [{"asn": asn, "name": name, "count": n} for (asn, name), n in networks.most_common()],
        "frameworks": [{"key": key, "name": names.names[key], "count": n} for key, n in found.most_common()],
        "sources": [{"id": key, "name": sources.get(key, {}).get("name") or key, "url": sources.get(key, {}).get("url") or "", "count": n} for key, n in reported.most_common()],
        "coverage": {"country": sum(countries.values()), "network": sum(networks.values()), "framework": sum(bool(r.get("frameworks")) for r in rows), "source": sum(bool(r.get("sources")) for r in rows),
                     "several_frameworks": sum(len(_strings(r.get("frameworks"))) > 1 for r in rows), "several_sources": sum(len(_strings(r.get("sources"))) > 1 for r in rows)},
    }


def _https(value: Any) -> str:
    text = str(value or "").strip()
    return text if re.match(r"https://[^\s\"'<>]+$", text) else ""


def _build_view() -> dict:
    data = _load()
    feed, summary, artifacts, library = (data[name] or {} for name in ("infrastructure", "summary", "artifacts", "detections"))
    names = Frameworks(feed, summary, data["frameworks"] or [])
    catalog = {str(row.get("id")): row for row in feed.get("sources") or [] if isinstance(row, dict)}
    rows = [r for r in feed.get("indicators") or [] if isinstance(r, dict) and normalize(r.get("indicator"), "ip")[0] == "ip"]
    articles = {str(a.get("id")): a for a in data["research"] or []}
    incidents, rules = data["indicators"] or [], library.get("rules") or []
    report = lambda row: articles.get(str(row.get("article") or ""), {})
    newest = sorted(incidents, key=lambda r: str(r.get("date_added") or ""), reverse=True)
    reports = collections.Counter(str(r["article"]) for r in incidents if r.get("article"))
    traces = [a for a in artifacts.get("artifacts") or [] if isinstance(a, dict)]
    families = collections.Counter(key for r in rules if (key := names.key(r.get("family"))))
    known_families = [{"key": key, "name": names.names[key], "count": n} for key, n in families.most_common()]
    research = sorted((a for a in articles.values() if a.get("title") and _https(a.get("url"))), key=lambda a: str(a.get("date") or ""), reverse=True)
    return {
        "names": names, "rows": rows, "catalog": catalog, "data": data, "articles": articles,
        "content": {
            "infrastructure": {**_infrastructure(rows, names, catalog), "country_basis": str((feed.get("asnSource") or {}).get("name") or ""), "published_at": feed.get("updatedAt") or ""} if rows else None,
            "incidents": {"total": len(incidents), "types": _count(str(r.get("type") or "unknown") for r in incidents), "reports": len(reports), "with_report": sum(bool(_https(r.get("reference"))) for r in incidents),
                          "recent": [{"id": r.get("id"), "indicator": r.get("indicator"), "type": r.get("type"), "date_added": str(r.get("date_added") or ""), "campaign": r.get("campaign") or "", "title": report(r).get("title") or "", "publisher": report(r).get("publisher") or "", "url": _https(r.get("reference"))} for r in newest[:6]]} if incidents else None,
            "artifacts": {"total": len(traces), "types": _count(str(a.get("type") or "unknown") for a in traces), "origins": _count(o for a in traces for o in _strings(a.get("sources"))), "frameworks": len({k for a in traces for k in names.keys(a.get("frameworks"))})} if traces else None,
            "detections": {"total": len(rules), "formats": _count(str(r.get("format") or "Unknown") for r in rules), "retired": sum(r.get("artifact") == "Retired" for r in rules), "frameworks": known_families[:10], "framework_count": len(known_families),
                           "repositories": [{"name": r.get("name"), "url": _https(r.get("url")), "license": r.get("license") or "", "count": sum(r.get("id") in _strings(x.get("repositories")) for x in rules)} for r in library.get("repositories") or []]} if rules else None,
            "research": {"total": len(articles), "recent": [{"id": a.get("id"), "title": a["title"], "publisher": a.get("publisher") or "", "date": str(a.get("date") or ""), "url": a["url"], "thumbnail": _https(a.get("thumbnail")), "description": a.get("description") or "", "topics": _strings(a.get("ai_tools"))[:3]} for a in research[:6]]} if articles else None,
            "framework_total": len(names.names), "notice": summary.get("notice") or "", "credit": feed.get("credit") or "",
            "source_notes": [{"id": s.get("id"), "name": s.get("name"), "lineage": s.get("lineage") or "", "context": s.get("context") or "", "url": _https(s.get("url"))} for s in summary.get("sources") or [] if isinstance(s, dict)],
        },
    }


def _ensure_tables() -> None:
    """Create the tables on a new installation only. A page must not wait for a feed import that is writing."""
    conn = feeds.connect()
    try:
        names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if {"feed_indicators", "feed_sources"} <= names and {"offensive_ai_datasets", "offensive_ai_history"} <= names:
            return
    finally:
        conn.close()
    feeds.init_db()
    conn = feeds.connect()
    try:
        conn.executescript(HISTORY_SCHEMA)
    finally:
        conn.close()


def dataset_status() -> dict:
    """State of every dataset, from the local database only."""
    _ensure_tables()
    conn = feeds.connect()
    try:
        rows = {r["id"]: dict(r) for r in conn.execute("SELECT id, published_at, record_count, last_attempt, last_success, error FROM offensive_ai_datasets")}
    finally:
        conn.close()
    syncing, now, out = _refresh_lock.locked(), datetime.now(timezone.utc), []
    for name, label, *_ in DATASETS:
        row = rows.get(name) or {}
        success = row.get("last_success") or ""
        old = bool(success) and (now - datetime.fromisoformat(success.replace("Z", "+00:00"))).total_seconds() > STALE_SECONDS
        state = "failed" if row.get("error") and not success else "stale" if row.get("error") or old else "ok" if success else "none"
        out.append({"id": name, "name": label, "state": state, "records": row.get("record_count") or 0, "published_at": row.get("published_at") or "", "last_attempt": row.get("last_attempt") or "", "last_success": success, "error": row.get("error") or ""})
    states = {d["state"] for d in out}
    status = ("Synchronizing" if syncing else "Not synchronized" if states == {"none"} else "Synchronization failed" if states <= {"failed", "none"} else "Up to date" if states == {"ok"}
              else "Stale data" if states == {"stale"} else "Partially synchronized")
    return {"status": status, "syncing": syncing, "datasets": out, "last_success": max((d["last_success"] for d in out), default=""), "last_attempt": max((d["last_attempt"] for d in out), default="")}


def current_view(status: dict | None = None) -> dict:
    """The saved datasets, prepared once for all AOF pages and again after a synchronization."""
    status = status or dataset_status()
    version = tuple((d["id"], d["published_at"], d["records"], d["last_success"]) for d in status["datasets"])
    with _view_lock:
        if _view.get("version") != version:
            _view.update(version=version, view=_build_view())
        return _view["view"]


def aof_overview(days: int = 30, country: str = "") -> dict:
    """The AOF Intelligence overview. Reads stored data; never makes a network request."""
    status = dataset_status()
    view = current_view(status)
    if country:
        code = country.strip().upper()[:2]
        rows = [r for r in view["rows"] if str(r.get("country") or "").upper() == code]
        found = _infrastructure(rows, view["names"], view["catalog"])
        return {"country": code, **found, "networks": found["networks"][:10]}
    conn = feeds.connect()
    try:
        saved = [(r["scope"], r["day"], json.loads(r["values_json"])) for r in conn.execute("SELECT scope, day, values_json FROM offensive_ai_history ORDER BY day")]
    finally:
        conn.close()
    today = datetime.now(timezone.utc).date()
    since = (today - timedelta(days=days - 1)).isoformat() if days else ""
    history: dict[str, list] = collections.defaultdict(list)
    for scope, day, values in saved:
        history[scope].append({"day": day, **values})
    content = view["content"]
    labels = {f"source:{s['id']}": s["name"] for s in content["source_notes"]}
    metric = lambda points: next((m for m in ("ips", "activeHosts", "reportedHosts", "indicators") if any(m in p for p in points)), "")
    trend = []
    for scope, points in history.items():
        field = metric(points)
        points = [p for p in points if field in p]
        if field:
            # A source without a snapshot in the period stays selectable and states its latest one.
            trend.append({"id": scope, "name": "All sources in MANTIS" if scope == "mantis" else labels.get(scope, scope[7:]), "metric": field, "points": [{"day": p["day"], "value": p[field]} for p in points if p["day"] >= since],
                          "latest": {"day": points[-1]["day"], "value": points[-1][field]}})
    trend.sort(key=lambda t: (t["id"] != "mantis", -t["latest"]["value"]))
    # A comparison needs a saved day at the start of the period.
    base = [p for p in history.get("mantis", []) if since and p["day"] <= since]
    infra, incidents, traces, rules = (content[k] or {} for k in ("infrastructure", "incidents", "artifacts", "detections"))
    current = {"frameworks": content["framework_total"] or None, "ips": infra.get("total"), "incidents": incidents.get("total"), "countries": len(infra["countries"]) if infra else None, "artifacts": traces.get("total"), "rules": rules.get("total")}
    return {"provider": {"name": SOURCE_NAME, "website": PROJECT_URL, "api_docs": PROJECT_URL + "api/", "repository": "https://github.com/fareedfauzi/offensive-ai-intel", "license": "MIT", "license_url": LICENSE_URL, "attribution": ATTRIBUTION},
            **status, "metrics": {k: {"value": v, "previous": base[-1].get("tracked" if k == "frameworks" else k) if base else None} for k, v in current.items()}, "compared_with": base[-1]["day"] if base else "", "trend": trend, "since": since, **content, "infrastructure": {**infra, "networks": infra["networks"][:10]} if infra else None}
