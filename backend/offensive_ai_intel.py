"""Native keyless Offensive AI Intelligence feed and local lookup provider.

Both the daily aggregated infrastructure feed and curated incident IOCs are
stored in MANTIS' reputation database. Matches are contextual intelligence,
not proof of maliciousness, common ownership, or a currently live exposure.
"""
from __future__ import annotations

import collections
import csv
import gzip
import hashlib
import io
import ipaddress
import json
import logging
import re
import threading
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit, urlunsplit

import requests
import yaml

import feed_intel as feeds

logger = logging.getLogger("mantis.offensive_ai_intel")
SOURCE_ID = "offensive_ai_intel"
SOURCE_NAME = "Offensive AI Intelligence"
SITE_URL = "https://fareedfauzi.github.io/offensive-ai-intel/detections/ioc/"
FEED_URL = SITE_URL + "feed.json"
CURATED_URL = "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/iocs.yaml"
ARTICLES_URL = "https://raw.githubusercontent.com/fareedfauzi/offensive-ai-intel/main/data/articles.yaml"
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
CREATE INDEX IF NOT EXISTS idx_oai_snapshots_time ON offensive_ai_snapshots(synchronized_at DESC);
CREATE INDEX IF NOT EXISTS idx_oai_changes_snapshot ON offensive_ai_changes(snapshot_id, change_type);
"""
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)
_refresh_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _get(url: str, limit: int = 25 * 1024 * 1024) -> bytes:
    response = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": feeds.UA})
    response.raise_for_status()
    declared = int(response.headers.get("content-length") or 0)
    if not response.content or declared > limit or len(response.content) > limit:
        raise ValueError("empty or oversized upstream response")
    return response.content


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
        feeds._set_sync_stage("downloading structured feed")
        feed = json.loads(_get(FEED_URL).decode("utf-8"))
        if not isinstance(feed, dict) or not isinstance(feed.get("indicators"), list):
            raise ValueError("unexpected structured feed schema")
        feeds._set_sync_stage("downloading curated intelligence")
        curated = yaml.safe_load(_get(CURATED_URL, 20 * 1024 * 1024)) or []
        articles = yaml.safe_load(_get(ARTICLES_URL, 20 * 1024 * 1024)) or []
        actors = yaml.safe_load(_get(ACTORS_URL, 20 * 1024 * 1024)) or []
        if not all(isinstance(item, list) for item in (curated, articles, actors)):
            raise ValueError("unexpected curated catalog schema")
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
                "removed": len(removed), "feed_published_at": feed.get("updatedAt") or "", "synchronized_at": now}
    except Exception as exc:
        feeds._mark_failed(SOURCE_ID, SOURCE_NAME, f"{type(exc).__name__}: {str(exc)[:220]}")
        logger.exception("Offensive AI Intelligence synchronization failed")
        return {"ok": False, "reason": type(exc).__name__, "kept_last_good": True}


def _keyword_match(record: dict, query: str) -> bool:
    needle, aggregated = query.casefold(), record.get("aggregated") or {}
    terms = list(aggregated.get("frameworks") or [])
    terms += [item.get("name") or "" for item in aggregated.get("sources") or []]
    for incident in record.get("curated_incidents") or []:
        terms += [incident.get("campaign") or "", incident.get("analyst_notes") or ""]
        research = incident.get("research") or {}
        terms += research.get("frameworks_or_tools") or []
        for actor in research.get("threat_actors") or []:
            terms += [actor.get("name") or ""] + (actor.get("aliases") or [])
    return any(needle in str(term).casefold() for term in terms)


def lookup(value: str, kind: str = "", limit: int = 200) -> dict:
    feeds.init_db()
    raw = str(value or "").strip()
    query_kind, norm = normalize(raw, kind)
    results = []
    conn = feeds.connect()
    try:
        source = conn.execute("SELECT enabled, last_success, status FROM feed_sources WHERE id=?", (SOURCE_ID,)).fetchone()
        if source and not source["enabled"]:
            return {"provider": SOURCE_NAME, "query": raw, "matches": [], "disabled": True}
        for row in conn.execute("SELECT indicator_type, normalized_value, metadata_json FROM feed_indicators WHERE source=?", (SOURCE_ID,)):
            record, matched_by = json.loads(row["metadata_json"] or "{}"), ""
            if query_kind and row["indicator_type"] == query_kind and row["normalized_value"] == norm:
                matched_by = "exact"
            elif query_kind == "url" and row["indicator_type"] == "domain" and urlsplit(norm).hostname == row["normalized_value"]:
                matched_by = "url-host"
            elif re.fullmatch(r"(?i)AS\d+", raw):
                asns = [(record.get("aggregated") or {}).get("asn") or ""]
                asns += [f"AS{(item.get('network') or {}).get('asn')}" for item in record.get("curated_incidents") or []]
                if raw.upper() in {str(item).upper() for item in asns}:
                    matched_by = "asn"
            elif "/" in raw:
                try:
                    if row["indicator_type"] == "ip" and ipaddress.ip_address(row["normalized_value"]) in ipaddress.ip_network(raw, strict=False):
                        matched_by = "cidr-membership"
                except ValueError:
                    pass
            elif (kind or "").lower() in {"keyword", "framework", "campaign", "actor", "source"} or not query_kind:
                if _keyword_match(record, raw):
                    matched_by = "keyword"
            if matched_by:
                record["matched_by"] = matched_by
                results.append(record)
                if len(results) >= max(1, min(int(limit or 200), 1000)):
                    break
    finally:
        conn.close()
    return {"provider": SOURCE_NAME, "query": raw, "query_type": query_kind or "keyword",
            "matches": results, "count": len(results), "contextual_only": True,
            "warning": "Contextual published intelligence; not proof of maliciousness, ownership, or a live exposure.",
            "synchronized_at": source["last_success"] + "Z" if source and source["last_success"] else "",
            "status": source["status"] if source else "never-synced"}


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
        keys = list(requested)
        for start in range(0, len(keys), 300):
            chunk = keys[start:start + 300]
            where = " OR ".join("(indicator_type=? AND normalized_value=?)" for _ in chunk)
            params: list[str] = [SOURCE_ID]
            for kind, norm in chunk:
                params.extend((kind, norm))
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
            "historical_matches": historical_matches, "contextual_only": True}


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


def export_rows(format: str = "json"):
    """Stream active full records for the existing feed export workflow."""
    feeds.init_db()
    conn = feeds.connect(check_same_thread=False)
    try:
        rows = conn.execute(
            "SELECT value, indicator_type, metadata_json FROM feed_indicators "
            "WHERE source=? ORDER BY indicator_type, normalized_value", (SOURCE_ID,)
        ).fetchall()
        if format == "json":
            yield "["
            for index, row in enumerate(rows):
                if index:
                    yield ","
                yield row["metadata_json"] or "{}"
            yield "]"
            return
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer)
        writer.writerow(("indicator", "type", "evidence_classifications", "asn", "asn_name", "country",
                         "frameworks", "sources", "services_json", "campaigns", "actors", "references",
                         "feed_published_at", "synchronized_at", "full_record_json"))
        yield buffer.getvalue(); buffer.seek(0); buffer.truncate()
        status = overview()
        for row in rows:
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
