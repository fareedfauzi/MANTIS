import csv
import io
import json
import logging
import sqlite3
import requests
from feed_intel import BROKEN_FEEDS, KASPERSKY_FEEDS, SCHEMA_VERSION, _failure_text, connect, disabled_reason, failure_kind, feed_sync_stages, init_db, kaspersky_locked_reason, kaspersky_sources, kaspersky_token, UNSAFE_FEEDS

logger = logging.getLogger("mantis.feed_manager")

# Catalog feeds with no usable machine-readable upstream (HTML landing or
# terms pages, rate-limited, or not IP/domain/hash data). Not synced, and
# existing rows are removed on the next catalog sync.
REMOVED_FEED_IDS = {
    "dyn_snort_ip",               # SNORT: terms-of-use HTML page
    "dyn_ellio_ip",               # Ellio: web app HTML page
    "dyn_danielaustinmbcs_ip",    # dan.me.uk: 403, 30-minute rate limit
    "dyn_mthcht_namepipe",        # Named pipe names, not an indicator type
}

CATALOG_URL = "https://raw.githubusercontent.com/Bert-JanP/Open-Source-Threat-Intel-Feeds/refs/heads/main/ThreatIntelFeeds.csv"

def sync_catalog():
    conn = None
    try:
        resp = requests.get(CATALOG_URL, timeout=15)
        if resp.status_code != 200:
            logger.error(f"Failed to fetch feed catalog: {resp.status_code}")
            return {"ok": False, "reason": f"HTTP {resp.status_code}"}
        
        # Parse CSV
        reader = csv.DictReader(io.StringIO(resp.text), delimiter=';')
        
        init_db()
        conn = connect()
        added = 0
        for rid in REMOVED_FEED_IDS:
            conn.execute("DELETE FROM feed_indicators WHERE source = ?", (rid,))
            conn.execute("DELETE FROM feed_networks WHERE source = ?", (rid,))
            conn.execute("DELETE FROM feed_sources WHERE id = ? AND is_dynamic = 1", (rid,))
        for row in reader:
            vendor = (row.get('Vendor') or '').strip()
            desc = (row.get('Description') or '').strip()
            cat = (row.get('Category') or '').strip().lower()
            url = (row.get('Url') or '').strip()
            status = (row.get('FeedStatus') or '').strip().lower()
            
            if not url or status != 'active':
                continue
                
            # determine id
            fid = f"dyn_{vendor.replace(' ', '').lower()}_{cat}"
            name = f"{vendor} ({cat})"
            if fid in REMOVED_FEED_IDS:
                continue
            
            # Map their Category to our indicator_type (exact match: "namepipe" contains "ip")
            itype = {"ip": "ip", "ipv4": "ip", "domain": "domain", "url": "url",
                     "md5": "md5", "sha1": "sha1", "sha256": "sha256"}.get(cat, "")
            
            if not itype:
                continue
                
            known = BROKEN_FEEDS.get(fid)
            broken = known[1] if known and known[0] == url else ""
            try:
                # INSERT OR IGNORE, keeping enabled status if it already exists
                cursor = conn.execute(
                    "INSERT INTO feed_sources (id, name, type, source_url, enabled, is_dynamic, indicator_type, description, disabled_kind) "
                    "VALUES (?, ?, 'feed', ?, ?, 1, ?, ?, ?)",
                    (fid, name, url, 0 if broken else 1, itype, desc, broken)
                )
                if cursor.rowcount > 0:
                    added += 1
            except sqlite3.IntegrityError:
                pass # Already exists
        conn.commit()
        return {"ok": True, "added": added}
    except Exception as e:
        logger.error(f"Catalog sync failed: {e}")
        return {"ok": False, "reason": str(e)}
    finally:
        if conn is not None:
            conn.close()

def get_feed_list(tip_key: str = ""):
    from datetime import datetime, timezone
    from feed_intel import INTERVALS
    conn = connect()
    try:
        # Keep status polling read-only after the catalog's first initialization.
        if conn.execute("PRAGMA user_version").fetchone()[0] < SCHEMA_VERSION:
            init_db()
        rows = conn.execute("SELECT id, name, source_url, enabled, status, record_count, is_dynamic, indicator_type, description, last_success, last_attempt, next_refresh, error, disabled_kind FROM feed_sources ORDER BY is_dynamic ASC, name ASC").fetchall()
    finally:
        conn.close()
    sources = [dict(row) for row in rows]
    stages = feed_sync_stages()
    import phish_feeds
    openphish = phish_feeds.permission()
    netapi_meta = {}
    try:
        import netapi_service
        netapi_meta = netapi_service.get_sync_status().get("feeds") or {}
    except Exception:
        netapi_meta = {}
    now_ts = datetime.now(timezone.utc)
    readable = kaspersky_sources(tip_key)
    for source in sources:
        interval_s = int(INTERVALS.get(source["id"], 12 * 3600))
        source["refresh_interval_seconds"] = interval_s
        source["last_attempt"] = source.get("last_attempt") or ""
        source["next_refresh"] = source.get("next_refresh") or ""
        is_stale = False
        if source.get("enabled") and source.get("last_success"):
            try:
                ls = datetime.fromisoformat(str(source["last_success"]).replace("Z", "+00:00"))
                if ls.tzinfo is None:
                    ls = ls.replace(tzinfo=timezone.utc)
                is_stale = (now_ts - ls).total_seconds() > (2 * interval_s)
            except Exception:
                is_stale = False
        source["is_stale"] = is_stale
        source.update(problem=failure_kind(source), problem_text=_failure_text(source["error"]), disabled_reason=disabled_reason(source))
        if source["id"] in KASPERSKY_FEEDS:
            source["requires_tip_key"] = True
            if not kaspersky_token(tip_key):
                source.update(enabled=0, status="not-configured", record_count=0, last_success="", error="", problem="", problem_text="", is_stale=False, locked_reason=kaspersky_locked_reason())
            elif source["id"] not in readable:  # loaded with another token, or access was denied
                source.update(record_count=0, last_success="", is_stale=False)
        if phish_feeds.is_openphish_url(source["source_url"]):
            source.update(
                export_blocked=phish_feeds.LICENSE_NOTE,
                license_note=phish_feeds.LICENSE_NOTE,
                license_status="restricted",
                license_notice=phish_feeds.LICENSE_NOTE,
                permission_note="" if openphish["allowed"] else openphish["note"],
            )
        elif source.get("license_note"):
            source["license_status"] = "stated"
            source["license_notice"] = source["license_note"]
        else:
            source["license_status"] = "not_stated"
            source["license_notice"] = "License not stated — verify upstream terms before redistributing."
        if source["id"] in netapi_meta:
            nm = netapi_meta[source["id"]]
            source["feed_updated_at"] = nm.get("feed_updated_at") or ""
            source["last_attempted"] = nm.get("last_attempted") or ""
            source["added_count"] = nm.get("added_count") or 0
            source["updated_count"] = nm.get("updated_count") or 0
            source["expired_count"] = nm.get("expired_count") or 0
            source["partial"] = bool(nm.get("partial"))
            source["coverage_note"] = nm.get("coverage_note") or ""
            source["attribution"] = nm.get("attribution") or ""
            source["is_contextual"] = (source["id"] == "netapi_top1m")
        if source["id"] == "offensive_ai_intel":
            try:
                import offensive_ai_intel
                meta = offensive_ai_intel.overview()
                source["feed_updated_at"] = meta.get("feed_published_at") or ""
                source["synchronized_at"] = meta.get("synchronized_at") or ""
                source["added_count"] = meta.get("added") or 0
                source["updated_count"] = meta.get("updated") or 0
                source["expired_count"] = meta.get("removed") or 0
                source["statistics"] = meta.get("statistics") or {}
                source["attribution"] = meta.get("attribution") or ""
                source["is_contextual"] = True
            except Exception:
                logger.exception("Failed to attach Offensive AI Intelligence status")
        if source["enabled"]:
            source["sync_stage"] = stages.get(source["id"], "")
    return sources


def export_feed_csv(feed_ids: list[str]):
    """Stream cached indicator rows, retaining one row per source and indicator."""
    placeholders = ",".join("?" for _ in feed_ids)
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer)
    writer.writerow(("indicator", "type", "source", "category", "synced_at_utc"))
    yield buffer.getvalue()
    buffer.seek(0)
    buffer.truncate()
    # StreamingResponse may resume the iterator on a different worker thread.
    conn = connect(check_same_thread=False)
    try:
        rows = conn.execute(f"""
            SELECT i.value, i.indicator_type, s.name, i.category, s.last_success
            FROM feed_indicators i JOIN feed_sources s ON s.id = i.source
            WHERE i.source IN ({placeholders})
            UNION ALL
            SELECT COALESCE(NULLIF(n.cidr, ''), n.asn),
                   CASE WHEN n.cidr <> '' THEN 'cidr' ELSE 'asn' END,
                   s.name, n.category, s.last_success
            FROM feed_networks n JOIN feed_sources s ON s.id = n.source
            WHERE n.source IN ({placeholders})
        """, feed_ids + feed_ids)
        for indicator, kind, source, category, synced_at in rows:
            timestamp = f"{synced_at}Z" if synced_at else ""
            fields = (indicator, kind, source, category or "", timestamp)
            # Feed content is untrusted and the CSV may be opened in Excel.
            writer.writerow([
                "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) else value
                for value in fields
            ])
            if buffer.tell() >= 64 * 1024:
                yield buffer.getvalue()
                buffer.seek(0)
                buffer.truncate()
        if buffer.tell():
            yield buffer.getvalue()
    finally:
        conn.close()


def toggle_feed(fid: str, enabled: bool, tip_key: str = ""):
    if fid in KASPERSKY_FEEDS and enabled and not kaspersky_token(tip_key):
        return {"ok": False, "status": 400, "reason": kaspersky_locked_reason()}
    if fid in UNSAFE_FEEDS and enabled:
        return {"ok": False, "status": 409, "reason": BROKEN_FEEDS[fid][2] + "."}
    init_db()
    conn = connect()
    try:
        cursor = conn.execute("UPDATE feed_sources SET enabled = ?, disabled_kind = '' WHERE id = ?", (1 if enabled else 0, fid))
        conn.commit()
        if cursor.rowcount == 0:
            return {"ok": False, "reason": "Feed source not found"}
        return {"ok": True}
    finally:
        conn.close()
