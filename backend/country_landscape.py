"""Country Threat Landscape (CTL-1) — local-first, read-only country intelligence aggregator.

Consolidates existing MANTIS local databases, caches, and knowledge bases into a single
role-separated, provenance-preserving country intelligence view with:
- Zero new databases or duplicate ingestion pipelines.
- Zero automatic external HTTP/API calls.
- Strict separation of geographic roles (victimology vs targeting vs actor origin vs
  research mentions vs infrastructure geography).
- Explicit exclusion of Credential Stealer PII/credentials.
- Strict Team Server authorization and opt-in-only authorized Case Manager context.
"""
from __future__ import annotations

import json
import logging
import os
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ai_provider_normalizers import article_text_allowed
from country_names import (
    COUNTRY_NAMES,
    country_display,
    country_region,
    match_country_in_text,
    normalize_country,
)
import intel_reports as ir_mod

logger = logging.getLogger("mantis.country_landscape")

STALE_DAYS = 7

# Explicit geographic relationship taxonomy (never conflated).
GEO_ROLES = {
    "victim_location": "Victim Location",
    "affected_organization": "Affected Organization",
    "reported_incident": "Reported Incident",
    "campaign_targeting": "Campaign Targeting",
    "actor_origin": "Reported Actor Origin",
    "malware_association": "Malware / Research Association",
    "country_mention": "Country Mentioned",
    "infrastructure_location": "Infrastructure Geolocation",
}

# Deterministic mapping from free-text sector labels to intel_reports.INDUSTRY_GUIDE.
_INDUSTRY_ALIASES: List[Tuple[str, str]] = [
    ("bank", "Finance & Banking"),
    ("financ", "Finance & Banking"),
    ("insur", "Finance & Banking"),
    ("fintech", "Finance & Banking"),
    ("payment", "Finance & Banking"),
    ("crypto", "Finance & Banking"),
    ("health", "Healthcare"),
    ("hospital", "Healthcare"),
    ("medical", "Healthcare"),
    ("clinic", "Healthcare"),
    ("gov", "Government & Public Sector"),
    ("public sector", "Government & Public Sector"),
    ("ministry", "Government & Public Sector"),
    ("municip", "Government & Public Sector"),
    ("diplomat", "Government & Public Sector"),
    ("energy", "Energy & Utilities"),
    ("oil", "Energy & Utilities"),
    ("gas", "Energy & Utilities"),
    ("utilit", "Energy & Utilities"),
    ("power", "Energy & Utilities"),
    ("electric", "Energy & Utilities"),
    ("manufactur", "Manufacturing & Industrial"),
    ("industrial", "Manufacturing & Industrial"),
    ("construct", "Manufacturing & Industrial"),
    ("engineer", "Manufacturing & Industrial"),
    ("tech", "Technology & Software"),
    ("software", "Technology & Software"),
    ("it ", "Technology & Software"),
    ("information technology", "Technology & Software"),
    ("cloud", "Technology & Software"),
    ("cyber", "Technology & Software"),
    ("telecom", "Telecommunications"),
    ("isp", "Telecommunications"),
    ("mobile", "Telecommunications"),
    ("retail", "Retail & E-commerce"),
    ("e-commerce", "Retail & E-commerce"),
    ("ecommerce", "Retail & E-commerce"),
    ("consumer", "Retail & E-commerce"),
    ("educat", "Education & Research"),
    ("universit", "Education & Research"),
    ("school", "Education & Research"),
    ("academ", "Education & Research"),
    ("research", "Education & Research"),
    ("defen", "Defense & Aerospace"),
    ("aerospace", "Defense & Aerospace"),
    ("militar", "Defense & Aerospace"),
    ("transport", "Transportation & Logistics"),
    ("logistic", "Transportation & Logistics"),
    ("aviation", "Transportation & Logistics"),
    ("airline", "Transportation & Logistics"),
    ("shipping", "Transportation & Logistics"),
    ("maritime", "Transportation & Logistics"),
    ("critical infra", "Critical Infrastructure"),
    ("media", "Media & Entertainment"),
    ("entertain", "Media & Entertainment"),
    ("broadcast", "Media & Entertainment"),
    ("gaming", "Media & Entertainment"),
    ("automot", "Automotive"),
    ("vehicle", "Automotive"),
    ("pharma", "Pharmaceuticals"),
    ("biotech", "Pharmaceuticals"),
    ("legal", "Legal & Professional Services"),
    ("law firm", "Legal & Professional Services"),
    ("consult", "Legal & Professional Services"),
    ("account", "Legal & Professional Services"),
    ("professional service", "Legal & Professional Services"),
    ("hospitalit", "Hospitality & Food"),
    ("hotel", "Hospitality & Food"),
    ("food", "Hospitality & Food"),
    ("restaurant", "Hospitality & Food"),
    ("travel", "Hospitality & Food"),
]

_CANONICAL_INDUSTRIES = {k.lower(): k for k in ir_mod.INDUSTRY_GUIDE}


def normalize_industry(raw: Any) -> str:
    """Normalize a source-specific sector label into intel_reports.INDUSTRY_GUIDE or 'Unspecified'."""
    text = str(raw or "").strip()
    if not text or text.lower() in {"unknown", "other", "none", "n/a", "unspecified", "not found"}:
        return "Unspecified"
    exact = _CANONICAL_INDUSTRIES.get(text.lower())
    if exact:
        return exact
    low = f" {text.lower()} "
    for needle, canonical in _INDUSTRY_ALIASES:
        if needle in low:
            return canonical
    return "Unspecified"


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _now_iso() -> str:
    return _now_utc().strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ts(value: Any) -> Optional[datetime]:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except Exception:
            return None
    text = str(value).strip()
    if not text:
        return None
    for candidate in (text, text.replace("Z", "+00:00"), text[:19]):
        try:
            dt = datetime.fromisoformat(candidate)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%a, %d %b %Y %H:%M:%S %z", "%a, %d %b %Y %H:%M:%S GMT"):
        try:
            dt = datetime.strptime(text[:31], fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return None


def _iso_str(value: Any) -> str:
    dt = _parse_ts(value)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ") if dt else ""


def _in_window(ts_value: Any, cutoff: Optional[datetime]) -> bool:
    if cutoff is None:
        return True
    dt = _parse_ts(ts_value)
    if dt is None:
        return True  # keep cumulative/undated records only when caller opted in; timed records checked cleanly
    return dt >= cutoff


def _org_key(name: Any) -> str:
    text = re.sub(r"[^a-z0-9]+", " ", str(name or "").lower()).strip()
    for suffix in (" inc", " llc", " ltd", " sdn bhd", " bhd", " gmbh", " corp", " plc", " co"):
        if text.endswith(suffix):
            text = text[: -len(suffix)].strip()
    return text


def _coverage_entry(
    source_id: str,
    label: str,
    lane: str,
    status: str,
    count: int = 0,
    total_local: int = 0,
    last_updated: str = "",
    note: str = "",
    restricted: bool = False,
) -> Dict[str, Any]:
    return {
        "source_id": source_id,
        "label": label,
        "lane": lane,
        "status": status,  # available | zero_in_window | stale | not_synced | not_configured | unavailable
        "count": int(count),
        "total_local": int(total_local),
        "last_updated": last_updated,
        "note": note,
        "restricted": bool(restricted),
    }


def _freshness_status(matched: int, total_local: int, last_updated: str) -> str:
    if total_local <= 0:
        return "not_synced"
    dt = _parse_ts(last_updated)
    is_stale = bool(dt and (_now_utc() - dt) > timedelta(days=STALE_DAYS))
    if matched > 0:
        return "stale" if is_stale else "available"
    return "stale" if is_stale else "zero_in_window"


def _make_record(
    *,
    record_id: str,
    country_code: str,
    geo_role: str,
    lane: str,
    source_id: str,
    source_label: str,
    entity_type: str,
    title: str,
    summary: str = "",
    organization: str = "",
    actor: str = "",
    malware: str = "",
    industry: str = "Unspecified",
    raw_industry: str = "",
    timestamp: str = "",
    url: str = "",
    verification: str = "source_reported",
    confidence: str = "source_reported",
    provenance_note: str = "",
    ai_withheld: bool = False,
    restricted: bool = False,
    pivot: Optional[Dict[str, Any]] = None,
    indicators: Optional[List[str]] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    return {
        "id": record_id,
        "country_code": country_code,
        "country_name": country_display(country_code),
        "geo_role": geo_role,
        "geo_role_label": GEO_ROLES.get(geo_role, geo_role),
        "lane": lane,
        "source_id": source_id,
        "source": source_label,
        "sources": [source_label],
        "source_references": [{"source": source_label, "record_id": record_id, "url": url, "timestamp": timestamp}],
        "entity_type": entity_type,
        "title": title,
        "summary": summary,
        "organization": organization,
        "actor": actor,
        "malware": malware,
        "industry": industry or "Unspecified",
        "raw_industry": raw_industry,
        "timestamp": timestamp,
        "url": url,
        "verification": verification,
        "confidence": confidence,
        "provenance_note": provenance_note,
        "ai_withheld": bool(ai_withheld),
        "restricted": bool(restricted),
        "pivot": pivot or {},
        "indicators": list(indicators or []),
        "extra": extra or {},
    }


# ---------------------------------------------------------------------------
# Local Read-Only Source Adapters (Zero Network Calls)
# ---------------------------------------------------------------------------

def _read_ransomware_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read cached Ransomware Monitor / RansomLook / Ransomware.live snapshots from disk only."""
    try:
        import ransomware_monitor as rw_mon
        import ransomware_intel as rw_intel
    except Exception as exc:
        return [], _coverage_entry("ransomware", "Ransomware Intelligence", "victimology", "unavailable", note=str(exc))

    snap_dir = Path(getattr(rw_mon, "SNAPSHOT_DIR", ""))
    raw_rows: List[Tuple[Dict[str, Any], str, str]] = []
    latest_ts = ""

    # 1. Read saved provider snapshots directly from disk (zero HTTP requests)
    try:
        for provider, path, params in (
            ("ransomlook", "/recent", {"limit": 500}),
            ("ransomlook", "/recent", {"limit": 200}),
            ("ransomware_live", "/recentvictims", {}),
        ):
            data, fetched = rw_intel._saved(provider, path, params)
            if fetched and fetched > latest_ts:
                latest_ts = fetched
            if isinstance(data, list):
                for item in data:
                    if isinstance(item, dict):
                        raw_rows.append((item, provider, fetched))
    except Exception:
        pass

    # 2. Also scan any saved monthly/page snapshots in SNAPSHOT_DIR/providers or SNAPSHOT_DIR/pages
    if snap_dir.is_dir():
        for sub in ("providers", "pages"):
            sub_dir = snap_dir / sub
            if not sub_dir.is_dir():
                continue
            for p in sorted(sub_dir.glob("*.json"))[:24]:
                try:
                    env = json.loads(p.read_text(encoding="utf-8"))
                except Exception:
                    continue
                fetched = str(env.get("fetched_at") or env.get("snapshot_at") or "")
                if fetched and fetched > latest_ts:
                    latest_ts = fetched
                payload = env.get("data")
                rows_list: List[Any] = []
                if isinstance(payload, list):
                    rows_list = payload
                elif isinstance(payload, dict):
                    for key in ("victims", "items", "records"):
                        if isinstance(payload.get(key), list):
                            rows_list = payload[key]
                            break
                prov = str(env.get("provider") or "ransomware_monitor")
                for item in rows_list:
                    if isinstance(item, dict) and (item.get("post_title") or item.get("victim") or item.get("victim_name") or item.get("name")):
                        raw_rows.append((item, prov, fetched))

    seen_ids = set()
    records: List[Dict[str, Any]] = []
    total_local = 0
    for item, prov, fetched in raw_rows:
        cc = normalize_country(item.get("country_code") or item.get("country"))
        if not cc:
            continue
        total_local += 1
        if target_code and cc != target_code:
            continue
        ts = _iso_str(item.get("discovered") or item.get("published") or item.get("date") or item.get("attackdate") or fetched)
        if cutoff is not None and ts and not _in_window(ts, cutoff):
            continue
        victim = str(item.get("victim_name") or item.get("victim") or item.get("post_title") or item.get("name") or "").strip()
        group = str(item.get("group_name") or item.get("group") or item.get("threat_actor") or "").strip()
        if not victim:
            continue
        dedup_key = (cc, _org_key(victim), group.lower(), ts[:10])
        if dedup_key in seen_ids:
            continue
        seen_ids.add(dedup_key)
        raw_sector = str(item.get("sector") or item.get("activity") or item.get("industry") or "").strip()
        ind = normalize_industry(raw_sector)
        is_rwlive = "live" in prov.lower() or "ransomware.live" in str(item.get("source") or "").lower()
        src_label = "Ransomware.live" if is_rwlive else "Ransomware Monitor"
        url = str(item.get("post_url") or item.get("url") or item.get("website") or "").strip()
        domain = str(item.get("domain") or "").strip()
        rec = _make_record(
            record_id=f"rw:{cc}:{_org_key(victim)}:{group.lower()}:{ts[:10]}",
            country_code=cc,
            geo_role="victim_location",
            lane="victimology",
            source_id="ransomware",
            source_label=src_label,
            entity_type="ransomware_claim",
            title=victim,
            summary=f"Claimed by {group}" + (f" ({raw_sector})" if raw_sector else ""),
            organization=victim,
            actor=group,
            industry=ind,
            raw_industry=raw_sector,
            timestamp=ts,
            url=url,
            verification="unverified_claim",
            confidence="leak_site_claim",
            provenance_note="Ransomware leak-site claim; unverified unless corroborated by official disclosure.",
            ai_withheld=is_rwlive,
            restricted=is_rwlive,
            pivot={"tab": "ransom-victims", "query": victim, "group": group},
            indicators=[domain] if domain else [],
        )
        records.append(rec)

    status = _freshness_status(len(records), total_local, latest_ts)
    cov = _coverage_entry(
        "ransomware", "Ransomware Intelligence", "victimology", status,
        count=len(records), total_local=total_local, last_updated=latest_ts,
        note="Leak-site claims are unverified; Ransomware.live records are AI-withheld.",
        restricted=any(r["restricted"] for r in records),
    )
    return records, cov


def _read_breaches_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read locally cached Breach Monitoring items (memory cache + latest local daily briefing snapshot). Zero network calls."""
    items: List[Dict[str, Any]] = []
    latest_ts = ""
    try:
        import breach_watcher as bw
        cached = bw._cache_store.get("feed_items") or []
        ts_val = bw._cache_store.get("feed_items_ts") or 0.0
        if cached:
            items.extend(cached)
            if ts_val:
                latest_ts = _iso_str(ts_val)
    except Exception:
        pass

    # Fallback: read latest local daily_briefing snapshot if breach_watcher cache is cold
    if not items:
        try:
            import daily_briefing as db_mod
            snap = db_mod._load_latest() if hasattr(db_mod, "_load_latest") else None
            if isinstance(snap, dict):
                br = (snap.get("lanes") or {}).get("breaches") or {}
                if isinstance(br.get("items"), list):
                    items.extend(br["items"])
                    latest_ts = str(snap.get("collected_at") or snap.get("day") or "")
        except Exception:
            pass

    records: List[Dict[str, Any]] = []
    total_local = len(items)
    for idx, item in enumerate(items):
        if not isinstance(item, dict):
            continue
        cc = normalize_country(item.get("country") or item.get("country_code"))
        if not cc and target_code:
            # Check strict word-boundary match on title/summary only when country field absent
            blob = f"{item.get('title') or ''} {item.get('organization') or ''} {item.get('summary') or ''}"
            if match_country_in_text(blob, target_code):
                cc = target_code
        if not cc:
            continue
        if target_code and cc != target_code:
            continue
        ts = _iso_str(item.get("published") or item.get("date") or item.get("breach_date") or latest_ts)
        if cutoff is not None and ts and not _in_window(ts, cutoff):
            continue
        org = str(item.get("organization") or item.get("title") or "").strip()
        if not org:
            continue
        ver = str(item.get("verification") or "reported").strip().lower()
        raw_sector = str(item.get("industry") or item.get("sector") or "").strip()
        records.append(_make_record(
            record_id=f"breach:{cc}:{_org_key(org)}:{ts[:10] or idx}",
            country_code=cc,
            geo_role="reported_incident",
            lane="victimology",
            source_id="breach_watcher",
            source_label=str(item.get("source") or "Breach Monitoring"),
            entity_type="breach_report",
            title=str(item.get("title") or org),
            summary=str(item.get("summary") or "")[:320],
            organization=org,
            actor=str(item.get("actor") or item.get("ransomware_group") or "").strip(),
            industry=normalize_industry(raw_sector),
            raw_industry=raw_sector,
            timestamp=ts,
            url=str(item.get("url") or "").strip(),
            verification=ver,
            confidence="confirmed" if "confirm" in ver else "source_reported",
            provenance_note=f"Breach verification status: {ver}.",
            pivot={"tab": "breach-watcher", "query": org},
        ))

    status = _freshness_status(len(records), total_local, latest_ts)
    cov = _coverage_entry(
        "breach_watcher", "Breach Monitoring", "victimology", status,
        count=len(records), total_local=total_local, last_updated=latest_ts,
        note="Reads cached local breach feeds; distinguish confirmed vs unverified reports.",
    )
    return records, cov


def _stored_kb_records(section: str) -> List[Dict[str, Any]]:
    """Knowledge Base records of a section ("threat-actor" or "malware-tools"). Skips catalogs that are not stored, because reading those would download them."""
    import knowledge_base as kb
    return [rec for category, spec in kb.galaxy.MISP_GALAXY_CATEGORIES.items()
            if spec["group"] == section and kb.galaxy._file_time(category) for rec in kb._records(category)]


def _read_threat_actors_kb(target_code: Optional[str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Read local Threat Actors KB separating campaign_targeting from actor_origin. Also returns linked malware."""
    try:
        import knowledge_base as kb
        actors = _stored_kb_records("threat-actor")
    except Exception as exc:
        return [], [], _coverage_entry("threat_actors_kb", "Threat Actors KB", "actors", "unavailable", note=str(exc))

    records: List[Dict[str, Any]] = []
    linked_malware_hints: List[Tuple[str, str, str, str]] = []  # (country_code, malware_uuid, actor_name, actor_id)
    total_local = len(actors)

    for rec in actors:
        actor_name = str(rec.get("name") or "").strip()
        if not actor_name:
            continue
        actor_id = rec["key"]
        item = rec["_item"]
        source_label = kb.SOURCES.get(rec["source"], "Threat Actors KB")
        victims = [v for field in kb.VICTIM_FIELDS for v in kb.galaxy._as_list(item["meta"].get(field))]
        sectors = [normalize_industry(s) for s in (rec.get("sectors") or []) if s]
        primary_ind = next((s for s in sectors if s != "Unspecified"), "Unspecified")
        raw_ind = ", ".join(str(s) for s in (rec.get("sectors") or [])[:3])
        references, _ = kb._references(item["refs"], [])
        first_url = references[0]["url"] if references else ""

        # 1. Campaign targeting: only victims that the source states. Activity geography is not targeting.
        targeted_codes = set()
        for val in victims:
            cc = normalize_country(val)
            if cc:
                targeted_codes.add(cc)

        for cc in sorted(targeted_codes):
            if target_code and cc != target_code:
                continue
            records.append(_make_record(
                record_id=f"kb-target:{cc}:{actor_id}",
                country_code=cc,
                geo_role="campaign_targeting",
                lane="actors",
                source_id="threat_actors_kb",
                source_label=source_label,
                entity_type="threat_actor",
                title=actor_name,
                summary=str(rec.get("description") or "")[:300],
                actor=actor_name,
                industry=primary_ind,
                raw_industry=raw_ind,
                url=first_url,
                verification="kb_documented",
                confidence="source_reported",
                provenance_note="Documented targeting/activity in local Threat Actors KB (cumulative, not time-windowed).",
                pivot={"tab": "ta", "query": actor_name, "id": actor_id},
                extra={"aliases": (rec.get("aliases") or [])[:6], "origins": rec.get("countries") or []},
            ))
            for rel in item["related"]:
                if rel["type"] in ("uses", "deploys", "related-to"):
                    linked_malware_hints.append((cc, str(rel["dest-uuid"]).lower(), actor_name, actor_id))

        # 2. Reported actor origin (EXPLICITLY SEPARATE from targeting)
        origin_codes = set()
        for val in (rec.get("countries") or []):
            cc = normalize_country(val)
            if cc:
                origin_codes.add(cc)

        for cc in sorted(origin_codes):
            if target_code and cc != target_code:
                continue
            records.append(_make_record(
                record_id=f"kb-origin:{cc}:{actor_id}",
                country_code=cc,
                geo_role="actor_origin",
                lane="actors",
                source_id="threat_actors_kb",
                source_label=source_label,
                entity_type="threat_actor_origin",
                title=actor_name,
                summary=str(rec.get("description") or "")[:300],
                actor=actor_name,
                industry=primary_ind,
                raw_industry=raw_ind,
                url=first_url,
                verification="source_reported_origin",
                confidence="suspected_origin",
                provenance_note="Reported/suspected actor origin in KB; does not imply current targeting of this country.",
                pivot={"tab": "ta", "query": actor_name, "id": actor_id},
                extra={"aliases": (rec.get("aliases") or [])[:6], "targets": victims[:6]},
            ))

    # 3. Join Malware & Tools KB via targeting actor relationships (zero invented attribution)
    malware_records: List[Dict[str, Any]] = []
    kb_malware: Dict[str, Dict[str, Any]] = {}
    if linked_malware_hints:
        try:
            for mrec in _stored_kb_records("malware-tools"):
                if mrec["_uuid"]:
                    kb_malware.setdefault(mrec["_uuid"], mrec)
        except Exception:
            logger.exception("Malware & Tools Knowledge Base could not be read")

    seen_mw = set()
    for cc, mw_uuid, actor_name, actor_id in linked_malware_hints:
        mrec = kb_malware.get(mw_uuid)
        if not mrec:  # the relation names something other than malware or a tool
            continue
        mw_name = mrec["name"]
        key = (cc, mw_name.lower(), actor_name.lower())
        if key in seen_mw:
            continue
        seen_mw.add(key)
        malware_records.append(_make_record(
            record_id=f"kb-mw:{cc}:{mw_name.lower()}:{actor_id}",
            country_code=cc,
            geo_role="malware_association",
            lane="research",
            source_id="malware_tools_kb",
            source_label=kb.SOURCES.get(mrec["source"], "Malware & Tools KB"),
            entity_type="malware_tool",
            title=mw_name,
            summary=str(mrec.get("description") or f"Linked to threat actor {actor_name} targeting {country_display(cc)}.")[:280],
            actor=actor_name,
            malware=mw_name,
            verification="kb_linked",
            confidence="indirect_actor_link",
            provenance_note=f"Associated via Threat Actor '{actor_name}' targeting {country_display(cc)} (indirect linkage).",
            pivot={"tab": "mwtools", "query": mw_name},
        ))

    status = "not_synced" if total_local == 0 else ("available" if records else "zero_in_window")
    cov = _coverage_entry(
        "threat_actors_kb", "Threat Actors KB", "actors", status,
        count=len(records), total_local=total_local,
        note="Cumulative local KB; campaign targeting and reported actor origin are kept separate.",
    )
    return records, malware_records, cov


def _read_cti_articles_local(target_code: Optional[str], days: int, cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read local CTI Articles using stored article_tags AND deterministic word-boundary title fallback when untagged."""
    try:
        import cti_db
        conn = cti_db.connect()
    except Exception as exc:
        return [], _coverage_entry("cti_articles", "CTI Articles", "research", "unavailable", note=str(exc))

    try:
        ir_mod.ensure_tables(conn)
        total_local = conn.execute("SELECT COUNT(*) FROM articles WHERE duplicate_of = 0").fetchone()[0]
        latest_row = conn.execute("SELECT MAX(COALESCE(NULLIF(published_at, ''), fetched_at)) FROM articles").fetchone()
        latest_ts = _iso_str(latest_row[0]) if latest_row and latest_row[0] else ""

        params: List[Any] = []
        where = "a.duplicate_of = 0 AND a.relevance != 'other'"
        if days > 0:
            where += " AND COALESCE(NULLIF(a.published_at, ''), a.fetched_at) >= datetime('now', ?)"
            params.append(f"-{int(days)} days")

        rows = conn.execute(
            f"""SELECT a.id, a.title, a.url, a.publisher, a.source_id, a.excerpt, a.published_at, a.fetched_at
                FROM articles a WHERE {where}
                ORDER BY COALESCE(NULLIF(a.published_at, ''), a.fetched_at) DESC
                LIMIT 2000""",
            params,
        ).fetchall()

        aid_list = [int(r["id"]) for r in rows]
        tags_by_article: Dict[int, List[Tuple[str, str]]] = defaultdict(list)
        if aid_list:
            placeholders = ",".join("?" for _ in aid_list)
            for tr in conn.execute(
                f"SELECT article_id, kind, value FROM article_tags WHERE article_id IN ({placeholders}) AND model != 'cti_extract'",  # approved claims have their own reader
                aid_list,
            ).fetchall():
                tags_by_article[int(tr["article_id"])].append((str(tr["kind"]), str(tr["value"])))

        records: List[Dict[str, Any]] = []
        role_map = {
            "country_target": ("campaign_targeting", "actors"),
            "country_origin": ("actor_origin", "actors"),
            "country_mention": ("country_mention", "research"),
            "country": ("country_mention", "research"),
        }

        for r in rows:
            aid = int(r["id"])
            title = str(r["title"] or "").strip()
            art_dict = dict(r)
            text_ok = article_text_allowed(art_dict)
            excerpt = str(r["excerpt"] or "")[:280] if text_ok else ""
            ts = _iso_str(r["published_at"] or r["fetched_at"])
            art_tags = tags_by_article.get(aid) or []
            industries = [v for k, v in art_tags if k == "industry"]
            primary_ind = normalize_industry(industries[0]) if industries else "Unspecified"

            matched_roles: List[Tuple[str, str, str, str]] = []  # (cc, geo_role, lane, confidence)
            for k, v in art_tags:
                if k in role_map:
                    cc = normalize_country(v)
                    if cc:
                        gr, ln = role_map[k]
                        matched_roles.append((cc, gr, ln, "ai_tagged"))

            # Deterministic word-boundary title fallback when article has no country tags (works cleanly without AI)
            if not matched_roles and target_code:
                if match_country_in_text(title, target_code):
                    matched_roles.append((target_code, "country_mention", "research", "title_match"))
            elif not matched_roles and not target_code:
                # For directory overview without AI tags, check common country names in titles cheaply
                for cc in COUNTRY_NAMES:
                    if match_country_in_text(title, cc):
                        matched_roles.append((cc, "country_mention", "research", "title_match"))

            for cc, gr, ln, conf in matched_roles:
                if target_code and cc != target_code:
                    continue
                records.append(_make_record(
                    record_id=f"cti:{aid}:{cc}:{gr}",
                    country_code=cc,
                    geo_role=gr,
                    lane=ln,
                    source_id="cti_articles",
                    source_label=str(r["publisher"] or "CTI Articles"),
                    entity_type="cti_article",
                    title=title,
                    summary=excerpt if text_ok else "Publisher text withheld; open original article link.",
                    industry=primary_ind,
                    raw_industry=", ".join(industries[:2]),
                    timestamp=ts,
                    url=str(r["url"] or ""),
                    verification="published_reporting",
                    confidence=conf,
                    provenance_note="Article count reflects published reporting, not confirmed attack volume.",
                    ai_withheld=not text_ok,
                    restricted=not text_ok,
                    pivot={"tab": "cti", "query": title[:80], "article_id": aid},
                ))
    except Exception as exc:
        return [], _coverage_entry("cti_articles", "CTI Articles", "research", "unavailable", note=str(exc))
    finally:
        conn.close()

    status = _freshness_status(len(records), total_local, latest_ts)
    cov = _coverage_entry(
        "cti_articles", "CTI Articles", "research", status,
        count=len(records), total_local=total_local, last_updated=latest_ts,
        note="Uses stored article_tags plus deterministic title matching when AI is unconfigured.",
    )
    return records, cov


def _read_aof_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read local AOF Intelligence snapshots (separating curated incidents from infrastructure hosts)."""
    try:
        import offensive_ai_intel as aof
        view = aof.current_view()
    except Exception as exc:
        return [], _coverage_entry("aof_intel", "AOF Intelligence", "infrastructure", "unavailable", note=str(exc))

    if not isinstance(view, dict):
        return [], _coverage_entry("aof_intel", "AOF Intelligence", "infrastructure", "not_synced")

    records: List[Dict[str, Any]] = []
    latest_ts = _iso_str(view.get("fetched_at") or view.get("updated_at") or "")
    infra_rows = (view.get("infrastructure") or {}).get("rows") or view.get("hosts") or []
    curated_rows = view.get("curated") or view.get("incidents") or []
    total_local = len(infra_rows) + len(curated_rows)

    for idx, row in enumerate(curated_rows):
        if not isinstance(row, dict):
            continue
        cc = normalize_country(row.get("country") or row.get("country_code"))
        if not cc and target_code:
            blob = f"{row.get('title') or ''} {row.get('summary') or ''} {row.get('description') or ''}"
            if match_country_in_text(blob, target_code):
                cc = target_code
        if not cc or (target_code and cc != target_code):
            continue
        ts = _iso_str(row.get("date") or row.get("published_at") or latest_ts)
        if cutoff is not None and ts and not _in_window(ts, cutoff):
            continue
        records.append(_make_record(
            record_id=f"aof-inc:{cc}:{row.get('id') or idx}",
            country_code=cc,
            geo_role="reported_incident",
            lane="victimology",
            source_id="aof_intel",
            source_label="AOF Intelligence",
            entity_type="aof_incident",
            title=str(row.get("title") or row.get("name") or "AI-Enabled Offensive Activity"),
            summary=str(row.get("summary") or row.get("description") or "")[:280],
            actor=str(row.get("actor") or ""),
            malware=str(row.get("framework") or row.get("tool") or ""),
            timestamp=ts,
            url=str(row.get("url") or ""),
            verification="curated_reference",
            confidence="contextual",
            provenance_note="Curated AI-offensive intelligence reference; contextual, not a maliciousness verdict.",
            pivot={"tab": "aof-intel", "query": str(row.get("title") or "")[:60]},
        ))

    for idx, row in enumerate(infra_rows):
        if not isinstance(row, dict):
            continue
        cc = normalize_country(row.get("country") or row.get("country_code"))
        if not cc or (target_code and cc != target_code):
            continue
        ts = _iso_str(row.get("last_seen") or row.get("observed_at") or latest_ts)
        if cutoff is not None and ts and not _in_window(ts, cutoff):
            continue
        ip = str(row.get("ip") or row.get("host") or "").strip()
        fw = str(row.get("framework") or row.get("product") or "Offensive AI host").strip()
        records.append(_make_record(
            record_id=f"aof-host:{cc}:{ip or idx}",
            country_code=cc,
            geo_role="infrastructure_location",
            lane="infrastructure",
            source_id="aof_intel",
            source_label="AOF Intelligence",
            entity_type="aof_host",
            title=f"{ip or 'Observed host'} ({fw})",
            summary=f"Geolocated in {country_display(cc)}" + (f" · ASN {row.get('asn')}" if row.get("asn") else ""),
            malware=fw,
            timestamp=ts,
            verification="observed_exposure",
            confidence="geolocation_only",
            provenance_note="Infrastructure geolocation only; does not establish victimology or attacker origin.",
            pivot={"tab": "aof-intel", "query": ip or fw},
            indicators=[ip] if ip else [],
        ))

    status = _freshness_status(len(records), total_local, latest_ts)
    cov = _coverage_entry(
        "aof_intel", "AOF Intelligence", "infrastructure", status,
        count=len(records), total_local=total_local, last_updated=latest_ts,
        note="Host geolocation is strictly separated from curated incidents.",
    )
    return records, cov


def _read_netapi_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read local NetAPI Nightwatch rows from reputation_feeds.db (infrastructure_location only)."""
    try:
        import netapi_service as net
        conn = net._db_connect()
    except Exception as exc:
        return [], _coverage_entry("netapi", "NetAPI Nightwatch", "infrastructure", "unavailable", note=str(exc))

    try:
        net.init_netapi_tables(conn)
        total_local = conn.execute("SELECT COUNT(*) FROM netapi_ips").fetchone()[0]
        sync_row = conn.execute("SELECT MAX(synced_at) FROM netapi_ips").fetchone()
        latest_ts = _iso_str(sync_row[0]) if sync_row and sync_row[0] else ""

        records: List[Dict[str, Any]] = []
        if total_local > 0:
            if target_code:
                sql = """SELECT ip, is_active, first_seen, last_seen, category, top_threat, country, asn, as_name, sensors, synced_at
                         FROM netapi_ips WHERE UPPER(country) = ?
                         ORDER BY is_active DESC, sensors DESC, last_seen DESC LIMIT 200"""
                rows = conn.execute(sql, (target_code,)).fetchall()
            else:
                sql = """SELECT UPPER(country) AS country, COUNT(*) AS cnt, MAX(last_seen) AS latest
                         FROM netapi_ips WHERE country != '' GROUP BY UPPER(country)"""
                rows = conn.execute(sql).fetchall()

            if target_code:
                for r in rows:
                    ts = _iso_str(r["last_seen"] or r["synced_at"] or latest_ts)
                    if cutoff is not None and ts and not _in_window(ts, cutoff):
                        continue
                    ip = str(r["ip"] or "").strip()
                    threat = str(r["top_threat"] or r["category"] or "Honeypot activity").strip()
                    as_name = str(r["as_name"] or "").strip()
                    records.append(_make_record(
                        record_id=f"netapi:{target_code}:{ip}",
                        country_code=target_code,
                        geo_role="infrastructure_location",
                        lane="infrastructure",
                        source_id="netapi",
                        source_label="NetAPI Nightwatch (CC BY 4.0)",
                        entity_type="honeypot_source_ip",
                        title=f"{ip} — {threat}",
                        summary=f"Observed by {int(r['sensors'] or 0)} sensors" + (f" · AS{r['asn']} {as_name}" if r["asn"] else ""),
                        malware=threat,
                        timestamp=ts,
                        verification="honeypot_telemetry",
                        confidence="geolocation_only",
                        provenance_note="Attacking source IP geolocated to this country (CC BY 4.0); does NOT indicate local victimology or state attribution.",
                        pivot={"tab": "ioc-search", "indicator": ip, "prefill_only": True},
                        indicators=[ip] if ip else [],
                        extra={"asn": r["asn"], "as_name": as_name, "sensors": r["sensors"], "is_active": bool(r["is_active"])},
                    ))
            else:
                for r in rows:
                    cc = normalize_country(r["country"])
                    if not cc:
                        continue
                    ts = _iso_str(r["latest"] or latest_ts)
                    if cutoff is not None and ts and not _in_window(ts, cutoff):
                        continue
                    # Summary marker rows for country directory counts
                    records.append(_make_record(
                        record_id=f"netapi-agg:{cc}",
                        country_code=cc,
                        geo_role="infrastructure_location",
                        lane="infrastructure",
                        source_id="netapi",
                        source_label="NetAPI Nightwatch (CC BY 4.0)",
                        entity_type="honeypot_country_summary",
                        title=f"{int(r['cnt'])} observed source IPs",
                        timestamp=ts,
                        extra={"aggregate_count": int(r["cnt"])},
                    ))
    except Exception as exc:
        return [], _coverage_entry("netapi", "NetAPI Nightwatch", "infrastructure", "unavailable", note=str(exc))
    finally:
        conn.close()

    matched_count = sum(int((r.get("extra") or {}).get("aggregate_count") or 1) for r in records)
    status = _freshness_status(matched_count, total_local, latest_ts)
    cov = _coverage_entry(
        "netapi", "NetAPI Nightwatch", "infrastructure", status,
        count=matched_count, total_local=total_local, last_updated=latest_ts,
        note="CC BY 4.0; attacking honeypot IPs geolocated to country — not victimology.",
    )
    return records, cov


def _read_exposed_agents_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read local Exposed AI Agents state (infrastructure_location only, zero network calls)."""
    try:
        import offensive_agency as oa
        state = oa.read_state()
    except Exception as exc:
        return [], _coverage_entry("exposed_agents", "Exposed AI Agents", "infrastructure", "unavailable", note=str(exc))

    if not isinstance(state, dict) or not state:
        return [], _coverage_entry("exposed_agents", "Exposed AI Agents", "infrastructure", "not_synced")

    latest_ts = _iso_str(state.get("updated_at") or state.get("fetched_at") or "")
    hosts = state.get("hosts") or state.get("items") or []
    countries_map = state.get("countries") or {}
    total_local = len(hosts) if isinstance(hosts, list) and hosts else len(countries_map)
    records: List[Dict[str, Any]] = []

    if isinstance(hosts, list) and hosts:
        for idx, h in enumerate(hosts):
            if not isinstance(h, dict):
                continue
            cc = normalize_country(h.get("country") or h.get("country_code"))
            if not cc or (target_code and cc != target_code):
                continue
            ts = _iso_str(h.get("last_seen") or h.get("observed_at") or latest_ts)
            if cutoff is not None and ts and not _in_window(ts, cutoff):
                continue
            ip = str(h.get("ip") or h.get("host") or "").strip()
            agent = str(h.get("agent") or h.get("product") or "Exposed AI console").strip()
            records.append(_make_record(
                record_id=f"oa:{cc}:{ip or idx}",
                country_code=cc,
                geo_role="infrastructure_location",
                lane="infrastructure",
                source_id="exposed_agents",
                source_label="Exposed AI Agents",
                entity_type="exposed_ai_agent",
                title=f"{ip or 'Observed console'} ({agent})",
                summary=f"Exposed AI agent console geolocated in {country_display(cc)}.",
                malware=agent,
                timestamp=ts,
                verification="observed_exposure",
                confidence="geolocation_only",
                provenance_note="Exposed console geolocation only; does not establish malicious intent or targeting.",
                pivot={"tab": "aof-intel", "query": ip or agent},
                indicators=[ip] if ip else [],
            ))
    elif isinstance(countries_map, dict):
        for raw_c, cnt in countries_map.items():
            cc = normalize_country(raw_c)
            if not cc or (target_code and cc != target_code) or not int(cnt or 0):
                continue
            records.append(_make_record(
                record_id=f"oa-cc:{cc}",
                country_code=cc,
                geo_role="infrastructure_location",
                lane="infrastructure",
                source_id="exposed_agents",
                source_label="Exposed AI Agents",
                entity_type="exposed_ai_summary",
                title=f"{int(cnt)} exposed AI agent console(s) in {country_display(cc)}",
                summary="Aggregate country count from local Exposed AI Agents snapshot.",
                timestamp=latest_ts,
                verification="observed_exposure",
                confidence="geolocation_only",
                provenance_note="Exposed console geolocation only; does not establish targeting or compromise.",
                pivot={"tab": "aof-intel", "query": cc},
                extra={"aggregate_count": int(cnt)},
            ))

    matched_count = sum(int((r.get("extra") or {}).get("aggregate_count") or 1) for r in records)
    status = _freshness_status(matched_count, total_local, latest_ts)
    cov = _coverage_entry(
        "exposed_agents", "Exposed AI Agents", "infrastructure", status,
        count=matched_count, total_local=total_local, last_updated=latest_ts,
        note="Geolocated exposed consoles only; not victimology or attacker attribution.",
    )
    return records, cov


def _read_x_monitor_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read stored X Monitoring posts from local x_monitor.db (strict word-boundary match, zero remote images)."""
    try:
        import x_monitor as xm
        xm.init_db()
        conn = xm.connect()
    except Exception as exc:
        return [], _coverage_entry("x_monitor", "X Monitoring", "research", "unavailable", note=str(exc))

    try:
        total_local = conn.execute("SELECT COUNT(*) FROM x_posts").fetchone()[0]
        latest_row = conn.execute("SELECT MAX(COALESCE(NULLIF(published_at, ''), collected_at)) FROM x_posts").fetchone()
        latest_ts = _iso_str(latest_row[0]) if latest_row and latest_row[0] else ""

        records: List[Dict[str, Any]] = []
        if total_local > 0 and target_code:
            rows = conn.execute(
                """SELECT id, author_username, text, published_at, collected_at, post_url, categories
                   FROM x_posts ORDER BY COALESCE(NULLIF(published_at, ''), collected_at) DESC LIMIT 500"""
            ).fetchall()
            for r in rows:
                text = str(r["text"] or "")
                if not match_country_in_text(text, target_code):
                    continue
                ts = _iso_str(r["published_at"] or r["collected_at"])
                if cutoff is not None and ts and not _in_window(ts, cutoff):
                    continue
                handle = str(r["author_username"] or "").lstrip("@")
                records.append(_make_record(
                    record_id=f"xmon:{r['id']}:{target_code}",
                    country_code=target_code,
                    geo_role="country_mention",
                    lane="research",
                    source_id="x_monitor",
                    source_label=f"X Monitoring (@{handle})" if handle else "X Monitoring",
                    entity_type="x_post",
                    title=text[:140] + ("…" if len(text) > 140 else ""),
                    summary=text[:300],
                    timestamp=ts,
                    url=str(r["post_url"] or ""),
                    verification="social_report",
                    confidence="unverified_social",
                    provenance_note="Unverified social post mention from local X Monitoring archive; zero remote media loaded.",
                    pivot={"tab": "x-monitor", "query": handle or text[:40]},
                ))
    except Exception as exc:
        return [], _coverage_entry("x_monitor", "X Monitoring", "research", "unavailable", note=str(exc))
    finally:
        conn.close()

    status = _freshness_status(len(records), total_local, latest_ts)
    cov = _coverage_entry(
        "x_monitor", "X Monitoring", "research", status,
        count=len(records), total_local=total_local, last_updated=latest_ts,
        note="Stored social posts only; unverified mentions.",
    )
    return records, cov


def _read_tweetfeed_local(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Read locally cached TweetFeed campaigns/items (from in-memory cache or daily_briefing snapshot). Zero network calls."""
    campaigns: List[Dict[str, Any]] = []
    latest_ts = ""
    try:
        import tweetfeed_service as tf
        for _k, entry in list(getattr(tf, "_CACHE", {}).items()):
            if isinstance(entry, tuple) and len(entry) == 2 and isinstance(entry[1], dict):
                data = entry[1]
                campaigns.extend(data.get("campaigns") or [])
                if entry[0]:
                    latest_ts = max(latest_ts, _iso_str(entry[0]))
    except Exception:
        pass

    if not campaigns:
        try:
            import daily_briefing as db_mod
            snap = db_mod._load_latest() if hasattr(db_mod, "_load_latest") else None
            if isinstance(snap, dict):
                tf_lane = (snap.get("lanes") or {}).get("tweetfeed") or {}
                campaigns.extend(tf_lane.get("campaigns") or [])
                latest_ts = str(snap.get("collected_at") or snap.get("day") or "")
        except Exception:
            pass

    records: List[Dict[str, Any]] = []
    total_local = len(campaigns)
    for idx, c in enumerate(campaigns):
        if not isinstance(c, dict):
            continue
        cc = normalize_country(c.get("targeted_country") or c.get("country"))
        if not cc and target_code:
            blob = f"{c.get('title') or ''} {c.get('summary') or ''} {' '.join(c.get('tags') or [])}"
            if match_country_in_text(blob, target_code):
                cc = target_code
        if not cc or (target_code and cc != target_code):
            continue
        ts = _iso_str(c.get("date") or c.get("last_seen") or latest_ts)
        if cutoff is not None and ts and not _in_window(ts, cutoff):
            continue
        raw_sec = str(c.get("targeted_sector") or "").strip()
        records.append(_make_record(
            record_id=f"tf:{cc}:{c.get('id') or idx}",
            country_code=cc,
            geo_role="campaign_targeting",
            lane="actors",
            source_id="tweetfeed",
            source_label="TweetFeed",
            entity_type="tweetfeed_campaign",
            title=str(c.get("title") or c.get("malware") or "TweetFeed Campaign Lead"),
            summary=str(c.get("summary") or "")[:280],
            actor=str(c.get("actor") or ""),
            malware=str(c.get("malware") or ""),
            industry=normalize_industry(raw_sec),
            raw_industry=raw_sec,
            timestamp=ts,
            url=str(c.get("url") or ""),
            verification="researcher_lead",
            confidence="unverified_lead",
            provenance_note="TweetFeed researcher-posted lead; AI-withheld by source governance.",
            ai_withheld=True,
            restricted=True,
            pivot={"tab": "todays-intel", "query": str(c.get("title") or "")[:60]},
            indicators=[str(i) for i in (c.get("iocs") or [])[:5] if i],
        ))

    status = _freshness_status(len(records), total_local, latest_ts)
    cov = _coverage_entry(
        "tweetfeed", "TweetFeed", "actors", status,
        count=len(records), total_local=total_local, last_updated=latest_ts,
        note="Cached researcher leads; AI-withheld.",
        restricted=bool(records),
    )
    return records, cov


def _read_authorized_cases(
    target_code: str,
    cutoff: Optional[datetime],
    *,
    actor: str,
    is_admin: bool,
    include_cases: bool,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Opt-in only: read explicitly authorized Case Manager cases matching the country. Never exposes other users' private cases."""
    if not include_cases:
        return [], _coverage_entry(
            "case_manager", "Case Manager (Opt-In)", "victimology", "not_configured",
            count=0, total_local=0,
            note="Opt-in only. Enable 'Include authorized cases' to overlay your authorized investigations.",
        )
    try:
        import ti_cases
        res = ti_cases.list_cases(limit=200, actor=actor, is_admin=is_admin)
        cases = res.get("items") if isinstance(res, dict) else list(res or [])
    except Exception as exc:
        return [], _coverage_entry("case_manager", "Case Manager (Opt-In)", "victimology", "unavailable", note=str(exc))

    records: List[Dict[str, Any]] = []
    for c in cases:
        if not isinstance(c, dict):
            continue
        cname = c.get("name") or c.get("title") or "Untitled Case"
        cid = c.get("case_id") or c.get("id")
        blob = f"{cname} {c.get('description') or ''} {' '.join(c.get('tags') or [])}"
        if not match_country_in_text(blob, target_code):
            continue
        ts = _iso_str(c.get("updated_at") or c.get("created_at"))
        if cutoff is not None and ts and not _in_window(ts, cutoff):
            continue
        vis = str(c.get("visibility") or "shared")
        records.append(_make_record(
            record_id=f"case:{cid}:{target_code}",
            country_code=target_code,
            geo_role="reported_incident",
            lane="victimology",
            source_id="case_manager",
            source_label=f"Case Manager ({vis})",
            entity_type="authorized_case",
            title=f"[{cid}] {cname}",
            summary=str(c.get("description") or "")[:240],
            timestamp=ts,
            verification="internal_case",
            confidence="analyst_case",
            provenance_note="Authorized internal MANTIS case (scoped to current user permissions).",
            pivot={"tab": "ti-cases", "case_id": cid},
            extra={"visibility": vis, "status": c.get("status"), "severity": c.get("severity")},
        ))

    status = "available" if records else ("zero_in_window" if cases else "not_synced")
    cov = _coverage_entry(
        "case_manager", "Case Manager (Opt-In)", "victimology", status,
        count=len(records), total_local=len(cases),
        note="Strictly scoped to cases you are authorized to view.",
    )
    return records, cov


# ---------------------------------------------------------------------------
# Deduplication & Summaries
# ---------------------------------------------------------------------------

def _read_approved_cti_intel(target_code: Optional[str], cutoff: Optional[datetime]) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Approved structured CTI claims (CTE-3) as targeting, reported origin or mention.

    Only a claim that the article states or attributes counts as targeting or origin. An inferred or uncertain one is a mention,
    and a contradicted one is left out. No claim becomes a victim or an incident here."""
    source, label = "cti_structured", "Approved CTI Extractions"
    try:
        import cti_intel_extract as cte_mod
        data = cte_mod.query_approved_intel(country_code=target_code or "", since=cutoff, limit=5000)
        industries: Dict[int, str] = {}
        for row in cte_mod.query_approved_intel(entity_type="industry", since=cutoff, limit=5000)["entities"]:
            if row["role"] == "targeted" and row["claim_type"] in cte_mod.ASSERTED_CLAIMS:
                industries.setdefault(row["story_id"], row["normalized_name"])
    except Exception:
        logger.exception("Approved CTI intelligence could not be read")
        return [], _coverage_entry(source, label, "actors", "unavailable", note="Approved CTI intelligence could not be read. The server log has the details.")

    roles = {"targets_country": ("campaign_targeting", "actors"), "actor_origin_country": ("actor_origin", "actors"),
             "targeted": ("campaign_targeting", "actors"), "origin": ("actor_origin", "actors")}
    mention = ("country_mention", "research")
    groups: Dict[Tuple[int, str, str], List[Dict[str, Any]]] = defaultdict(list)  # (story, country, geo role) -> claims
    for row in data["relationships"]:
        if row["relation_type"] in ("targets_country", "actor_origin_country") and row["claim_type"] != "contradicted":
            asserted = row["claim_type"] in cte_mod.ASSERTED_CLAIMS
            groups[(row["story_id"], row["object_name"], (roles[row["relation_type"]] if asserted else mention)[0])].append(row)
    for row in data["entities"]:
        if row["entity_type"] == "country" and row["claim_type"] != "contradicted":
            asserted = row["claim_type"] in cte_mod.ASSERTED_CLAIMS
            key = (row["story_id"], row["normalized_name"], (roles.get(row["role"], mention) if asserted else mention)[0])
            if key not in groups:  # a relationship says the same and names the actor
                groups[key].append(row)

    records: List[Dict[str, Any]] = []
    placed = {(story, cc) for story, cc, role in groups if role != "country_mention"}
    for (story, cc, geo_role), claims in groups.items():
        if target_code and cc != target_code or geo_role == "country_mention" and (story, cc) in placed:
            continue
        actors = [c for c in claims if c.get("subject_type") == "threat_actor"]
        others = [c for c in claims if c.get("subject_type") in ("malware", "tool", "campaign")]
        # One article with an actor and its malware reports one targeting, not two.
        for claim in claims[:1] if geo_role == "country_mention" else actors or claims[:1]:
            subject = claim.get("subject_name") or ""
            related = sorted({c["subject_name"] for c in others if c is not claim})
            malware = next((c["subject_name"] for c in others if c["subject_type"] in ("malware", "tool")), "")
            activity = claim.get("activity_date") or ""
            title = f"{subject} ({claim['relation_type'].replace('_', ' ')})" if subject and geo_role != "country_mention" else str(claim["article_title"])
            note = f"Analyst-approved from CTI article #{claim['article_id']} ({claim['claim_type'].replace('_', ' ')}). Reporting, not a confirmed incident."
            note += f" Reported activity: {activity}." if activity else " The time of the activity is not reported; the date is the publication date."
            if not claim["source_available"]:
                note += " The source article is no longer stored, so its evidence cannot be checked here."
            if related:
                note += f" Also named: {', '.join(related[:4])}."
            if claim["stories"] > 1:
                note += f" {claim['stories']} separate stories report this claim."
            records.append(_make_record(
                record_id=f"cte:{claim['claim_key'][:16]}:{story}:{cc}", country_code=cc, geo_role=geo_role, lane=("research" if geo_role == "country_mention" else "actors"),
                source_id=source, source_label=f"Approved CTI ({claim.get('publisher') or 'CTI Articles'})",
                entity_type="approved_cti_mention" if geo_role == "country_mention" else "approved_cti_relationship",
                title=title, summary=str(claim.get("evidence_excerpt") or "")[:260], actor=subject if claim.get("subject_type") == "threat_actor" else "", malware=malware,
                industry=industries.get(story, "Unspecified"), timestamp=_iso_str(claim["published_at"]), url=str(claim.get("article_url") or ""),
                verification="analyst_approved", confidence=str(claim["claim_type"]), provenance_note=note, ai_withheld=claim["eligibility"] != "full_text",
                pivot={"tab": "cti", "query": str(claim["article_title"])[:80], "article_id": claim["article_id"]},
                extra={"story_id": story, "activity_date": activity, "stories": claim["stories"], "disputed": claim["disputed"], "source_available": claim["source_available"]},
            ))

    undated = data["totals"]["undated"]
    total = data["totals"]["entities"] + data["totals"]["relationships"] + undated
    cov = _coverage_entry(source, label, "actors", "available" if records else "zero_in_window" if total else "not_synced", count=len(records), total_local=total,
                          last_updated=max((r["timestamp"] for r in records), default=""),
                          note="Analyst-approved claims only. The period uses the publication date of the article."
                          + (f" {undated} approved records without a publication date are not in this period." if undated else ""))
    return records, cov


def _without_covered(article_rows: List[Dict[str, Any]], approved: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Article records that an approved claim about the same story, country and role already says. A mention adds nothing to an approved role."""
    said = {(r["extra"].get("story_id"), r["country_code"], r["geo_role"]) for r in approved}
    known = {(story, cc) for story, cc, _ in said}
    return [r for r in article_rows if (r["pivot"].get("article_id"), r["country_code"], r["geo_role"]) not in said
            and not (r["geo_role"] == "country_mention" and (r["pivot"].get("article_id"), r["country_code"]) in known)]


def _deduplicate_incidents(records: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """Deduplicate overlapping ransomware & breach reports for the same org within 14 days,
    preserving separate incidents when both records name explicit, distinct threat actors."""
    out: List[Dict[str, Any]] = []
    by_org: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
    merged_count = 0

    for rec in records:
        if rec["entity_type"] not in ("ransomware_claim", "breach_report"):
            out.append(rec)
            continue
        okey = _org_key(rec.get("organization") or rec.get("title"))
        if not okey:
            out.append(rec)
            continue
        rec_dt = _parse_ts(rec.get("timestamp"))
        rec_actor = re.sub(r"[^a-z0-9]+", "", str(rec.get("actor") or "").lower())
        matched_target = None
        distinct_actor_collision = False
        for existing in by_org[(rec["country_code"], okey)]:
            ex_dt = _parse_ts(existing.get("timestamp"))
            within_window = (not rec_dt or not ex_dt) or (abs((rec_dt - ex_dt).days) <= 14)
            if not within_window:
                continue
            ex_actor = re.sub(r"[^a-z0-9]+", "", str(existing.get("actor") or "").lower())
            # Do not merge unrelated incidents when both carry explicit, distinct actors
            if rec_actor and ex_actor and rec_actor != ex_actor:
                distinct_actor_collision = True
                continue
            matched_target = existing
            break
        if matched_target is not None:
            merged_count += 1
            for src in rec["sources"]:
                if src not in matched_target["sources"]:
                    matched_target["sources"].append(src)
            matched_target["source_references"].extend(rec["source_references"])
            if rec.get("actor") and not matched_target.get("actor"):
                matched_target["actor"] = rec["actor"]
            if rec.get("industry") != "Unspecified" and matched_target.get("industry") == "Unspecified":
                matched_target["industry"] = rec["industry"]
            if rec.get("verification") == "confirmed":
                matched_target["verification"] = "confirmed"
                matched_target["confidence"] = "confirmed"
            if rec.get("ai_withheld"):
                matched_target["ai_withheld"] = True
                matched_target["restricted"] = True
            matched_target["provenance_note"] = (
                f"Corroborated across {len(matched_target['sources'])} sources "
                f"({', '.join(matched_target['sources'])}); counted once."
            )
        else:
            if distinct_actor_collision:
                rec["provenance_note"] = (
                    (rec.get("provenance_note") or "")
                    + " Kept separate from another report for the same organization within 14 days due to distinct attributed actor."
                ).strip()
            by_org[(rec["country_code"], okey)].append(rec)
            out.append(rec)
    return out, merged_count


def _paginate_list(items: List[Dict[str, Any]], page: int, page_size: int) -> Dict[str, Any]:
    total = len(items)
    p = max(1, int(page or 1))
    ps = max(1, min(int(page_size or 25), 100))
    start = (p - 1) * ps
    return {
        "items": items[start:start + ps],
        "total": total,
        "page": p,
        "page_size": ps,
        "total_pages": max(1, (total + ps - 1) // ps),
    }


def _activity_timeline(records: List[Dict[str, Any]], days: int, lanes: Tuple[str, ...] = ("victimology", "research")) -> List[Dict[str, Any]]:
    """Lightweight activity buckets (YYYY-MM or YYYY-MM-DD) for timed records in specified lanes."""
    buckets: Counter = Counter()
    use_day = 0 < days <= 31
    for r in records:
        if r["lane"] not in lanes:
            continue
        ts = r.get("timestamp") or ""
        if len(ts) >= 10:
            key = ts[:10] if use_day else ts[:7]
            buckets[key] += 1
    return [{"period": k, "count": buckets[k]} for k in sorted(buckets)]


# ---------------------------------------------------------------------------
# Public API Functions
# ---------------------------------------------------------------------------

def list_countries(days: int = 30) -> Dict[str, Any]:
    """Build country directory across all local MANTIS sources with separate role counts."""
    days_int = max(0, min(int(days or 0), 3650))
    cutoff = (_now_utc() - timedelta(days=days_int)) if days_int > 0 else None

    rw_rows, rw_cov = _read_ransomware_local(None, cutoff)
    br_rows, br_cov = _read_breaches_local(None, cutoff)
    kb_rows, mw_rows, kb_cov = _read_threat_actors_kb(None)
    cti_rows, cti_cov = _read_cti_articles_local(None, days_int, cutoff)
    aof_rows, aof_cov = _read_aof_local(None, cutoff)
    net_rows, net_cov = _read_netapi_local(None, cutoff)
    oa_rows, oa_cov = _read_exposed_agents_local(None, cutoff)
    tf_rows, tf_cov = _read_tweetfeed_local(None, cutoff)
    cte_rows, cte_cov = _read_approved_cti_intel(None, cutoff)
    cti_rows = _without_covered(cti_rows, cte_rows)
    cti_cov["count"] = len(cti_rows)

    aof_incidents = [row for row in aof_rows if row["lane"] == "victimology"]
    aof_infrastructure = [row for row in aof_rows if row["lane"] == "infrastructure"]
    victim_merged, _ = _deduplicate_incidents(rw_rows + br_rows + aof_incidents)

    stats: Dict[str, Dict[str, Any]] = {}

    def _slot(cc: str) -> Dict[str, Any]:
        if cc not in stats:
            stats[cc] = {
                "code": cc,
                "name": country_display(cc),
                "region": country_region(cc),
                "victimology_count": 0,
                "targeting_count": 0,
                "origin_count": 0,
                "research_count": 0,
                "infrastructure_count": 0,
                "sources": set(),
                "latest": "",
            }
        return stats[cc]

    def _ingest(rows: Iterable[Dict[str, Any]], bucket_field: Optional[str] = None) -> None:
        for r in rows:
            cc = r["country_code"]
            s = _slot(cc)
            agg = int((r.get("extra") or {}).get("aggregate_count") or 1)
            if bucket_field:
                s[bucket_field] += agg
            elif r["geo_role"] == "actor_origin":
                s["origin_count"] += agg
            elif r["geo_role"] == "campaign_targeting":
                s["targeting_count"] += agg
            elif r["lane"] == "victimology":
                s["victimology_count"] += agg
            elif r["lane"] == "infrastructure":
                s["infrastructure_count"] += agg
            else:
                s["research_count"] += agg
            s["sources"].add(r["source_id"])
            ts = r.get("timestamp") or ""
            if ts and ts > s["latest"]:
                s["latest"] = ts

    _ingest(victim_merged, "victimology_count")
    _ingest(kb_rows)
    _ingest(mw_rows, "research_count")
    _ingest(cti_rows)
    _ingest(cte_rows)
    _ingest(aof_infrastructure, "infrastructure_count")
    _ingest(net_rows, "infrastructure_count")
    _ingest(oa_rows, "infrastructure_count")
    _ingest(tf_rows, "targeting_count")

    countries_out = []
    for s in stats.values():
        s["sources"] = sorted(s["sources"])
        s["source_count"] = len(s["sources"])
        countries_out.append(s)

    countries_out.sort(key=lambda row: row["name"].casefold())

    coverage = [rw_cov, br_cov, kb_cov, cti_cov, cte_cov, aof_cov, net_cov, oa_cov, tf_cov]
    return {
        "days": days_int,
        "generated_at": _now_iso(),
        "countries": countries_out,
        "all_countries": [{"code": c, "name": n, "region": country_region(c)}
                          for c, n in sorted(COUNTRY_NAMES.items(), key=lambda item: item[1].casefold())],
        "coverage": coverage,
        "caveat": "Counts reflect local records. Country reports can also include country-specific X mentions and explicitly included case evidence.",
    }


def country_landscape(
    code: str,
    *,
    days: int = 30,
    sources: Optional[List[str]] = None,
    roles: Optional[List[str]] = None,
    industry: str = "",
    query: str = "",
    include_cases: bool = False,
    actor: str = "",
    is_admin: bool = False,
    page: int = 1,
    page_size: int = 25,
) -> Dict[str, Any]:
    """Assemble role-separated local Country Threat Landscape for a canonical ISO-2 country."""
    cc = normalize_country(code)
    if not cc:
        raise ValueError(f"Unsupported or ambiguous country identifier: {code!r}")

    days_int = max(0, min(int(days or 0), 3650))
    cutoff = (_now_utc() - timedelta(days=days_int)) if days_int > 0 else None

    rw_rows, rw_cov = _read_ransomware_local(cc, cutoff)
    br_rows, br_cov = _read_breaches_local(cc, cutoff)
    kb_rows, mw_rows, kb_cov = _read_threat_actors_kb(cc)
    cti_rows, cti_cov = _read_cti_articles_local(cc, days_int, cutoff)
    aof_rows, aof_cov = _read_aof_local(cc, cutoff)
    net_rows, net_cov = _read_netapi_local(cc, cutoff)
    oa_rows, oa_cov = _read_exposed_agents_local(cc, cutoff)
    xm_rows, xm_cov = _read_x_monitor_local(cc, cutoff)
    tf_rows, tf_cov = _read_tweetfeed_local(cc, cutoff)
    cte_rows, cte_cov = _read_approved_cti_intel(cc, cutoff)
    cti_rows = _without_covered(cti_rows, cte_rows)
    cti_cov["count"] = len(cti_rows)
    case_rows, case_cov = _read_authorized_cases(cc, cutoff, actor=actor, is_admin=is_admin, include_cases=include_cases)

    # Deduplicate overlapping victimology incidents across Ransomware & Breach Monitoring
    aof_incidents = [r for r in aof_rows if r["lane"] == "victimology"]
    aof_infra = [r for r in aof_rows if r["lane"] == "infrastructure"]
    victimology_raw, dedup_merged = _deduplicate_incidents(rw_rows + br_rows + aof_incidents + case_rows)

    all_records = victimology_raw + kb_rows + mw_rows + cti_rows + cte_rows + aof_infra + net_rows + oa_rows + xm_rows + tf_rows

    # Apply analyst filters
    src_filter = {s.strip().lower() for s in (sources or []) if s and s.strip()}
    role_filter = {r.strip().lower() for r in (roles or []) if r and r.strip()}
    ind_filter = normalize_industry(industry) if industry and industry.strip() else ""
    q = (query or "").strip().lower()

    def _matches(rec: Dict[str, Any]) -> bool:
        if src_filter and rec["source_id"].lower() not in src_filter:
            return False
        if role_filter and rec["geo_role"].lower() not in role_filter:
            return False
        if ind_filter and rec["industry"] != ind_filter:
            return False
        if q:
            hay = " ".join([
                rec.get("title") or "",
                rec.get("summary") or "",
                rec.get("organization") or "",
                rec.get("actor") or "",
                rec.get("malware") or "",
                rec.get("industry") or "",
                rec.get("source") or "",
            ]).lower()
            if q not in hay:
                return False
        return True

    filtered = [r for r in all_records if _matches(r)]

    # Split into four strictly separated lanes (and split Targeting vs Origin inside Lane 2)
    lane_victimology = sorted(
        [r for r in filtered if r["lane"] == "victimology"],
        key=lambda r: (r.get("timestamp") or "", r.get("title") or ""),
        reverse=True,
    )
    lane_targeting = sorted(
        [r for r in filtered if r["lane"] == "actors" and r["geo_role"] != "actor_origin"],
        key=lambda r: (r.get("timestamp") or "", r.get("title") or ""),
        reverse=True,
    )
    lane_actor_origin = sorted(
        [r for r in filtered if r["geo_role"] == "actor_origin"],
        key=lambda r: (r.get("timestamp") or "", r.get("title") or ""),
        reverse=True,
    )
    lane_research = sorted(
        [r for r in filtered if r["lane"] == "research"],
        key=lambda r: (r.get("timestamp") or "", r.get("title") or ""),
        reverse=True,
    )
    lane_infra = sorted(
        [r for r in filtered if r["lane"] == "infrastructure"],
        key=lambda r: (r.get("timestamp") or "", r.get("title") or ""),
        reverse=True,
    )

    # Lightweight traceable summaries
    industry_counts = Counter(
        r["industry"] for r in (lane_victimology + lane_targeting + lane_research) if r.get("industry") and r["industry"] != "Unspecified"
    )
    victim_industry_counts = Counter(
        r["industry"] for r in lane_victimology if r.get("industry") and r["industry"] != "Unspecified"
    )
    unspecified_count = sum(1 for r in lane_victimology if r.get("industry") == "Unspecified")
    actor_counts = Counter(r["actor"] for r in (lane_victimology + lane_targeting) if r.get("actor"))
    malware_counts = Counter(r["malware"] for r in (lane_research + lane_targeting) if r.get("malware"))
    source_counts = Counter(r["source"] for r in filtered)

    coverage = [rw_cov, br_cov, kb_cov, cti_cov, cte_cov, aof_cov, net_cov, oa_cov, xm_cov, tf_cov, case_cov]
    active_sources = sum(1 for c in coverage if c["status"] in ("available", "stale") and c["count"] > 0)

    # Verifiable, role-separated overview metrics (ZERO arbitrary risk scores)
    overview = {
        "victimology_incidents": len(lane_victimology),
        "ransomware_claims": sum(1 for r in lane_victimology if r["entity_type"] == "ransomware_claim"),
        "breach_reports": sum(1 for r in lane_victimology if r["entity_type"] == "breach_report"),
        "affected_organizations": len({_org_key(r["organization"]) for r in lane_victimology if r.get("organization")}),
        "targeting_actors": len({r["actor"].lower() for r in lane_targeting if r.get("actor")}),
        "targeting_records": len(lane_targeting),
        "origin_actors": len({r["actor"].lower() for r in lane_actor_origin if r.get("actor")}),
        "origin_records": len(lane_actor_origin),
        "research_and_malware": len(lane_research),
        "malware_families": len({r["malware"].lower() for r in lane_research if r.get("malware")}),
        "infrastructure_observations": sum(int((r.get("extra") or {}).get("aggregate_count") or 1) for r in lane_infra),
        "active_sources": active_sources,
        "total_sources": len(coverage),
        "deduplicated_overlaps": dedup_merged,
    }

    return {
        "country_code": cc,
        "country_name": country_display(cc),
        "region": country_region(cc),
        "days": days_int,
        "generated_at": _now_iso(),
        "include_cases": bool(include_cases),
        "caveat": (
            "This workspace aggregates intelligence already stored in MANTIS's local sources. "
            "It reflects available reporting and monitored feeds, not comprehensive national cyber threat telemetry."
        ),
        "overview": overview,
        "coverage": coverage,
        "lanes": {
            "victimology": _paginate_list(lane_victimology, page, page_size),
            "actors_targeting": _paginate_list(lane_targeting, page, page_size),
            "actors_origin": _paginate_list(lane_actor_origin, page, page_size),
            "research_malware": _paginate_list(lane_research, page, page_size),
            "infrastructure": {
                **_paginate_list(lane_infra, page, page_size),
                "caveat": (
                    "Infrastructure geography reflects IP addresses, honeypot sources, or exposed consoles "
                    "geolocated to this country. It does NOT establish local victimology, campaign targeting, "
                    "or attacker attribution."
                ),
            },
        },
        "summaries": {
            "industries": [{"name": k, "count": v} for k, v in industry_counts.most_common(12)],
            "victim_industries": [{"name": k, "count": v} for k, v in victim_industry_counts.most_common(12)],
            "industries_label": "Reported Victim Industries" if victim_industry_counts else "Referenced Industries (Reporting Context)",
            "unspecified_industry_count": unspecified_count,
            "top_actors": [{"name": k, "count": v} for k, v in actor_counts.most_common(10)],
            "top_malware": [{"name": k, "count": v} for k, v in malware_counts.most_common(10)],
            "source_distribution": [{"name": k, "count": v} for k, v in source_counts.most_common(12)],
            "activity_timeline": _activity_timeline(filtered, days_int),
            "victimology_timeline": _activity_timeline(filtered, days_int, ("victimology",)),
            "research_timeline": _activity_timeline(filtered, days_int, ("research",)),
        },
        "filters_meta": {
            "roles": [{"id": k, "label": v} for k, v in GEO_ROLES.items()],
            "industries": list(ir_mod.INDUSTRIES),
        },
    }
