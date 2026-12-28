"""Recorded Future, read only: risk with its evidence, links, risk history and references to analyst notes.

Written from the public documentation and tested with made-up answers only. Not confirmed with an account: the header name of the newer
services and how far back the risk history goes.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import quote

import enterprise_providers as ep
from enterprise_providers import day, items, line, number, words

PROVIDER = "recorded_future_intel"
BASE = "https://api.recordedfuture.com"
FIELDS = "entity,risk,timestamps,intelCard,riskMapping,sightings,relatedEntities,analystNotes,threatLists"
KINDS = ("ip", "domain", "hash", "url")
PIVOTS = ("links", "history", "note")
ENTITY_TYPES = {"ip": "IpAddress", "domain": "InternetDomainName", "hash": "Hash", "url": "URL"}
BULK_LIMIT = 1000


def _ask(session: ep.Session, capability: str, method: str, path: str, **options: Any) -> Dict[str, Any]:
    return session.request(capability, method, BASE + path, headers={"X-RFToken": session["token"], "X-RF-User-Agent": ep.CLIENT}, **options)


def _dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _entity(value: Any) -> Dict[str, str]:
    entity = _dict(value)
    return {"id": line(entity.get("id"), 2100), "name": line(entity.get("name"), 2048), "type": line(entity.get("type"), 80)}


def _note(value: Any) -> Dict[str, str]:
    """Title, date, topic and link of an analyst note. Its text is never kept."""
    note = _dict(value)
    fields, topic = _dict(note.get("attributes")) or note, None
    topic = fields.get("topic")
    return {"id": line(note.get("id"), 120), "title": line(fields.get("title"), 300), "published": day(fields.get("published")),
            "topic": ", ".join(words(topic if isinstance(topic, list) else [topic])), "url": ep.portal_link(fields.get("intelCard") or note.get("intelCard"), "recordedfuture.com")}


def _risk(value: Any) -> Dict[str, Any]:
    """The score and the words of Recorded Future, unchanged."""
    risk = _dict(value)
    return {"score": number(risk.get("score")), "criticality": number(risk.get("criticality")), "criticality_label": line(risk.get("criticalityLabel"), 60), "risk_string": line(risk.get("riskString"), 40), "summary": line(risk.get("riskSummary")),
            "evidence": [{"rule": line(e.get("rule"), 300), "criticality": number(e.get("criticality")), "criticality_label": line(e.get("criticalityLabel"), 60), "timestamp": day(e.get("timestamp")),
                          "evidence": line(e.get("evidenceString")), "mitigation": line(e.get("mitigationString"))} for e in items(risk.get("evidenceDetails")) if isinstance(e, dict)]}


def lookup(session: ep.Session, kind: str, value: str) -> Dict[str, Any]:
    if kind not in KINDS:
        raise ep.Problem("not_applicable", "Recorded Future does not support this type of indicator.")
    try:
        data = _dict(_ask(session, "enrichment", "GET", f"/v2/{kind}/{quote(value, safe='')}", params={"fields": FIELDS}).get("data"))
    except ep.Problem as exc:
        if exc.http_status != 404:
            raise
        data = {}
    if not data:
        return {"lookup_status": "no_records", "note": ep.NOTES["no_records"].format("Recorded Future")}
    seen = _dict(data.get("timestamps"))
    return {"entity": _entity(data.get("entity")), "risk": _risk(data.get("risk")), "first_seen": day(seen.get("firstSeen")), "last_seen": day(seen.get("lastSeen")), "intel_card": ep.portal_link(data.get("intelCard"), "recordedfuture.com"),
            "threat_lists": words(data.get("threatLists")), "notes": [_note(n) for n in items(data.get("analystNotes"), 50)],
            "techniques": list(dict.fromkeys(line(c.get("name"), 200) for m in items(data.get("riskMapping")) for c in items(_dict(m).get("categories")) if isinstance(c, dict) and line(c.get("name")))),
            "related": [{"type": line(g.get("type"), 80), "entities": [{**_entity(e.get("entity")), "count": number(e.get("count"))} for e in items(g.get("entities"), 20) if isinstance(e, dict)]} for g in items(data.get("relatedEntities"), 30) if isinstance(g, dict)],
            # Source and date only: the text of a sighting belongs to its publisher.
            "sightings": [{"source": line(s.get("source"), 200), "title": line(s.get("title"), 300), "published": day(s.get("published")), "type": line(s.get("type"), 40)} for s in items(data.get("sightings"), 20) if isinstance(s, dict)]}


def entity_match(session: ep.Session, name: str, kind: str) -> str:
    """The ID of an indicator. Similar names are ignored, because they would show the records of something else."""
    data = _ask(session, "entity_match", "POST", "/entity-match/match", body={"name": name, "type": [ENTITY_TYPES[kind]], "limit": 10})
    return next((line(e.get("id"), 2100) for e in items(data.get("data") if "data" in data else data.get("results")) if isinstance(e, dict) and line(e.get("name"), 2048).lower() == name.lower()), "")


def pivot(session: ep.Session, pivot_kind: str, kind: str, value: str, record_id: str = "") -> Dict[str, Any]:
    if pivot_kind == "note":
        if not record_id or not record_id.replace("-", "").replace("_", "").replace(":", "").isalnum():
            raise ValueError("Invalid record ID.")
        data = _ask(session, "analyst_notes", "POST", f"/analyst-note/lookup/{quote(record_id, safe='')}", body={})
        return {"items": [_note({"id": record_id, **(_dict(data.get("data")) or data)})]}
    if pivot_kind not in PIVOTS or kind not in ENTITY_TYPES or len(record_id) > 2100 or not record_id.isprintable():
        raise ValueError("This request needs other values.")
    entity = record_id or entity_match(session, value, kind)
    if not entity:
        return {"items": []}
    if pivot_kind == "links":
        found: Dict[str, Dict[str, Any]] = {}
        for result in items(_dict(_ask(session, "links", "POST", "/links/search", body={"entities": [entity], "limit": 50}).get("data")).get("results")):
            for link in items(_dict(result).get("linked_entities"), 200):
                if isinstance(link, dict):
                    row, risk = _entity(link.get("entity")), _dict(link.get("risk"))
                    section = link.get("section")
                    found.setdefault(row["id"] or row["name"], {**row, "score": number(risk.get("score")), "section": line(section.get("name") if isinstance(section, dict) else section, 120)})
        return {"items": list(found.values())[:200]}
    now = datetime.now(timezone.utc)
    data = _ask(session, "risk_history", "POST", "/risk/history", body={"entities": [entity], "from": (now - timedelta(days=90)).strftime("%Y-%m-%dT00:00:00Z"), "to": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "limit": 1000})
    inner = data.get("data") if isinstance(data.get("data"), (dict, list)) else data
    record = _dict(inner[0] if isinstance(inner, list) and inner else inner)
    points = [{"at": day(p.get("timestamp")), "score": number(p.get("score"))} for p in items(record.get("riskScoreHistory"), 1000) if isinstance(p, dict)]
    return {"items": sorted((p for p in points if p["at"] and p["score"] is not None), key=lambda p: p["at"])}


def bulk_enrich(session: ep.Session, indicators: List[tuple], chunk: int = 250) -> List[Dict[str, Any]]:
    """Risk of many indicators [(type, value)]. No page of MANTIS uses it yet."""
    chosen = list(dict.fromkeys((k, v) for k, v in indicators if k in KINDS))
    if len(chosen) > BULK_LIMIT:
        raise ValueError(f"At most {BULK_LIMIT} indicators at once.")
    out = []
    for start in range(0, len(chosen), max(1, min(chunk, BULK_LIMIT))):
        groups: Dict[str, List[str]] = {}
        for kind, value in chosen[start:start + max(1, min(chunk, BULK_LIMIT))]:
            groups.setdefault(kind, []).append(value)
        data = _ask(session, "bulk_enrichment", "POST", "/soar/v3/enrichment", body=groups)
        out += [{"entity": _entity(r.get("entity")), "score": number(_dict(r.get("risk")).get("score")), "level": line(_dict(r.get("risk")).get("level"), 60)} for r in items(_dict(data.get("data")).get("results"), BULK_LIMIT) if isinstance(r, dict)]
    return out


def probe(session: ep.Session) -> Dict[str, Any]:
    """One request, because every request counts. The other features are confirmed when they are first used."""
    _ask(session, "enrichment", "GET", "/v2/domain/example.com", params={"fields": "entity"})
    return {"checked": ["enrichment"], "unclear": []}
