"""Recorded Future, read only: risk with its evidence, threat actors, malware, vulnerabilities, links, risk history and references to analyst notes.

Written from the public API reference (docs.recordedfuture.com) and tested with made-up answers only. Not confirmed with an account: how far
back the risk history goes. Values of a link "section" are IDs without a public list of names, so MANTIS does not show them.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import quote

import enterprise_providers as ep
from enterprise_providers import day, items, line, number, words

PROVIDER = "recorded_future_intel"
BASE = "https://api.recordedfuture.com"
FIELDS = "entity,risk,timestamps,intelCard,riskMapping,sightings,relatedEntities,analystNotes"  # and threatLists, which URLs do not have
VULNERABILITY_FIELDS = "entity,risk,timestamps,intelCard,commonNames,lifecycleStage,linkedMalware,relatedEntities,analystNotes"
MALWARE_FIELDS = "entity,categories,timestamps,intelCard,relatedEntities,analystNotes"
PREFIX = {"ip": "ip:", "domain": "idn:", "hash": "hash:", "url": "url:"}  # IDs that the documentation allows to build
KINDS = ("ip", "domain", "hash", "url")
PIVOTS = ("links", "history", "note")
PROFILES = ("actor", "malware", "vulnerability", "file")
RELATED = {kind: {"links": "Links", "notes": "Analyst notes"} for kind in ("actor", "malware", "vulnerability")}
REPORTS = "analyst_notes"
ENTITY_TYPES = {"malware": "Malware", "vulnerability": "CyberVulnerability"}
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
        data = _dict(_ask(session, "enrichment", "GET", f"/v2/{kind}/{quote(value, safe='')}", params={"fields": FIELDS + ("" if kind == "url" else ",threatLists")}).get("data"))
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
    """The ID of a malware family or a CVE. Similar names are ignored, because they would show the records of something else."""
    return next((e["id"] for e in _entities(session, name, kind) if e["name"].lower() == name.lower()), "")


def _entities(session: ep.Session, name: str, kind: str) -> List[Dict[str, str]]:
    # The answer is a list without a name around it. `Session.request` puts it under "data".
    data = _ask(session, "entity_match", "POST", "/entity-match/match", body={"name": name, "type": [ENTITY_TYPES[kind]], "limit": 10})
    return [e for e in (_entity(row) for row in items(data.get("data"))) if e["id"] and e["name"]]


def _links(session: ep.Session, entity: str) -> List[Dict[str, Any]]:
    data = _ask(session, "links", "POST", "/links/search", body={"entities": [entity], "limits": {"search_scope": "medium", "per_entity_type": 50}}).get("data")
    found: Dict[str, Dict[str, Any]] = {}
    for result in data if isinstance(data, list) else [data]:
        for link in items(_dict(result).get("links"), 500):
            row = _entity(link)
            if row["id"] or row["name"]:
                more = {line(a.get("id"), 40): a.get("value") for a in items(_dict(link).get("attributes")) if isinstance(a, dict)}
                found.setdefault(row["id"] or row["name"], {"id": row["id"], "name": line(more.get("display_name"), 300) or row["name"], "type": row["type"].removeprefix("type:"), "score": number(more.get("risk_score")),
                                                            "criticality": line(more.get("criticality"), 60), "source": {"insikt": "Insikt Group", "technical": "Technical"}.get(line(_dict(link).get("source"), 40), "")})
    return list(found.values())[:200]


def pivot(session: ep.Session, pivot_kind: str, kind: str, value: str, record_id: str = "") -> Dict[str, Any]:
    if pivot_kind == "note":
        if not record_id or not record_id.replace("-", "").replace("_", "").replace(":", "").isalnum():
            raise ValueError("Invalid record ID.")
        data = _ask(session, "analyst_notes", "POST", f"/analyst-note/lookup/{quote(record_id, safe='')}", body={})
        return {"items": [_note({"id": record_id, **(_dict(data.get("data")) or data)})]}
    if pivot_kind not in PIVOTS or kind not in PREFIX or len(record_id) > 2100 or not record_id.isprintable():
        raise ValueError("This request needs other values.")
    entity = record_id or PREFIX[kind] + value
    if pivot_kind == "links":
        return {"items": _links(session, entity)}
    now = datetime.now(timezone.utc)
    data = _ask(session, "risk_history", "POST", "/risk/history", body={"entities": [entity], "from": (now - timedelta(days=90)).strftime("%Y-%m-%dT00:00:00.000Z"), "to": now.strftime("%Y-%m-%dT%H:%M:%S.000Z")}).get("data")
    record = _dict(_dict(items(data, 1)[0] if items(data, 1) else None).get("attributes"))
    # Each entry is a score with the time it began and, when it is over, the time it ended.
    points = [{"at": day(p.get("added")), "until": day(p.get("removed")), "score": number(p.get("score"))} for p in items(record.get("scores"), 1000) if isinstance(p, dict)]
    return {"items": sorted((p for p in points if p["at"] and p["score"] is not None), key=lambda p: p["at"])}


# ---- Actors, malware, vulnerabilities and notes ----
def _groups(data: Dict[str, Any]) -> List[tuple]:
    """The related entities as facts. Their number says how often texts name both, which is no proof of a relation."""
    out = []
    for group in items(data.get("relatedEntities"), 30):
        kind = line(_dict(group).get("type"), 80).removeprefix("Related")
        if kind in ("ThreatActor", "Malware", "CyberVulnerability", "AttackVector", "Operations", "MitreAttackIdentifier"):
            label = {"ThreatActor": "Actors named together", "Malware": "Malware named together", "CyberVulnerability": "Vulnerabilities named together", "AttackVector": "Attack vectors named together",
                     "Operations": "Operations named together", "MitreAttackIdentifier": "ATT&CK named together"}[kind]
            out.append((label, [_entity(e.get("entity"))["name"] for e in items(_dict(group).get("entities"), 12) if isinstance(e, dict) and _entity(e.get("entity"))["name"]]))
    return out


def _dates(data: Dict[str, Any]) -> List[tuple]:
    seen = _dict(data.get("timestamps"))
    return [("First reference", day(seen.get("firstSeen"))), ("Last reference", day(seen.get("lastSeen")))]


def _enriched(session: ep.Session, feature: str, path: str, fields: str) -> Dict[str, Any]:
    try:
        return _dict(_ask(session, feature, "GET", path, params={"fields": fields}).get("data"))
    except ep.Problem as exc:
        if exc.http_status != 404:
            raise
        return {}


def _assessment(risk: Dict[str, Any]) -> List[tuple]:
    return [("Risk score", f"{risk['score']} of 99" if risk["score"] is not None else ""), ("Criticality", risk["criticality_label"]), ("Rules triggered", risk["risk_string"])]


def lookup_profile(session: ep.Session, kind: str, name: str, aliases: List[str]) -> Dict[str, Any]:
    if kind == "file":
        data = lookup(session, "hash", name)
        if data.get("lookup_status"):
            return {"items": []}
        related = [(g["type"].removeprefix("Related"), [e["name"] for e in g["entities"][:12]]) for g in data["related"] if g["type"] in ("RelatedMalware", "RelatedThreatActor")]
        return {"items": [ep.profile("file", name, name, url=data["intel_card"], dates=[("First reference", data["first_seen"]), ("Last reference", data["last_seen"])], assessment=_assessment(data["risk"]),
                                     facts=[("Triggered rules", [e["rule"] for e in data["risk"]["evidence"]]), ("Threat lists", data["threat_lists"]), *[(f"{ {'ThreatActor': 'Actors'}.get(k, k)} named together", v) for k, v in related]])]}
    if kind == "vulnerability":
        data = _enriched(session, "vulnerabilities", f"/v2/vulnerability/{quote(name, safe='')}", VULNERABILITY_FIELDS)
        if not data:
            return {"items": []}
        entity = _entity(data.get("entity"))
        risk = _risk(data.get("risk"))
        return {"items": [ep.profile("vulnerability", entity["id"] or name, name, aliases=words(data.get("commonNames")), url=ep.portal_link(data.get("intelCard"), "recordedfuture.com"), dates=_dates(data),
                                     assessment=[*_assessment(risk), ("Lifecycle stage", line(data.get("lifecycleStage"), 80))],
                                     facts=[("Triggered rules", [e["rule"] for e in risk["evidence"]]), ("Linked malware", words(_dict(data.get("linkedMalware")).get("entities"), 40)), *_groups(data)])]}
    if kind == "malware":
        found = []
        for entity in _entities(session, name, "malware"):
            match = ep.match_kind(name, aliases, entity["name"], [])
            data = _enriched(session, "malware", f"/v2/malware/{quote(entity['id'], safe='')}", MALWARE_FIELDS) if match == "name" and not any(p["match"] == "name" for p in found) else {}
            found.append(ep.profile("malware", entity["id"], entity["name"], match=match, summary=_dict(data.get("entity")).get("description"), url=ep.portal_link(data.get("intelCard"), "recordedfuture.com"),
                                    dates=_dates(data), facts=[("Categories", words(data.get("categories"))), *_groups(data)]))
        return {"items": ep.sort_matches(found)}
    # "exact:" compares with the name, the common names and the aliases at Recorded Future.
    rows = items(_ask(session, "threat_actors", "POST", "/threat/actor/search", body={"name": f"exact:{name}", "limit": 10}).get("data")) or \
        items(_ask(session, "threat_actors", "POST", "/threat/actor/search", body={"name": name, "limit": 10}).get("data"))
    found = []
    for row in rows:
        fields = _dict(_dict(row).get("attributes"))
        known_as = words(fields.get("common_names")) + words(fields.get("alias"))
        if line(_dict(row).get("id"), 300) and line(fields.get("name")):
            found.append(ep.profile("actor", row["id"], fields["name"], match=ep.match_kind(name, aliases, line(fields["name"]), known_as), aliases=known_as, facts=[("Categories", words(fields.get("categories")))]))
    return {"items": ep.sort_matches(found)}


def _note_row(row: Any) -> Dict[str, Any]:
    fields = _dict(_dict(row).get("attributes"))
    named = [_entity(e) for e in items(fields.get("note_entities"), 60)]
    pick = lambda *kinds: list(dict.fromkeys(e["name"] for e in named if e["type"] in kinds and e["name"]))[:20]
    note = _note(row)
    return {"id": note["id"], "title": note["title"], "type": note["topic"] or "Analyst note", "published": note["published"], "url": note["url"], "author": line(_dict(_dict(row).get("source")).get("name"), 160), "actors": [],
            "malware": pick("Malware"), "tags": pick("CyberVulnerability", "Industry", "Country")}


def _notes(session: ep.Session, body: Dict[str, Any], cursor: str) -> Dict[str, Any]:
    data = _ask(session, REPORTS, "POST", "/analyst-note/search", body={**body, "limit": 25, **({"from": cursor} if cursor else {})})
    rows = [r for r in (_note_row(row) for row in items(data.get("data"), 100)) if r["id"] and r["title"]]
    total = number(_dict(data.get("counts")).get("total"))
    return {"items": rows, "cursor": line(data.get("next_offset"), 2000) if rows else "", **({"total": total} if total is not None else {})}


def reports(session: ep.Session, query: str, cursor: str = "") -> Dict[str, Any]:
    """Notes of the last year. The search of Recorded Future compares the words with the title."""
    return _notes(session, {"published": "-365d", **({"title": query} if query else {})}, cursor)


def related(session: ep.Session, kind: str, identifier: str, relation: str, name: str = "", cursor: str = "") -> Dict[str, Any]:
    if relation not in RELATED.get(kind, {}) or not identifier or len(identifier) > 300 or not identifier.isprintable():
        raise ValueError("This request needs other values.")
    if relation == "notes":
        return _notes(session, {"entity": identifier}, cursor)
    return {"items": [{"value": r["name"] or r["id"], "type": r["type"], "detail": ", ".join(filter(None, (f"Risk score {r['score']}" if r["score"] is not None else "", r["criticality"], r["source"]))), "updated": ""} for r in _links(session, identifier)]}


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
