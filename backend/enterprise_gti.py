"""Google Threat Intelligence, read only. It is the API of VirusTotal with more fields, so it uses the VirusTotal key and the VirusTotal lookup.

Written from the public documentation and tested with made-up answers only. Not confirmed with an account: whether the `x-tool` header
changes the answers for keys without a GTI license. MANTIS therefore sends it only when the other requests here are possible too.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict
from urllib.parse import quote

import enterprise_providers as ep
from enterprise_providers import day, items, line, number, words

logger = logging.getLogger("mantis.enterprise")
PROVIDER = "gti"
BASE = "https://www.virustotal.com/api/v3"
RELATIONS = ("related_threat_actors", "related_malware_families", "related_campaigns", "related_reports", "collections")
PIVOTS = (*RELATIONS, "collection", "behaviour_mitre_trees")
_PATHS = {"hash": "files", "ip": "ip_addresses", "domain": "domains", "url": "urls"}


def tool_header() -> Dict[str, str]:
    return {"x-tool": ep.CLIENT} if ep.live() else {}


def take_assessment(answer: Any) -> Any:
    """Moves the assessment out of a VirusTotal answer into a record of its own that carries its license. `claim` names its owner; until then nobody can see it."""
    data = answer.get("data") if isinstance(answer, dict) else None
    records = data if isinstance(data, list) else [data]
    for record in records:
        attributes = record.get("attributes") if isinstance(record, dict) else None
        raw = attributes.pop("gti_assessment", None) if isinstance(attributes, dict) else None
        if isinstance(raw, dict) and raw and record is data:
            def value(name: str) -> Any:  # GTI wraps single values: {"value": ...}
                return raw[name].get("value") if isinstance(raw.get(name), dict) else raw.get(name)
            factors = raw.get("contributing_factors")
            answer["gti_assessment"] = {"verdict": line(value("verdict"), 60), "severity": line(value("severity"), 60), "threat_score": number(value("threat_score")), "description": line(raw.get("description")),
                                        "factors": [str(k)[:120] for k, v in factors.items() if v not in (None, False, "", [], {})][:60] if isinstance(factors, dict) else words(factors),
                                        "_restrictions": {"provider": PROVIDER, "scope": "", "ai": False, "export": False, "store": False}}
    return answer


def claim(results: Any, user: Dict[str, Any], vt_key: str = "") -> None:
    """After a VirusTotal lookup: the assessment belongs to the account whose key asked, and the answer shows what the key can do."""
    answer = results.get("virustotal") if isinstance(results, dict) else None
    if not isinstance(answer, dict) or not isinstance(answer.get("data"), dict):
        return
    record = answer.get("gti_assessment")
    if isinstance(record, dict):
        answer["gti_assessment"] = ep.tag({k: v for k, v in record.items() if k != "_restrictions"}, PROVIDER, user)
    try:
        key = ep._digest(ep.credentials(user["id"], PROVIDER, vt_key))
        for capability in ("vt_ioc_lookup", *(("gti_assessment",) if record else ())):
            ep.record_capability(user["id"], PROVIDER, capability, 200, key)
    except ep.NotConfigured:
        pass  # the key of the server was used


def _ask(session: ep.Session, capability: str, path: str, **options: Any) -> Dict[str, Any]:
    return session.request(capability, "GET", BASE + path, headers={"x-apikey": session["api_key"], "x-tool": ep.CLIENT}, **options)


def _collection(row: Any) -> Dict[str, Any]:
    """A reference to an actor, a malware family, a campaign or a report. The text of a report is never kept."""
    row = row if isinstance(row, dict) else {}
    fields = row.get("attributes") if isinstance(row.get("attributes"), dict) else {}
    identifier = line(row.get("id"), 200)
    return {"id": identifier, "title": line(fields.get("name") or fields.get("title"), 300), "type": line(fields.get("collection_type") or row.get("type"), 80).replace("-", " "), "origin": line(fields.get("origin"), 80),
            "published": day(fields.get("creation_date")), "updated": day(fields.get("last_modification_date")), "aliases": words(fields.get("alt_names"), 30),
            "url": f"https://www.virustotal.com/gui/collection/{quote(identifier, safe='')}" if identifier else ""}


def pivot(session: ep.Session, pivot_kind: str, kind: str, value: str, record_id: str = "", cursor: str = "") -> Dict[str, Any]:
    if pivot_kind == "collection":
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", record_id):
            raise ValueError("Invalid record ID.")
        return {"items": [_collection(_ask(session, "gti_collections", f"/collections/{record_id}").get("data"))]}
    if kind not in _PATHS or pivot_kind not in PIVOTS or len(cursor) > 2000 or not cursor.isprintable():
        raise ValueError("This request needs other values.")
    import intel_query
    identifier = intel_query.vt_url_id(value) if kind == "url" else quote(value, safe="")
    if pivot_kind in RELATIONS:
        data = _ask(session, "gti_collections", f"/{_PATHS[kind]}/{identifier}/{pivot_kind}", params={"limit": 40, **({"cursor": cursor} if cursor else {})})
        meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
        return {"items": [_collection(r) for r in items(data.get("data"), 40)], "cursor": line(meta.get("cursor"), 2000)}
    if kind != "hash":
        raise ValueError("This request needs a file hash.")
    data = _ask(session, "gti_behaviour", f"/files/{identifier}/behaviour_mitre_trees").get("data")
    found: Dict[str, Dict[str, Any]] = {}
    for sandbox, tree in list((data if isinstance(data, dict) else {}).items())[:30]:
        for tactic in items(tree.get("tactics") if isinstance(tree, dict) else None):
            for technique in items(tactic.get("techniques") if isinstance(tactic, dict) else None):
                if isinstance(technique, dict) and line(technique.get("id"), 20):
                    row = found.setdefault(f"{line(tactic.get('id'), 20)}:{line(technique['id'], 20)}", {"tactic": line(tactic.get("name"), 80), "id": line(technique["id"], 20), "title": line(technique.get("name"), 200), "sandboxes": []})
                    if sandbox not in row["sandboxes"]:
                        row["sandboxes"].append(str(sandbox)[:80])
    return {"items": list(found.values())}


def probe(session: ep.Session) -> Dict[str, Any]:
    """The quota of the key and the threat lists it may read. Neither shows the name of a plan."""
    data = _ask(session, "", f"/users/{quote(session['api_key'], safe='')}/overall_quotas").get("data")
    quotas = []
    for name in ("api_requests_hourly", "api_requests_daily", "api_requests_monthly"):
        entry = data.get(name) if isinstance(data, dict) else None
        for owner, quota in entry.items() if isinstance(entry, dict) else ():
            if isinstance(quota, dict) and number(quota.get("allowed")):
                quotas.append({"name": name.rsplit("_", 1)[1], "owner": str(owner)[:20], "used": number(quota.get("used")) or 0, "allowed": quota["allowed"]})
    lists, unclear = [], []
    try:
        lists = [line(r.get("id") or r.get("name"), 120) for r in items(_ask(session, "gti_threat_lists", "/threat_lists").get("data")) if isinstance(r, dict)]
    except ep.Problem as exc:
        if exc.state in ("auth_error", "rate_limited", "timeout"):
            raise
        if exc.http_status not in (402, 403):
            unclear.append("gti_threat_lists")
    return {"checked": ["gti_threat_lists"], "unclear": unclear, "quotas": quotas, "threat_lists": lists}
