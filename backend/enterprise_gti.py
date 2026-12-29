"""Google Threat Intelligence, read only. It is the API of VirusTotal with more objects, so it can use the VirusTotal key and the VirusTotal lookup.

Written from the public documentation and tested with made-up answers only. The documentation asks for the `x-tool` header before an answer
holds `gti_assessment`. MANTIS sends it only for accounts that turned Google Threat Intelligence on, so nothing changes for other VirusTotal keys.
"""
from __future__ import annotations

import logging
import re
from typing import Any, Dict, List
from urllib.parse import quote

import enterprise_providers as ep
from enterprise_providers import day, items, line, number, words

logger = logging.getLogger("mantis.enterprise")
PROVIDER = "gti"
BASE = "https://www.virustotal.com/api/v3"
RELATIONS = ("related_threat_actors", "related_malware_families", "related_campaigns", "related_reports", "collections")
PIVOTS = (*RELATIONS, "collection", "behaviour_mitre_trees", "assessment")
PROFILES = ("actor", "malware", "vulnerability", "file")
_KNOWN = {"reports": "Reports", "campaigns": "Campaigns", "threat_actors": "Threat actors", "malware_families": "Malware families", "vulnerabilities": "Vulnerabilities", "domains": "Domains", "ip_addresses": "IP addresses", "files": "Files", "urls": "URLs"}
_OWN = {"actor": "threat_actors", "malware": "malware_families", "vulnerability": "vulnerabilities"}
# The documentation lists all of these for each kind. A link from an actor to another actor is shown in the portal only.
RELATED = {kind: {k: v for k, v in _KNOWN.items() if k != own} for kind, own in _OWN.items()}
REPORTS = "gti_reports"
TYPES = {"actor": "threat-actor", "malware": "malware-family"}
_PATHS = {"hash": "files", "ip": "ip_addresses", "domain": "domains", "url": "urls"}


_ALLOWED: Dict[str, str] = {}  # digest of a VirusTotal key -> the account that turned Google Threat Intelligence on for it


def allow(user_id: str, vt_key: str) -> None:
    """Before a VirusTotal lookup of an account: whether the answer may hold the assessment."""
    try:
        wanted = bool(vt_key) and ep.live() and ep.credentials(user_id, PROVIDER, vt_key) == {"api_key": vt_key}
    except ep.NotConfigured:
        wanted = False
    digest = ep._digest({"api_key": vt_key})
    if wanted:
        _ALLOWED[digest] = str(user_id)
    elif _ALLOWED.get(digest) == str(user_id):
        del _ALLOWED[digest]


def tool_header(vt_key: str = "") -> Dict[str, str]:
    return {"x-tool": ep.CLIENT} if ep.live() and ep._digest({"api_key": vt_key}) in _ALLOWED else {}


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


def _values(rows: Any) -> List[str]:
    """Names from {"value": ..., "confidence": ...}. A confidence other than "confirmed" stays with the name."""
    out = []
    for row in items(rows, 40):
        value = line(row.get("value"), 200) if isinstance(row, dict) else line(row, 200)
        confidence = line(row.get("confidence"), 40) if isinstance(row, dict) else ""
        if value:
            out.append(f"{value} ({confidence.lower()})" if confidence and confidence.lower() not in ("confirmed", "high") else value)
    return list(dict.fromkeys(out))


def _first(rows: Any) -> str:
    return next((day(r.get("value")) for r in items(rows, 5) if isinstance(r, dict) and r.get("value")), "")


def _named(fields: Dict[str, Any], *names: str) -> List[str]:
    return [t for name in names for t in ep.text_list(fields.get(name))]


def _profile(kind: str, row: Dict[str, Any], name: str, aliases: List[str]) -> Dict[str, Any]:
    fields = row.get("attributes") if isinstance(row.get("attributes"), dict) else {}
    title, known_as = line(fields.get("name"), 300), words(fields.get("alt_names"), 60) + _values(fields.get("merged_actors"))
    common = [("Source", ep.text_list(fields.get("origin"))), ("TLP", ep.text_list(fields.get("tlp")))]
    return ep.profile(kind, row.get("id"), title, match=ep.match_kind(name, aliases, title, known_as), aliases=known_as, summary=fields.get("description"), url=_portal(row.get("id")),
                      dates=[("First seen", _first(fields.get("first_seen_details"))), ("Last seen", _first(fields.get("last_seen_details"))), ("Updated", day(fields.get("last_modification_date")))],
                      facts=[*common, ("Based in", _named(fields, "source_region")), ("Suspected sponsor", _named(fields, "sponsor_region")), ("Motivation", _values(fields.get("motivations"))),
                             ("Target industries", words(fields.get("targeted_industries"), 40)), ("Target regions", words(fields.get("targeted_regions"), 40)), ("Malware roles", _values(fields.get("malware_roles"))),
                             ("Operating systems", _values(fields.get("operating_systems"))), ("Capabilities", _values(fields.get("capabilities"))), ("Detection names", _values(fields.get("detection_names"))), ("Tags", words(fields.get("tags"), 20))])


def _vulnerability(row: Dict[str, Any], cve: str) -> Dict[str, Any]:
    fields = row.get("attributes") if isinstance(row.get("attributes"), dict) else {}
    dates = fields.get("exploitation") if isinstance(fields.get("exploitation"), dict) else {}
    return ep.profile("vulnerability", row.get("id"), cve, summary=fields.get("executive_summary") or fields.get("description"), url=_portal(row.get("id")),
                      dates=[("Disclosed", day(fields.get("date_of_disclosure"))), ("First exploitation", day(dates.get("first_exploitation"))), ("First public exploit", day(dates.get("exploit_release_date"))), ("Updated", day(fields.get("last_modification_date")))],
                      assessment=[("Risk rating", line(fields.get("risk_rating"), 60)), ("Predicted risk rating", line(fields.get("predicted_risk_rating"), 60)), ("Exploitation state", line(fields.get("exploitation_state"), 60)),
                                  ("Exploit availability", line(fields.get("exploit_availability"), 60)), ("Priority", line(fields.get("priority"), 60))],
                      facts=[("Consequence", _named(fields, "exploitation_consequence")), ("Exploitation vectors", _named(fields, "exploitation_vectors")), ("Mitigations", _named(fields, "available_mitigation")), ("Source", _named(fields, "origin"))])


def _portal(identifier: Any) -> str:
    text = line(identifier, 200)
    return f"https://www.virustotal.com/gui/collection/{quote(text, safe='')}" if text else ""


def _quoted(text: str) -> str:
    """A value inside a filter of Google. A quotation mark in it must not end the text."""
    if not text.isprintable():
        raise ValueError("The search holds control characters.")
    return '"' + text.replace("\\", " ").replace('"', " ").strip() + '"'


def _object(answer: Dict[str, Any]) -> Dict[str, Any]:
    return answer["data"] if isinstance(answer.get("data"), dict) else {}


def lookup_profile(session: ep.Session, kind: str, name: str, aliases: List[str]) -> Dict[str, Any]:
    if kind == "file":
        return pivot(session, "assessment", "hash", name)
    if kind == "vulnerability":
        try:
            row = _object(_ask(session, "gti_vulnerabilities", f"/collections/vulnerability--{name.lower()}"))
        except ep.Problem as exc:
            if exc.http_status != 404:
                raise
            row = {}
        return {"items": [_vulnerability(row, name)] if row else []}
    data = _ask(session, "gti_collections", "/collections", params={"filter": f"collection_type:{TYPES[kind]} name:{_quoted(name)}", "order": "relevance-", "limit": 20})
    return {"items": ep.sort_matches([_profile(kind, r, name, aliases) for r in items(data.get("data"), 20) if isinstance(r, dict) and isinstance(r.get("attributes"), dict)])}


def _report(row: Any) -> Dict[str, Any]:
    fields = row.get("attributes") if isinstance(row, dict) and isinstance(row.get("attributes"), dict) else {}
    tags = words(fields.get("targeted_industries"), 10) + words(fields.get("targeted_regions"), 10) + words(fields.get("threat_scape"), 10)
    return {**_collection(row), "type": line(fields.get("report_type"), 80) or "Report", "author": line(fields.get("author"), 160), "confidence": line(fields.get("report_confidence"), 60), "actors": [], "malware": [], "tags": list(dict.fromkeys(tags))[:20]}


def _page(data: Dict[str, Any], build: Any) -> Dict[str, Any]:
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    return {"items": [build(r) for r in items(data.get("data"), 40) if isinstance(r, dict)], "cursor": line(meta.get("cursor"), 2000), **({"total": number(meta.get("count"))} if number(meta.get("count")) is not None else {})}


def reports(session: ep.Session, query: str, cursor: str = "") -> Dict[str, Any]:
    wanted = "collection_type:report" + (f" {_quoted(query)}" if query else "")
    return _page(_ask(session, REPORTS, "/collections", params={"filter": wanted, "order": "creation_date-", "limit": 25, **({"cursor": cursor} if cursor else {})}), _report)


def _member(relation: str, row: Dict[str, Any]) -> Dict[str, Any]:
    fields = row.get("attributes") if isinstance(row.get("attributes"), dict) else {}
    value = line(fields.get("url"), 2048) if relation == "urls" else line(row.get("id"), 300)
    return {"value": value or line(row.get("id"), 300), "type": _KNOWN[relation][:-1] if relation != "ip_addresses" else "IP address", "detail": line(fields.get("meaningful_name"), 200), "updated": day(fields.get("last_analysis_date"))}


def related(session: ep.Session, kind: str, identifier: str, relation: str, name: str = "", cursor: str = "") -> Dict[str, Any]:
    if relation not in RELATED.get(kind, {}) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", identifier):
        raise ValueError("This request needs other values.")
    feature = {"reports": REPORTS, "vulnerabilities": "gti_vulnerabilities"}.get(relation, "gti_collections")
    data = _ask(session, feature, f"/collections/{identifier}/{relation}", params={"limit": 25, **({"cursor": cursor} if cursor else {})})
    return _page(data, _report if relation == "reports" else (lambda r: _member(relation, r)) if relation in ("files", "domains", "ip_addresses", "urls") else _collection)


def pivot(session: ep.Session, pivot_kind: str, kind: str, value: str, record_id: str = "", cursor: str = "") -> Dict[str, Any]:
    if pivot_kind == "collection":
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", record_id):
            raise ValueError("Invalid record ID.")
        return {"items": [_collection(_ask(session, "gti_collections", f"/collections/{record_id}").get("data"))]}
    if kind not in _PATHS or pivot_kind not in PIVOTS or len(cursor) > 2000 or not cursor.isprintable():
        raise ValueError("This request needs other values.")
    import intel_query
    identifier = intel_query.vt_url_id(value) if kind == "url" else quote(value, safe="")
    if pivot_kind == "assessment":
        try:
            record = take_assessment(_ask(session, "gti_assessment", f"/{_PATHS[kind]}/{identifier}")).get("gti_assessment")
        except ep.Problem as exc:
            if exc.http_status != 404:
                raise
            record = None
        if not isinstance(record, dict):
            return {"items": []}
        plain = lambda text: re.sub(r"^(VERDICT|SEVERITY)_", "", text).replace("_", " ").capitalize()
        return {"items": [ep.profile("file", value, value, summary=record["description"], assessment=[("Verdict", plain(record["verdict"])), ("Severity", plain(record["severity"])), ("Threat score", record["threat_score"])],
                                     facts=[("Contributing factors", [f.replace("_", " ").capitalize() for f in record["factors"]])], url=f"https://www.virustotal.com/gui/file/{identifier}" if kind == "hash" else "")]}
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
