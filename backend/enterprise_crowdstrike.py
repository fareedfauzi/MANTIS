"""CrowdStrike Falcon Intelligence, read only: indicators, actors, malware families, vulnerabilities, report references and existing sandbox reports.

Requests and field names come from the SDKs that CrowdStrike publishes (FalconPy for the parameters, goFalcon for the answers), and are tested
with made-up answers only. Not confirmed with an account: the SHA-256 field of the sandbox filter, and the filter that finds reports by their number.
"""
from __future__ import annotations

import base64
import re
import time
from typing import Any, Dict, List

import enterprise_providers as ep
from enterprise_providers import day, items, line, number, words

PROVIDER = "crowdstrike_intel"
TYPES = {"ip": "ip_address", "domain": "domain", "url": "url"}
HASHES = {32: "hash_md5", 40: "hash_sha1", 64: "hash_sha256"}
PIVOTS = ("reports", "sandbox", "sandbox_report")
PROFILES = ("actor", "malware", "vulnerability", "file")
RELATED = {"actor": {"reports": "Reports", "indicators": "Indicators"}, "malware": {"reports": "Reports", "indicators": "Indicators"}, "vulnerability": {"indicators": "Indicators"}}
REPORTS = "reports"  # the feature behind the list of reports
PAGE = 25
_ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,120}")


def fql_text(value: str) -> str:
    """A value inside a filter. A quote in it must not end the text."""
    if not value.isprintable():
        raise ValueError("The indicator holds control characters.")
    return "'" + value.replace("\\", "\\\\").replace("'", "\\'") + "'"


def _base(session: ep.Session) -> str:
    return f"https://{ep.CROWDSTRIKE_REGIONS[session['region']]}"


def _token(session: ep.Session, renew: bool = False) -> str:
    """The access token stays in memory and is replaced three minutes before its end."""
    with ep._LOCK:
        saved, epoch = ep.TOKENS.get(session.owner), ep.epoch(session.owner)
    if saved and not renew and saved[0] == session.key and time.monotonic() < saved[2]:
        return saved[1]
    data = session.request("", "POST", f"{_base(session)}/oauth2/token", form={k: session[k] for k in ("client_id", "client_secret", "member_cid") if session.get(k)})
    token = line(data.get("access_token"), 16384)
    if not token:
        raise ep.problem(PROVIDER, "unavailable")
    seconds = number(data.get("expires_in")) or 1800
    with ep._LOCK:
        if ep.epoch(session.owner) == epoch:  # a token of a key that was just removed is not kept
            ep.TOKENS[session.owner] = (session.key, token, time.monotonic() + max(min(seconds, 1800) - 180, 0))
    return token


def _ask(session: ep.Session, capability: str, method: str, path: str, **options: Any) -> List[Any]:
    return items(_answer(session, capability, method, path, **options).get("resources"), 200)


def _answer(session: ep.Session, capability: str, method: str, path: str, **options: Any) -> Dict[str, Any]:
    for attempt in (0, 1):
        try:
            return session.request(capability, method, _base(session) + path, headers={"Authorization": f"Bearer {_token(session, renew=attempt > 0)}", "User-Agent": ep.CLIENT}, **options)
        except ep.Problem as exc:
            if exc.http_status != 401 or attempt or session.seen[-1][0] != capability:
                raise
    return {}


def _named(rows: Any, field: str) -> List[str]:
    return words([r.get(field) for r in items(rows) if isinstance(r, dict)])


def _graph_value(row: Dict[str, Any]) -> str:
    """The value of a graph record. Each type keeps it in another object."""
    for part, field in (("DomainDetails", "Domain"), ("IPv4Details", "IPv4"), ("IPv6Details", "IPv6"), ("URLDetails", "URL"), ("FileDetails", "SHA256")):
        if isinstance(row.get(part), dict) and line(row[part].get(field), 2048):
            return line(row[part][field], 2048)
    return line(row.get("LookupValue"), 2048)


def _graph_indicator(row: Dict[str, Any], value: str = "") -> Dict[str, Any]:
    """A record of the indicator graph in the shape of the older indicator search. Its classification is a second statement and is kept apart."""
    reports = [r for r in items(row.get("Reports")) if isinstance(r, dict)]
    return {"value": value or _graph_value(row), "type": line(row.get("Type"), 40), "malicious_confidence": line(row.get("MaliciousConfidence"), 40).lower(), "classification": line(row.get("Classification"), 40),
            "published": day(row.get("PublishDate")), "updated": day(row.get("LastUpdated")), "first_seen": day(row.get("FirstSeen")), "last_seen": day(row.get("LastSeen")),
            "kill_chains": words(row.get("KillChain")), "actors": _named(row.get("Adversaries"), "Name"), "malware_families": _named(row.get("Threats"), "FamilyName"), "threat_types": words(row.get("ThreatTypes")),
            "targets": _named(row.get("Sectors"), "Name"), "vulnerabilities": _named(row.get("Vulnerabilities"), "CVE"), "labels": [], "relations": [],
            "reports": [line(r.get("Slug"), 120) for r in reports if _ID_RE.fullmatch(line(r.get("Slug"), 200))]}


def _indicator(row: Dict[str, Any]) -> Dict[str, Any]:
    confidence = line(row.get("malicious_confidence"), 40).lower()
    return {"value": line(row.get("indicator"), 2048), "type": line(row.get("type"), 40), "malicious_confidence": confidence, "published": day(row.get("published_date")), "updated": day(row.get("last_updated")),
            **{name: words(row.get(name)) for name in ("kill_chains", "actors", "malware_families", "threat_types", "targets", "vulnerabilities", "labels")},
            "reports": [r for r in words(row.get("reports")) if _ID_RE.fullmatch(r)],
            "relations": [{"value": line(r.get("indicator") or r.get("value"), 2048), "type": line(r.get("type"), 40)} for r in items(row.get("relations")) if isinstance(r, dict)]}


def lookup(session: ep.Session, kind: str, value: str) -> Dict[str, Any]:
    """The graph lookup first. Accounts without it, and answers that MANTIS cannot read, use the indicator search."""
    wanted = HASHES.get(len(value)) if kind == "hash" else TYPES.get(kind)
    if not wanted:
        raise ep.Problem("not_applicable", "CrowdStrike does not support this type of indicator.")

    same = (lambda text: text == value) if kind == "url" else (lambda text: text.lower() == value.lower())

    found, source = None, "indicator_graph"
    try:
        rows = _ask(session, "indicator_graph", "POST", "/intelligence/combined/lookup-indicators/v1", body={"values": [value]})
        own = [_graph_indicator(r, value) for r in rows if isinstance(r, dict) and same(line(r.get("LookupValue"), 4096))]
        found = own if own or not rows else None
    except ep.Problem as exc:
        if exc.http_status not in (400, 402, 403, 404):
            raise
    if found is None:
        source = "indicators"
        rows = _ask(session, "indicators", "GET", "/intel/combined/indicators/v1", params={"filter": f"indicator:{fql_text(value)}", "limit": 10})
        found = [_indicator(r) for r in rows if isinstance(r, dict) and same(line(r.get("indicator"), 4096))]
    if not found:
        return {"lookup_status": "no_records", "note": ep.NOTES["no_records"].format("CrowdStrike")}
    return {"indicators": found, "answered_by": source}


def _report_reference(row: Dict[str, Any]) -> Dict[str, str]:
    """Title, date, type and link. The text of a report is never kept."""
    kind = row.get("type")
    return {"id": line(row.get("id"), 120), "title": line(row.get("name") or row.get("title"), 300), "type": line(kind.get("name") if isinstance(kind, dict) else kind, 80),
            "published": day(row.get("created_date")), "url": _portal(row)}


def _portal(row: Dict[str, Any]) -> str:
    return ep.portal_link(row.get("url"), "crowdstrike.com", "crowdstrike.mil")


def _sandbox(row: Dict[str, Any]) -> Dict[str, Any]:
    runs = []
    for run in items(row.get("sandbox"), 10):
        if isinstance(run, dict):
            runs.append({"verdict": line(run.get("verdict"), 60), "threat_score": number(run.get("threat_score")), "environment": line(run.get("environment_description"), 120), "file_type": line(run.get("file_type"), 200),
                         "techniques": [{"id": line(t.get("attack_id"), 20), "tactic": line(t.get("tactic"), 80), "name": line(t.get("technique"), 200)} for t in items(run.get("mitre_attacks")) if isinstance(t, dict)],
                         "processes": [line(p.get("command_line") or p.get("name"), 1000) for p in items(run.get("processes"), 50) if isinstance(p, dict)],
                         "domains": [line(d.get("domain"), 253) for d in items(run.get("dns_requests")) if isinstance(d, dict)], "hosts": [line(h.get("address"), 45) for h in items(run.get("contacted_hosts")) if isinstance(h, dict)]})
    return {"id": line(row.get("id"), 120), "verdict": line(row.get("verdict"), 60), "created": day(row.get("created_timestamp")), "tags": words([t for run in items(row.get("sandbox"), 10) if isinstance(run, dict) for t in items(run.get("classification_tags"))]), "runs": runs}


def pivot(session: ep.Session, kind: str, ids: List[str], value: str = "") -> Dict[str, Any]:
    if any(not _ID_RE.fullmatch(i) for i in ids):
        raise ValueError("Invalid record ID.")
    if kind == "reports" and ids:
        # The graph names a report by its slug, the older search by its number, which is the start of the title.
        wanted = ",".join(f"name:*{fql_text(i + '*')}" if re.fullmatch(r"[A-Z]{2,8}-\d+", i) else f"slug:{fql_text(i)}" for i in ids[:20])
        rows = _ask(session, "reports", "GET", "/intel/combined/reports/v1", params={"filter": wanted, "limit": 40, "fields": REPORT_FIELDS})
        found = [_report_reference(r) for r in rows if isinstance(r, dict)]
    elif kind == "sandbox" and re.fullmatch(r"[0-9a-fA-F]{64}", value):
        known = [i for i in words(_ask(session, "sandbox", "GET", "/falconx/queries/reports/v1", params={"filter": f"sandbox.sha256:{fql_text(value.lower())}", "limit": 10})) if _ID_RE.fullmatch(i)]
        rows = _ask(session, "sandbox", "GET", "/falconx/entities/report-summaries/v1", params={"ids": known}) if known else []
        found = [_sandbox(r) for r in rows if isinstance(r, dict)]
    elif kind == "sandbox_report" and len(ids) == 1:
        found = [_sandbox(r) for r in _ask(session, "sandbox", "GET", "/falconx/entities/reports/v1", params={"ids": ids}) if isinstance(r, dict)]
    else:
        raise ValueError("This request needs other values.")
    return {"items": found}


# ---- Actors, malware families, vulnerabilities and reports ----
ACTOR_FIELDS = ["id", "name", "slug", "short_description", "known_as", "actor_type", "status", "origins", "motivations", "capability", "target_countries", "target_industries", "first_activity_date", "last_activity_date",
                "last_modified_date", "uses_threats", "uses_vulnerabilities", "url"]
MALWARE_FIELDS = ["id", "name", "slug", "description", "community_identifiers", "status", "capabilities", "threat_properties", "all_systems", "used_by", "developed_by", "sold_by", "variants", "variant_of", "target_countries",
                  "target_industries", "vulnerabilities", "report_count", "indicator_count", "created_timestamp", "last_updated"]
REPORT_FIELDS = ["id", "name", "slug", "type", "sub_type", "created_date", "last_modified_date", "url", "actors", "malware", "target_countries", "target_industries", "tags"]


def _values(rows: Any) -> List[str]:
    """Names from the entities of CrowdStrike, which are {"slug": ..., "value": ...}."""
    return words([r.get("value") or r.get("name") for r in items(rows) if isinstance(r, dict)], 40)


def _actor(row: Dict[str, Any], name: str, aliases: List[str]) -> Dict[str, Any]:
    known_as = [a.strip() for a in line(row.get("known_as")).split(",") if a.strip()]
    capability = row.get("capability")
    return ep.profile("actor", row.get("slug") or row.get("id"), row.get("name"), match=ep.match_kind(name, aliases, line(row.get("name")), known_as), aliases=known_as, summary=row.get("short_description"), url=_portal(row),
                      dates=[("First activity", day(row.get("first_activity_date"))), ("Last activity", day(row.get("last_activity_date"))), ("Updated", day(row.get("last_modified_date")))],
                      facts=[("Type", ep.text_list(row.get("actor_type"))), ("Status", ep.text_list(row.get("status"))), ("Origin", _values(row.get("origins"))), ("Motivation", _values(row.get("motivations"))),
                             ("Capability", _values([capability])), ("Target countries", _values(row.get("target_countries"))), ("Target industries", _values(row.get("target_industries"))),
                             ("Malware families", _named(row.get("uses_threats"), "family_name")), ("Vulnerabilities", ep.text_list(row.get("uses_vulnerabilities")))])


def _malware(row: Dict[str, Any], name: str, aliases: List[str]) -> Dict[str, Any]:
    known_as = words(row.get("community_identifiers"))
    return ep.profile("malware", row.get("slug") or row.get("id"), row.get("name"), match=ep.match_kind(name, aliases, line(row.get("name")), known_as), aliases=known_as, summary=row.get("description"),
                      dates=[("Created", day(row.get("created_timestamp"))), ("Updated", day(row.get("last_updated")))],
                      facts=[("Status", ep.text_list(row.get("status"))), ("Capabilities", words(row.get("capabilities"))), ("Properties", words(row.get("threat_properties"))), ("Systems", words(row.get("all_systems"))),
                             ("Used by", words(row.get("used_by"))), ("Developed by", words(row.get("developed_by"))), ("Sold by", words(row.get("sold_by"))), ("Variants", words(row.get("variants"))), ("Variant of", words(row.get("variant_of"))),
                             ("Target countries", words(row.get("target_countries"))), ("Target industries", words(row.get("target_industries"))), ("Vulnerabilities", _named(row.get("vulnerabilities"), "cve"))])


def _vulnerability(row: Dict[str, Any], cve: str) -> Dict[str, Any]:
    products = [" ".join(filter(None, (line(p.get("vendor"), 120), line(p.get("product"), 160)))) for p in items(row.get("affected_products"), 40) if isinstance(p, dict)]
    base = row.get("cvss_v3_base") if isinstance(row.get("cvss_v3_base"), dict) else {}
    return ep.profile("vulnerability", cve, cve, aliases=words(row.get("community_identifiers")), summary=row.get("description"),
                      dates=[("Published", day(row.get("publish_date"))), ("Updated", day(row.get("updated_timestamp")))],
                      assessment=[("Severity", line(row.get("severity"), 60)), ("Exploit status", line(row.get("exploit_status"), 80))],
                      facts=[("CVSS v3 in this record", ep.text_list(str(base["score"]) if number(base.get("score")) is not None else "")), ("Actors", words(row.get("related_actors"))), ("Malware and tools", words(row.get("related_threats"))),
                             ("Affected products", products), ("Reports", _named(row.get("related_reports"), "title"))])


def lookup_profile(session: ep.Session, kind: str, name: str, aliases: List[str]) -> Dict[str, Any]:
    """Records of the provider for a name, a CVE or a SHA-256. Names are compared here, because the search of the provider also finds texts that only mention the name."""
    if kind == "file":
        answer = lookup(session, "hash", name)
        found = [ep.profile("file", name, name, url="", dates=[("Published", r["published"]), ("Updated", r["updated"])],
                            assessment=[("Malicious confidence", r["malicious_confidence"]), ("Classification", r.get("classification"))],
                            facts=[("Malware families", r["malware_families"]), ("Actors", r["actors"]), ("Threat types", r["threat_types"]), ("Kill chain", r["kill_chains"]), ("Vulnerabilities", r["vulnerabilities"])]) for r in answer.get("indicators", [])]
        return {"items": found[:3]}
    if kind == "vulnerability":
        ids = [line(i, 200) for i in _ask(session, "vulnerabilities", "GET", "/intel/queries/vulnerabilities/v1", params={"filter": f"cve:{fql_text(name)}", "limit": 5})]
        rows = _ask(session, "vulnerabilities", "POST", "/intel/entities/vulnerabilities/GET/v1", body={"ids": [i for i in ids if i]}) if any(ids) else []
        return {"items": [_vulnerability(r, name) for r in rows if isinstance(r, dict) and line(r.get("cve")).upper() == name][:1]}
    path, feature, fields, build = {"actor": ("/intel/combined/actors/v1", "actors", ACTOR_FIELDS, _actor), "malware": ("/intel/combined/malware/v1", "malware_families", MALWARE_FIELDS, _malware)}[kind]
    rows = _ask(session, feature, "GET", path, params={"q": name, "limit": 50, "fields": fields})
    return {"items": ep.sort_matches([build(r, name, aliases) for r in rows if isinstance(r, dict) and line(r.get("name"))])}


def _report(row: Dict[str, Any]) -> Dict[str, Any]:
    tags = _values(row.get("target_countries")) + _values(row.get("target_industries")) + _values(row.get("tags"))
    return {**_report_reference(row), "updated": day(row.get("last_modified_date")), "actors": words(row.get("actors"), 20), "malware": _named(row.get("malware"), "family_name")[:20], "tags": list(dict.fromkeys(tags))[:20]}


def _paged(session: ep.Session, params: Dict[str, Any], cursor: str) -> Dict[str, Any]:
    start = int(cursor) if cursor.isdigit() and len(cursor) < 7 else 0
    data = _answer(session, "reports", "GET", "/intel/combined/reports/v1", params={**params, "sort": "created_date|desc", "offset": start, "limit": PAGE, "fields": REPORT_FIELDS})
    rows = items(data.get("resources"), PAGE)
    meta = data.get("meta") if isinstance(data.get("meta"), dict) else {}
    page = meta.get("pagination") if isinstance(meta.get("pagination"), dict) else {}
    total = number(page.get("total"))
    more = len(rows) == PAGE and (total is None or start + PAGE < total)
    return {"items": [_report(r) for r in rows if isinstance(r, dict) and line(r.get("name"))], "cursor": str(start + PAGE) if more else "", **({"total": total} if total is not None else {})}


def reports(session: ep.Session, query: str, cursor: str = "") -> Dict[str, Any]:
    return _paged(session, {"q": query} if query else {}, cursor)


def related(session: ep.Session, kind: str, identifier: str, relation: str, name: str = "", cursor: str = "") -> Dict[str, Any]:
    if relation not in RELATED.get(kind, {}) or not _ID_RE.fullmatch(identifier):
        raise ValueError("This request needs other values.")
    if relation == "reports":
        return _paged(session, {"filter": f"{'actors' if kind == 'actor' else 'malware'}.slug:{fql_text(identifier)}"}, cursor)
    field, value = {"actor": ("Adversaries.Slug", identifier), "malware": ("Threats.FamilyName", name), "vulnerability": ("Vulnerabilities.CVE", identifier)}[kind]
    rows = _ask(session, "indicator_graph", "POST", "/intelligence/combined/indicators/v1", params={"filter": f"{field}:{fql_text(value)}", "limit": 50, "sort": "LastUpdated|desc"}, body={})
    found = [_graph_indicator(r) for r in rows if isinstance(r, dict)]
    return {"items": [{"value": r["value"], "type": r["type"], "detail": f"Confidence {r['malicious_confidence']}" if r["malicious_confidence"] else "", "updated": r["updated"]} for r in found if r["value"]]}


def probe(session: ep.Session) -> Dict[str, Any]:
    """One small request for each permission that MANTIS uses. A missing permission does not stop the others."""
    _token(session, renew=True)
    checks = (("indicators", "GET", "/intel/combined/indicators/v1", {"params": {"limit": 1}}), ("indicator_graph", "POST", "/intelligence/combined/lookup-indicators/v1", {"body": {"values": ["example.com"]}}),
              ("actors", "GET", "/intel/queries/actors/v1", {"params": {"limit": 1}}), ("malware_families", "GET", "/intel/queries/malware/v1", {"params": {"limit": 1}}),
              ("vulnerabilities", "GET", "/intel/queries/vulnerabilities/v1", {"params": {"limit": 1}}), ("reports", "GET", "/intel/queries/reports/v1", {"params": {"limit": 1}}), ("sandbox", "GET", "/falconx/queries/reports/v1", {"params": {"limit": 1}}))
    failed = []
    for capability, method, path, options in checks:
        try:
            _ask(session, capability, method, path, **options)
        except ep.Problem as exc:
            if exc.state in ("auth_error", "rate_limited", "timeout"):
                raise
            if exc.http_status not in (402, 403):
                failed.append(capability)
    return {"checked": [c[0] for c in checks], "unclear": failed}


def revoke(user_id: str) -> None:
    """Ends the access token before its key is replaced or removed. A failure is no problem, because a token ends after 30 minutes."""
    with ep._LOCK:
        saved = ep.TOKENS.pop((str(user_id), PROVIDER), None)
    if not saved or not ep.live():
        return
    try:
        session = ep.Session((str(user_id), PROVIDER), *ep.resolve(user_id, PROVIDER))
        basic = base64.b64encode(f"{session['client_id']}:{session['client_secret']}".encode()).decode()
        session.request("", "POST", f"{_base(session)}/oauth2/revoke", headers={"Authorization": f"Basic {basic}"}, form={"token": saved[1]})
    except (ep.Problem, ep.NotConfigured, ep.NotEnabled):
        pass
