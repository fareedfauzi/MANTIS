"""CrowdStrike Falcon Intelligence, read only: indicators, report references and existing sandbox reports.

Written from the public documentation and tested with made-up answers only. Not confirmed with an account: the body of the graph lookup and
the name of the SHA-256 field in the sandbox filter.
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
        saved, epoch = ep.TOKENS.get(session.owner), ep._EPOCHS.get(session.owner, 0)
    if saved and not renew and saved[0] == session.key and time.monotonic() < saved[2]:
        return saved[1]
    data = session.request("", "POST", f"{_base(session)}/oauth2/token", form={k: session[k] for k in ("client_id", "client_secret", "member_cid") if session.get(k)})
    token = line(data.get("access_token"), 16384)
    if not token:
        raise ep.problem(PROVIDER, "unavailable")
    seconds = number(data.get("expires_in")) or 1800
    with ep._LOCK:
        if ep._EPOCHS.get(session.owner, 0) == epoch:  # a token of a key that was just removed is not kept
            ep.TOKENS[session.owner] = (session.key, token, time.monotonic() + max(min(seconds, 1800) - 180, 0))
    return token


def _ask(session: ep.Session, capability: str, method: str, path: str, **options: Any) -> List[Any]:
    for attempt in (0, 1):
        try:
            data = session.request(capability, method, _base(session) + path, headers={"Authorization": f"Bearer {_token(session, renew=attempt > 0)}", "User-Agent": ep.CLIENT}, **options)
            return items(data.get("resources"), 200)
        except ep.Problem as exc:
            if exc.http_status != 401 or attempt or session.seen[-1][0] != capability:
                raise
    return []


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

    def own(rows: List[Any]) -> List[Dict[str, Any]]:
        same = (lambda text: text == value) if kind == "url" else (lambda text: text.lower() == value.lower())
        return [_indicator(r) for r in rows if isinstance(r, dict) and same(line(r.get("indicator"), 4096))]

    found, source = None, "indicator_graph"
    try:
        rows = _ask(session, "indicator_graph", "POST", "/intelligence/combined/lookup-indicators/v1", body={"indicators": [{"type": wanted, "value": value}]})
        found = own(rows) if own(rows) or not rows else None
    except ep.Problem as exc:
        if exc.http_status not in (400, 402, 403, 404):
            raise
    if found is None:
        source = "indicators"
        found = own(_ask(session, "indicators", "GET", "/intel/combined/indicators/v1", params={"filter": f"indicator:{fql_text(value)}", "limit": 10}))
    if not found:
        return {"lookup_status": "no_records", "note": ep.NOTES["no_records"].format("CrowdStrike")}
    return {"indicators": found, "answered_by": source}


def _report_reference(row: Dict[str, Any]) -> Dict[str, str]:
    """Title, date, type and link. The text of a report is never kept."""
    kind = row.get("type")
    return {"id": line(row.get("id"), 120), "title": line(row.get("name") or row.get("title"), 300), "type": line(kind.get("name") if isinstance(kind, dict) else kind, 80),
            "published": day(row.get("created_date")), "url": ep.portal_link(row.get("url"), "crowdstrike.com", "crowdstrike.mil")}


def _sandbox(row: Dict[str, Any]) -> Dict[str, Any]:
    runs = []
    for run in items(row.get("sandbox"), 10):
        if isinstance(run, dict):
            runs.append({"verdict": line(run.get("verdict"), 60), "threat_score": number(run.get("threat_score")), "environment": line(run.get("environment_description"), 120), "file_type": line(run.get("file_type"), 200),
                         "techniques": [{"id": line(t.get("attack_id"), 20), "tactic": line(t.get("tactic"), 80), "name": line(t.get("technique"), 200)} for t in items(run.get("mitre_attacks")) if isinstance(t, dict)],
                         "processes": [line(p.get("command_line") or p.get("name"), 1000) for p in items(run.get("processes"), 50) if isinstance(p, dict)],
                         "domains": [line(d.get("domain"), 253) for d in items(run.get("dns_requests")) if isinstance(d, dict)], "hosts": [line(h.get("address"), 45) for h in items(run.get("contacted_hosts")) if isinstance(h, dict)]})
    return {"id": line(row.get("id"), 120), "verdict": line(row.get("verdict"), 60), "created": day(row.get("created_timestamp")), "malware_families": words(row.get("malware_families") or row.get("malware_family")), "runs": runs}


def pivot(session: ep.Session, kind: str, ids: List[str], value: str = "") -> Dict[str, Any]:
    if any(not _ID_RE.fullmatch(i) for i in ids):
        raise ValueError("Invalid record ID.")
    if kind == "reports" and ids:
        rows = _ask(session, "reports", "GET", "/intel/entities/reports/v1", params={"ids": ids[:20]})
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


def probe(session: ep.Session) -> Dict[str, Any]:
    """One small request for each permission that MANTIS uses. A missing permission does not stop the others."""
    _token(session, renew=True)
    checks = (("indicators", "GET", "/intel/combined/indicators/v1", {"params": {"limit": 1}}), ("indicator_graph", "POST", "/intelligence/combined/lookup-indicators/v1", {"body": {"indicators": [{"type": "domain", "value": "example.com"}]}}),
              ("reports", "GET", "/intel/queries/reports/v1", {"params": {"limit": 1}}), ("sandbox", "GET", "/falconx/queries/reports/v1", {"params": {"limit": 1}}))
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
        session = ep.Session((str(user_id), PROVIDER), ep.credentials(user_id, PROVIDER))
        basic = base64.b64encode(f"{session['client_id']}:{session['client_secret']}".encode()).decode()
        session.request("", "POST", f"{_base(session)}/oauth2/revoke", headers={"Authorization": f"Basic {basic}"}, form={"token": saved[1]})
    except (ep.Problem, ep.NotConfigured, ep.NotEnabled):
        pass
