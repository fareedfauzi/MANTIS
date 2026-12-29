"""Adapters for infrastructure, exposure and assessment providers: SecurityTrails, Snusbase, LeakRadar, HackCheck, GrayhatWarfare, GitGuardian and Intruder.

Each function reads the documented fields of one answer into a small record. A field that the documentation does not name, a list where a
figure should be, or a text that looks like a leaked record ends the operation, and nothing of the answer is kept, logged or shown.
Mock answers in the tests follow the public documentation. No account was available, see docs/planning/provider-expansion/LIVE-ACCEPTANCE-GUIDE.md.
"""
from __future__ import annotations

import re
from types import SimpleNamespace
from typing import Any, Dict, List, NoReturn
from urllib.parse import parse_qs, quote, urlsplit

from enterprise_providers import GITGUARDIAN_REGIONS, Problem, Session, day, items, line, number, portal_link, problem

TEST_DOMAIN = "example.com"  # reserved by RFC 2606, for providers that can check a key only with a search


def _unexpected(session: Session) -> NoReturn:
    raise problem(session.provider, "unexpected")


def _count(session: Session, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        _unexpected(session)
    return value


def _only(session: Session, answer: Dict[str, Any], *names: str) -> None:
    """An answer with figures must not hold anything else. A provider that adds records to it is refused as a whole."""
    if set(answer) - set(names):
        _unexpected(session)


def _date(value: Any) -> str:
    text = day(value)
    return text if re.match(r"\d{4}-\d\d-\d\d", text) else ""


# ---- SecurityTrails ----
_ST = "https://api.securitytrails.com/v1"
DNS_TYPES = ("a", "aaaa", "mx", "ns", "soa", "txt")
_DNS_VALUE = {"a": "ip", "aaaa": "ip", "mx": "host", "ns": "nameserver", "soa": "email", "txt": "value"}


def _st_get(session: Session, capability: str, path: str, params: Any = None) -> Dict[str, Any]:
    return session.request(capability, "GET", _ST + path, headers={"APIKEY": session["api_key"], "Accept": "application/json"}, params=params)


def _st_values(kind: str, values: Any) -> List[Dict[str, Any]]:
    out = []
    for v in items(values, 200):
        if isinstance(v, dict) and (text := line(v.get(_DNS_VALUE[kind]), 2000)):
            shared = number(v.get({"a": "ip_count", "aaaa": "ip_count", "mx": "host_count", "ns": "nameserver_count", "soa": "email_count"}.get(kind, "")))
            out.append({"value": text, **({"priority": v["priority"]} if number(v.get("priority")) is not None else {}), **({"ttl": v["ttl"]} if number(v.get("ttl")) is not None else {}), **({"domains": shared} if shared is not None else {})})
    return out


def _st_lookup(session: Session, kind: str, value: str) -> Dict[str, Any]:
    """The DNS records that SecurityTrails calls current. MANTIS does not ask the name servers itself."""
    if kind != "domain":
        raise problem(session.provider, "no_records")
    answer = _st_get(session, "current_dns", f"/domain/{value}")
    current = answer.get("current_dns")
    if not isinstance(current, dict):
        raise problem(session.provider, "unavailable")
    records = [{"type": t.upper(), "first_seen": _date(current[t].get("first_seen")), "values": values} for t in DNS_TYPES if isinstance(current.get(t), dict) and (values := _st_values(t, current[t].get("values")))]
    return {"hostname": line(answer.get("hostname"), 253) or value, "current": records, "history_types": [t.upper() for t in DNS_TYPES]}


def _st_pivot(session: Session, pivot: str, kind: str, value: str, record: str, cursor: str) -> Dict[str, Any]:
    """One page of the DNS history of one record type, newest first as the provider sorts it."""
    record, page = record.lower(), int(cursor) if re.fullmatch(r"[1-9]\d{0,3}", cursor) else 1
    if kind != "domain" or record not in DNS_TYPES:
        raise problem(session.provider, "no_records")
    answer = _st_get(session, "dns_history", f"/history/{value}/dns/{record}", {"page": page})
    if not isinstance(answer.get("records"), list):
        raise problem(session.provider, "unavailable")
    rows = [{"type": record.upper(), "values": _st_values(record, r.get("values")), "first_seen": _date(r.get("first_seen")), "last_seen": _date(r.get("last_seen")), "organizations": [line(o, 200) for o in items(r.get("organizations"), 20) if line(o)]}
            for r in items(answer["records"], 200) if isinstance(r, dict)]
    pages = answer.get("pages") if isinstance(answer.get("pages"), int) else 1
    return {"items": rows, "page": page, "pages": pages, "cursor": str(page + 1) if page < pages else ""}


def _st_probe(session: Session) -> Dict[str, Any]:
    if _st_get(session, "", "/ping").get("success") is not True:
        raise problem(session.provider, "unavailable")
    try:
        usage = _st_get(session, "", "/account/usage")
    except Problem:  # the key works, only its quota is not known
        return {"quotas": []}
    used, allowed = number(usage.get("current_monthly_usage")), number(usage.get("allowed_monthly_usage"))
    return {"quotas": [{"name": "monthly", "used": used, "allowed": allowed}] if used is not None and allowed else []}


# ---- Leak indexes. They get an approved domain and answer with figures. ----
def _observation(kind: str, capability: str, metric: str, result: Dict[str, Any], partial: str = "") -> Dict[str, Any]:
    return {"type": kind, "capability": capability, "metric": metric, "result": result, "partial": partial}


_TABLE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.()& -]{0,119}")
SNUSBASE_METRIC = "Matches in provider index"


def _snusbase_check(session: Session, domain: str) -> List[Dict[str, Any]]:
    answer = session.request("domain_count", "POST", "https://api.snusbase.ge/data/count", headers={"Auth": session["api_key"], "Accept": "application/json"}, body={"terms": [domain], "types": ["_domain"], "include_results": True})
    _only(session, answer, "took", "size", "results")
    size, tables = _count(session, answer.get("size")), answer.get("results") or {}
    if not isinstance(tables, dict) or len(tables) > 5000 or not all(isinstance(name, str) and _TABLE.fullmatch(name) for name in tables):
        _unexpected(session)
    sources = sorted(({"name": name, "count": _count(session, count)} for name, count in tables.items()), key=lambda s: (-s["count"], s["name"]))
    partial = "" if sum(s["count"] for s in sources) == size else "The figures of the sources do not add up to the total that the provider states."
    return [_observation("index_matches", "domain_count", SNUSBASE_METRIC, {"figures": [{"label": SNUSBASE_METRIC, "count": size}], "sources": sources[:200], "source_total": len(sources)}, partial)]


def _snusbase_probe(session: Session) -> Dict[str, Any]:
    answer = session.request("domain_count", "POST", "https://api.snusbase.ge/data/count", headers={"Auth": session["api_key"], "Accept": "application/json"}, body={"terms": [TEST_DOMAIN], "types": ["_domain"], "include_results": False})
    _count(session, answer.get("size"))
    return {"message": "Snusbase accepted the key. The check used one request."}


_LR = "https://api.leakradar.io"
_GROUPS = (("employees_compromised", "Accounts of the domain"), ("customers_compromised", "Customer accounts"), ("third_parties_compromised", "Accounts at third parties"))


def _lr_get(session: Session, capability: str, path: str) -> Dict[str, Any]:
    return session.request(capability, "GET", _LR + path, headers={"Authorization": f"Bearer {session['api_key']}", "Accept": "application/json"})


def _leakradar_check(session: Session, domain: str) -> List[Dict[str, Any]]:
    """Two requests: the figures from stealer logs, and those from lists of address and password pairs. They count different things and are never added."""
    answer = _lr_get(session, "stealer_summary", f"/search/domain/{domain}")
    if any(isinstance(v, list) and v for v in answer.values()):
        _unexpected(session)
    if answer.get("blacklisted_value"):
        raise Problem("unsupported", "LeakRadar hides this domain because of a rule in your account, so its figures mean nothing.")
    out = [_observation("index_matches", "stealer_summary", "Compromised accounts in stealer logs", {"figures": [{"label": label, "count": _count(session, answer.get(field))} for field, label in _GROUPS]})]
    try:
        combo = _lr_get(session, "combolist_summary", f"/search/combolist/domain/{domain}/report")
    except Problem as exc:
        out[0]["partial"] = f"The combolist summary is missing. {'LeakRadar does not offer it to this account.' if exc.http_status == 404 else exc.note}"
        return out
    if combo.get("dataset") != "combolist" or any(isinstance(v, list) for v in combo.values()):
        _unexpected(session)
    out.append(_observation("index_matches", "combolist_summary", "Address and password pairs in combolists", {"figures": [{"label": "Pairs", "count": _count(session, combo.get("total_credentials"))}, {"label": "Different addresses, approximate", "count": _count(session, combo.get("unique_emails"))}],
                                                                                                                     "added_first": _date(combo.get("first_seen")), "added_last": _date(combo.get("last_seen"))}))
    return out


def _leakradar_probe(session: Session) -> Dict[str, Any]:
    daily = _lr_get(session, "", "/profile/usage").get("requests_daily")
    used, allowed = (number(daily.get(k)) for k in ("used", "limit")) if isinstance(daily, dict) else (None, None)
    return {"quotas": [{"name": "daily", "used": used, "allowed": allowed}] if used is not None and allowed else []}


def _hackcheck_check(session: Session, domain: str) -> List[Dict[str, Any]]:
    # The key is a part of the address. `Session.request` neither logs nor returns addresses.
    answer = session.request("domain_presence", "GET", f"https://api.hackcheck.io/search/check/{quote(session['api_key'], safe='')}/domain/{domain}", headers={"Accept": "application/json"})
    _only(session, answer, "found")
    if not isinstance(answer.get("found"), bool):
        _unexpected(session)
    return [_observation("index_presence", "domain_presence", "Domain present in provider index", {"present": answer["found"]})]


def _hackcheck_probe(session: Session) -> Dict[str, Any]:
    _hackcheck_check(session, TEST_DOMAIN)
    return {"message": "HackCheck accepted the key. The check used one request."}


# ---- GrayhatWarfare: whether a storage bucket of the organization is in the index ----
_GHW = "https://buckets.grayhatwarfare.com/api/v2"
_BUCKET = r"[a-z0-9][a-z0-9._-]{1,62}"
_STORES = (  # (type of the provider, address forms with the name of the bucket)
    ("aws", rf"(?:s3|s3a|s3n)://(?P<n>{_BUCKET})(?:/.*)?"), ("aws", rf"arn:aws[a-z-]*:s3:::(?P<n>{_BUCKET})(?:/.*)?"), ("gcp", rf"gs://(?P<n>{_BUCKET})(?:/.*)?"),
    ("aws", rf"(?P<n>{_BUCKET})\.s3(?:[.-][a-z0-9.-]+)?\.amazonaws\.com(?:\.cn)?(?:/.*)?"), ("aws", rf"s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/(?P<n>{_BUCKET})(?:/.*)?"),
    ("gcp", rf"(?P<n>{_BUCKET})\.storage\.googleapis\.com(?:/.*)?"), ("gcp", rf"storage\.googleapis\.com/(?P<n>{_BUCKET})(?:/.*)?"),
    ("dos", rf"(?P<n>{_BUCKET})\.[a-z0-9]+(?:\.cdn)?\.digitaloceanspaces\.com(?:/.*)?"), ("azure", r"(?P<n>[a-z0-9]{3,24})\.blob\.core\.windows\.net(?:/.*)?"), ("ali", rf"(?P<n>{_BUCKET})\.oss-[a-z0-9-]+\.aliyuncs\.com(?:/.*)?"))


def bucket_of(value: str) -> tuple:
    """(type or "", name of the bucket) of a cloud asset or of an address in the index. The name is empty when it is not a storage bucket."""
    text = re.sub(r"^https?://", "", value.strip().lower())
    for kind, form in _STORES:
        if match := re.fullmatch(form, text):
            return kind, match["n"]
    return ("", text) if re.fullmatch(r"[a-z0-9][a-z0-9._-]{2,62}", text) and "amazonaws" not in text else ("", "")


def _ghw_get(session: Session, capability: str, path: str, params: Any = None) -> Dict[str, Any]:
    return session.request(capability, "GET", _GHW + path, headers={"Authorization": f"Bearer {session['api_key']}", "Accept": "application/json"}, params=params)


def _grayhat_check(session: Session, asset: str) -> List[Dict[str, Any]]:
    """The provider searches a part of the name, so its answer can name buckets of others. Only the bucket with exactly this name is read."""
    kind, name = bucket_of(asset)
    if not name:
        raise Problem("unsupported", "This cloud asset does not name a storage bucket, so there is nothing to compare with the index.")
    answer = _ghw_get(session, "bucket_reference", "/buckets", {"keywords": name, "limit": 1000, **({"type": kind} if kind else {})})
    rows, meta = answer.get("buckets"), answer.get("meta") if isinstance(answer.get("meta"), dict) else {}
    if not isinstance(rows, list) or not all(isinstance(r, dict) for r in rows):
        _unexpected(session)
    own = []
    for r in rows:
        host = line(r.get("bucket"), 300).lower()
        theirs = bucket_of(host)
        if theirs[1] == name and (not kind or (theirs[0] or line(r.get("type"), 10)) == kind):
            own.append({"name": host, "store": line(r.get("type"), 10), "files": _count(session, r.get("fileCount"))})
    total, partial = number(meta.get("results")), ""
    if not own and total and total > len(rows):
        partial = "The provider has more buckets with a similar name than it returned, so this bucket could be among the rest."
    elif not kind and own:
        partial = "The asset states only a name. Another organization can use the same name at another cloud provider."
    return [_observation("storage_reference", "bucket_reference", "Owned storage listed in provider index", {"present": bool(own), "buckets": own[:20]}, partial)]


def _grayhat_probe(session: Session) -> Dict[str, Any]:
    if not isinstance(_ghw_get(session, "", "/stats").get("stats"), dict):
        raise problem(session.provider, "unavailable")
    return {"message": "GrayhatWarfare accepted the key."}


# ---- GitGuardian: incidents of owned repositories, never a secret, its hash, its place or a person ----
GG_PAGES = 10
_DETECTOR = re.compile(r"[\w .()/+&-]{1,80}")


def _gg_get(session: Session, capability: str, path: str, params: Any = None) -> Dict[str, Any]:
    return session.request(capability, "GET", f"https://{GITGUARDIAN_REGIONS[session['region']]}/v1{path}", headers={"Authorization": f"Token {session['api_key']}", "Accept": "application/json"}, params=params)


def _gg_pages(session: Session, path: str, params: Dict[str, Any], limit: int) -> tuple:
    """(rows, whether all were read). The next page is asked for with its cursor, never with the address in the answer."""
    rows: List[Dict[str, Any]] = []
    for _ in range(limit):
        found = _gg_get(session, "incidents", path, {**params, "per_page": 100}).get("data")
        if not isinstance(found, list) or not all(isinstance(r, dict) for r in found):
            _unexpected(session)
        rows += found
        follow = re.search(r"<([^>]*)>\s*;\s*rel=\"?next\"?", session.headers.get("link", ""))
        cursor = (parse_qs(urlsplit(follow[1]).query).get("cursor") or [""])[0] if follow else ""
        if not cursor:
            return rows, True
        params = {**params, "cursor": cursor}
    return rows, False


def repository_of(value: str) -> tuple:
    """(host or "", path) of a repository asset or address, in small letters."""
    text = re.sub(r"\.git$", "", re.sub(r"^(?:[a-z+]+://)?(?:[^@/]*@)?", "", value.strip().lower()).rstrip("/"))
    text = re.sub(r"^([a-z0-9.-]+\.[a-z]{2,}):(?!\d)", r"\1/", text)  # git@host:group/name
    first, _, rest = text.partition("/")
    return (first, rest) if "." in first and "/" in rest else ("", text)


def _gg_incident(session: Session, row: Dict[str, Any]) -> Dict[str, Any]:
    detector = row.get("detector") if isinstance(row.get("detector"), dict) else {}
    name = line(detector.get("display_name"), 80)
    status = line(row.get("status"), 20).upper()
    if not isinstance(row.get("id"), int) or status not in ("TRIGGERED", "ASSIGNED", "IGNORED", "RESOLVED"):
        _unexpected(session)
    dates = {k: _date(row.get(k)) for k in ("triggered_at", "ignored_at", "resolved_at")}
    reason = line(row.get("ignore_reason"), 40)
    exposure = row.get("public_exposure") if isinstance(row.get("public_exposure"), dict) else {}
    return {"id": row["id"], "detector": name if _DETECTOR.fullmatch(name) else "Secret", "category": line(detector.get("category"), 40) if _DETECTOR.fullmatch(line(detector.get("category"), 40)) else "", "status": status.lower(),
            "detected_at": dates["triggered_at"] or _date(row.get("date")), "updated_at": max(dates.values()) or _date(row.get("date")), "severity": line(row.get("severity"), 20).lower(), "validity": line(row.get("validity"), 20).lower(),
            "remediation": "resolved, secret revoked" if status == "RESOLVED" and row.get("secret_revoked") is True else "resolved" if status == "RESOLVED" else f"ignored{f', {reason.lower()}' if reason in ('test_credential', 'false_positive', 'low_risk', 'invalid') else ''}".replace("_", " ") if status == "IGNORED" else "open",
            "occurrences": number(row.get("occurrences_count")), "public": exposure.get("source_publicly_visible") is True, "due": _date(row.get("due_at")), "url": portal_link(row.get("gitguardian_url"), "gitguardian.com")}


def _gitguardian_fetch(session: Session, assets: List[str]) -> Dict[str, Any]:
    """For each repository its state and incidents. A repository that this workspace does not monitor is named as such."""
    out = []
    for asset in assets:
        host, path = repository_of(asset)
        sources, whole = _gg_pages(session, "/sources", {"search": path}, 3)
        same = [s for s in sources if isinstance(s.get("id"), int) and (repository_of(line(s.get("url"), 1000)) == (host, path) if host else path in (line(s.get("full_name"), 500).lower(), line(s.get("full_path"), 500).lower()))]
        if len(same) != 1:
            out.append({"asset": asset, "state": "ambiguous" if same else "not_monitored" if whole else "not_found", "incidents": [], "complete": False})
            continue
        rows, complete = _gg_pages(session, f"/sources/{same[0]['id']}/incidents/secrets", {"ordering": "-date"}, GG_PAGES)
        out.append({"asset": asset, "state": "monitored", "incidents": [_gg_incident(session, r) for r in rows], "complete": complete})
    return {"items": out}


def _gitguardian_probe(session: Session) -> Dict[str, Any]:
    token = _gg_get(session, "", "/api_tokens/self")
    if line(token.get("status")).lower() not in ("", "active"):
        raise problem(session.provider, "auth_error", 401)
    missing = [scope for scope in ("incidents:read", "sources:read") if scope not in items(token.get("scopes"), 200)]
    if missing:
        session.seen.append(("", 403))  # the token works, so the state of the connection has to say what is missing
        raise Problem("permission_denied", f"The GitGuardian token works but lacks {' and '.join(missing)}.", 403)
    return {"message": "GitGuardian accepted the token and it has the two scopes."}


# ---- Intruder: issues of completed scans. MANTIS cannot start a scan or change something there. ----
_IN = "https://api.intruder.io/v1"
IN_ISSUES = 100  # each issue needs one more request for the places where it was seen


def _in_get(session: Session, path: str, params: Any = None) -> Dict[str, Any]:
    return session.request("issues", "GET", _IN + path, headers={"Authorization": f"Bearer {session['api_key']}", "Accept": "application/json"}, params=params)


def _in_pages(session: Session, path: str, params: Dict[str, Any], limit: int) -> tuple:
    rows: List[Dict[str, Any]] = []
    while len(rows) < limit:
        size = min(100, limit - len(rows))
        answer = _in_get(session, path, {**params, "limit": size, "offset": len(rows)})
        found, total = answer.get("results"), answer.get("count")
        if not isinstance(found, list) or not isinstance(total, int) or not all(isinstance(r, dict) for r in found):
            _unexpected(session)
        rows += found
        if not found or len(rows) >= total or not answer.get("next"):
            return rows, len(rows) >= total
    return rows, False


_SNOOZED = {"ACCEPT_RISK": "risk accepted", "FALSE_POSITIVE": "false positive", "MITIGATING_CONTROLS": "mitigating controls"}


def _intruder_fetch(session: Session, hosts: List[str]) -> Dict[str, Any]:
    """Targets of the account that are among `hosts`, with their issues and what was fixed. Description, output and notes stay at the provider."""
    from aem.db import host_of
    wanted = set(hosts)
    targets, all_targets = _in_pages(session, "/targets/", {}, 2000)
    mine = [{"address": line(t.get("address"), 500), "host": host, "scanned_at": _date(t.get("last_scanned"))} for t in targets if (host := host_of(line(t.get("address"), 500))) in wanted]
    out: Dict[str, Any] = {"targets": mine, "issues": [], "fixed": [], "scan": None, "complete": all_targets, "limits": [] if all_targets else ["The account has more than 2,000 targets. Only the first were compared."]}
    if not mine:
        return out
    addresses = [t["address"] for t in mine]
    issues, whole = _in_pages(session, "/issues/", {"target_addresses": ",".join(addresses), "exclude_deleted_targets": "true"}, IN_ISSUES)
    if not whole:
        out["complete"] = False
        out["limits"].append(f"Intruder has more than {IN_ISSUES} issues for these assets. Only the first {IN_ISSUES} were read.")
    for issue in issues:
        if not isinstance(issue.get("id"), int):
            _unexpected(session)
        places, every = _in_pages(session, f"/issues/{issue['id']}/occurrences/", {"target_addresses": ",".join(addresses), "exclude_deleted_targets": "true"}, 500)
        if not every:
            out["complete"] = False
            out["limits"].append(f"Issue {issue['id']} has more than 500 places. Only the first were read.")
        base = {"issue": issue["id"], "title": line(issue.get("title"), 300), "severity": line(issue.get("severity"), 20).lower(), "category": line(issue.get("vulnerability_category"), 80), "remediation": line(issue.get("remediation"), 4000), "cvss": number(issue.get("cvss_score"))}
        for p in places:
            if (host := host_of(line(p.get("target"), 500))) not in wanted or not isinstance(p.get("occurrence_id"), int):
                continue
            state = "open"
            if p.get("snoozed") is True:
                state = f"snoozed, {_SNOOZED.get(p.get('snooze_reason'), 'no reason given')}" + (f" until {until}" if (until := _date(p.get("snooze_until"))) else "")
            out["issues"].append({**base, "occurrence": p["occurrence_id"], "host": host, "port": p["port"] if isinstance(p.get("port"), int) and 0 < p["port"] < 65536 else None, "first_seen": _date(p.get("first_seen_at")), "scanned_at": _date(p.get("target_last_scanned_at")),
                                  "cves": [c.upper() for c in items(p.get("cves"), 20) if isinstance(c, str) and re.fullmatch(r"(?i)CVE-\d{4}-\d{4,19}", c)], "status": state})
    fixed, whole = _in_pages(session, "/occurrences/fixed/", {"exclude_deleted_targets": "true"}, 300)
    if not whole:
        out["limits"].append("Only the first 300 fixed issues of the account were compared.")
    out["fixed"] = [{"occurrence": f["occurrence_id"], "host": host, "fixed_at": _date(f.get("remediated_at"))} for f in fixed if isinstance(f.get("occurrence_id"), int) and (host := host_of(line(f.get("affected_host"), 500))) in wanted]
    scans, _ = _in_pages(session, "/scans/", {"status": "completed"}, 100)
    newest = max((s for s in scans if isinstance(s.get("id"), int)), key=lambda s: _date(s.get("created_at")), default=None)
    if newest:
        scan = _in_get(session, f"/scans/{newest['id']}/")
        covers = {host_of(line(a, 500)) for a in items(scan.get("target_addresses"), 5000)} & wanted
        out["scan"] = {"id": newest["id"], "type": line(newest.get("scan_type"), 60), "completed_at": _date(scan.get("completed_time")), "covers": len(covers)}
    return out


def _intruder_probe(session: Session) -> Dict[str, Any]:
    session.request("", "GET", _IN + "/health/", headers={"Authorization": f"Bearer {session['api_key']}", "Accept": "application/json"})
    return {"message": "Intruder accepted the token. Whether it may read issues shows with the first fetch."}  # the answer names a person, so nothing of it is shown


# PIVOTS and `lookup` as in the adapters for threat intelligence. `check` gets one asset, `fetch` several.
ADAPTERS = {"securitytrails": SimpleNamespace(probe=_st_probe, lookup=_st_lookup, pivot=_st_pivot, PIVOTS=("history",)), "snusbase": SimpleNamespace(probe=_snusbase_probe, check=_snusbase_check), "leakradar": SimpleNamespace(probe=_leakradar_probe, check=_leakradar_check),
            "hackcheck": SimpleNamespace(probe=_hackcheck_probe, check=_hackcheck_check), "grayhatwarfare": SimpleNamespace(probe=_grayhat_probe, check=_grayhat_check), "gitguardian": SimpleNamespace(probe=_gitguardian_probe, fetch=_gitguardian_fetch),
            "intruder": SimpleNamespace(probe=_intruder_probe, fetch=_intruder_fetch)}
