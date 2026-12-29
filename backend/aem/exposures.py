"""What external providers answer about approved assets. A person starts every request, and only for assets that the profile covers.

Leak and storage indexes give figures or a yes or no. They are kept as dated observations, visible only to accounts that may use the same
credentials. GitGuardian and Intruder describe problems of the organization's own workspace. Their reports go through the same way as an
imported assessment and become findings with the status "new". Nothing here confirms a finding, and a figure of zero proves nothing.
"""
from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from typing import Any, Callable, Dict, List

import enterprise_providers as ep
import external_providers as external

from . import findings, imports, inventory
from .db import Conflict, NotFound, age_days, audit, connect, host_of, in_scope, loads, moment, now, organization, user_name

SCHEMA_VERSION = 1
STALE_DAYS = 30
OWN = ("owned", "subsidiary")
# type of an observation -> its name on the page
TYPES = {"index_matches": "Matches in a leak index", "index_presence": "Presence in a leak index", "storage_reference": "Storage in a public index", "remediation_summary": "Incident summary of a workspace"}
STATUSES = ("new", "confirmed", "dismissed")
# asset types, how many assets one request may name, the tab with the results, the use of quota for one asset
PROVIDERS: Dict[str, Dict[str, Any]] = {
    "snusbase": {"assets": ("domain",), "most": 10, "area": "leaks", "cost": "one request for each domain", "gives": "Number of matches in the index and the number for each source. No record is requested."},
    "leakradar": {"assets": ("domain",), "most": 10, "area": "leaks", "cost": "two requests for each domain", "gives": "Figures from stealer logs and from combolists, shown apart. No record is requested."},
    "hackcheck": {"assets": ("domain",), "most": 10, "area": "leaks", "cost": "one request for each domain", "gives": "Whether the domain is in the index. HackCheck has no figures or dates for this."},
    "grayhatwarfare": {"assets": ("cloud",), "most": 10, "area": "leaks", "cost": "one request for each storage bucket", "gives": "Whether the bucket is in the index and its number of files. File names and content are never requested."},
    "gitguardian": {"assets": ("repo",), "most": 25, "area": "leaks", "cost": "at least two requests for each repository", "gives": "Incidents of your workspace without the secret, its place in the code or names of people."},
    "intruder": {"assets": ("domain", "ip", "webapp"), "most": 200, "area": "scanner", "cost": "about five requests, and one more for each issue, up to 100 issues", "gives": "Issues of completed scans with severity, CVE numbers and dates. MANTIS cannot start a scan there."},
}
LABEL = {name: ep.PROVIDERS[name]["label"] for name in PROVIDERS}
_READ = ("complete", "partial")
_STOP = ("rate_limited", "auth_error", "permission_denied", "capability_unavailable", "not_configured", "not_enabled")  # the next asset would get the same answer


def _spec(provider: str) -> Dict[str, Any]:
    if provider not in PROVIDERS:
        raise ValueError("Choose a valid provider.")
    return PROVIDERS[provider]


def _problem_of(org: Dict[str, Any], asset: Dict[str, Any], provider: str) -> str:
    """Why this asset may not be sent to the provider, or an empty text."""
    if asset["type"] not in PROVIDERS[provider]["assets"]:
        return "The provider has no answer for this type of asset."
    if asset["approval"] != "approved" or asset["ownership"] not in OWN:
        return "Only approved assets of the organization or its subsidiaries can be checked."
    # The owner of the profile decides which domains and networks belong to it. Without this, an analyst could add any domain and look it up.
    if asset["type"] in ("domain", "ip", "webapp") and not in_scope(org, asset["type"], asset["value"]):
        return "The profile does not name the domain or network of this asset."
    return ""


def _eligible(db, org: Dict[str, Any], provider: str) -> List[Dict[str, Any]]:
    kinds = PROVIDERS[provider]["assets"]
    rows = db.execute(f"SELECT id, type, value, approval, ownership FROM aem_assets WHERE org_id=? AND approval='approved' AND type IN ({','.join('?' * len(kinds))}) ORDER BY type, value", (org["id"], *kinds))
    return [dict(r) for r in rows if not _problem_of(org, dict(r), provider)]


def _marks(values: Any) -> str:
    return ",".join("?" * len(values))


def _scopes(user: Dict[str, Any]) -> Dict[str, List[str]]:
    return {name: ep.credential_scopes(str(user["id"]), name) for name in PROVIDERS}


def _visible(user: Dict[str, Any]) -> tuple:
    """(SQL condition, values) for the observations that this account may read."""
    names = [scope for scopes in _scopes(user).values() for scope in scopes]
    return f"x.credential_scope IN ({_marks(names)})", names


def providers(org_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """Each provider with its state for this account, the assets it can be asked about and the last checks. Sends no request."""
    states = {row["provider"]: row for row in ep.status(str(user["id"])) if row["provider"] in PROVIDERS}
    scopes = _scopes(user)
    out = []
    with connect() as db:
        org = organization(db, org_id, user)
        for name, spec in PROVIDERS.items():
            assets = _eligible(db, org, name)
            checks = {r["asset_id"]: dict(r) for r in db.execute(f"SELECT asset_id, state, note, checked_at, checked_by FROM aem_exposure_checks WHERE org_id=? AND provider=? AND credential_scope IN ({_marks(scopes[name])}) ORDER BY checked_at", (org_id, name, *scopes[name]))}
            answered = {r[0] for r in db.execute(f"SELECT DISTINCT asset_id FROM aem_exposures WHERE org_id=? AND provider=? AND credential_scope IN ({_marks(scopes[name])})", (org_id, name, *scopes[name]))}  # a later failure does not undo an answer
            seen = [checks.get(a["id"]) for a in assets]
            out.append({"provider": name, "label": LABEL[name], "area": spec["area"], "gives": spec["gives"], "cost": spec["cost"], "asset_types": spec["assets"], "most": spec["most"], "state": ep.external_state(states[name]), "source": states[name]["source"], "retry_seconds": states[name]["retry_seconds"],
                        "assets": [{"id": a["id"], "type": a["type"], "value": a["value"], "check": checks.get(a["id"])} for a in assets], "checked": sum(a["id"] in answered or c is not None and c["state"] in _READ for a, c in zip(assets, seen)), "failed": sum(c is not None and c["state"] not in _READ for c in seen),
                        "last_checked": max((c["checked_at"] for c in seen if c), default="")})
    return {"items": out}


# ---- Requests ----
def check(org_id: int, provider: str, asset_ids: List[int], user: Dict[str, Any]) -> Dict[str, Any]:
    """Asks one provider about the chosen assets. Rights and scope are checked before the request and again before the answer is saved."""
    spec = _spec(provider)
    wanted = list(dict.fromkeys(asset_ids))
    if not wanted or len(wanted) > spec["most"]:
        raise ValueError(f"Choose 1 to {spec['most']} assets for {LABEL[provider]}.")
    with connect() as db:
        assets = _chosen(db, org_id, provider, wanted, user)
    adapter = external.ADAPTERS[provider]
    if hasattr(adapter, "fetch"):
        return _fetch(org_id, provider, assets, adapter.fetch, user)
    results: List[Dict[str, Any]] = []
    for asset in assets:
        if results and results[-1]["state"] in _STOP:
            results.append({"asset": asset["value"], "state": "not_asked", "note": "Not asked, because the request before it was refused."})
            continue
        answer, scope = _ask(provider, asset["value"], lambda session: {"items": adapter.check(session, asset["value"])}, user)
        results.append({"asset": asset["value"], **_save(org_id, provider, asset, answer, scope, user)})
    return {"provider": provider, "results": results, "import_id": None}


def _chosen(db, org_id: int, provider: str, wanted: List[int], user: Dict[str, Any]) -> List[Dict[str, Any]]:
    org = organization(db, org_id, user)
    rows = [dict(r) for r in db.execute(f"SELECT id, type, value, approval, ownership FROM aem_assets WHERE org_id=? AND id IN ({_marks(wanted)}) ORDER BY value", (org_id, *wanted))]
    if len(rows) != len(wanted):
        raise NotFound("This asset does not exist.")
    for row in rows:
        if problem := _problem_of(org, row, provider):
            raise ValueError(f"{row['value']}: {problem}")
    return rows


def _ask(provider: str, subject: str, fetch: Callable, user: Dict[str, Any], **options: Any) -> tuple:
    """(answer, credential scope). The scope belongs to the credentials that sent the request."""
    used = {"scope": ""}

    def run(session: ep.Session) -> Dict[str, Any]:
        used["scope"] = _scope_of(session)
        return {**fetch(session), "_scope": used["scope"]}
    answer = ep.answer(user, provider, "aem", subject, run, **options)
    if not answer.get("lookup_status"):
        return answer, answer["_scope"]
    if answer["lookup_status"] == "no_records":  # these requests have no documented "not found", so it says nothing about the asset
        answer = {**answer, "lookup_status": "unavailable", "note": f"{LABEL[provider]} did not find the address of this request. Nothing is known about the asset."}
    return answer, used["scope"] or next(iter(ep.credential_scopes(str(user["id"]), provider)), "")


def _scope_of(session: ep.Session) -> str:
    import auth_service
    return auth_service.credential_scope("shared" if session.source == "shared" else session.owner[0], session.provider, json.dumps(dict(session), sort_keys=True))


def _note_check(db, org_id: int, asset_id: int, provider: str, scope: str, state: str, note: str, user: Dict[str, Any]) -> None:
    if scope:
        db.execute("INSERT INTO aem_exposure_checks VALUES(?,?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET state=excluded.state, note=excluded.note, checked_at=excluded.checked_at, checked_by=excluded.checked_by", (asset_id, org_id, provider, scope, state, note[:500], now(), user_name(user)))


def _save(org_id: int, provider: str, asset: Dict[str, Any], answer: Dict[str, Any], scope: str, user: Dict[str, Any]) -> Dict[str, Any]:
    failed = answer.get("lookup_status")
    with connect(write=True) as db:
        _chosen(db, org_id, provider, [asset["id"]], user)
        if failed:
            _note_check(db, org_id, asset["id"], provider, scope, "failed", answer["note"], user)
            return {"state": failed, "note": answer["note"]}
        when, partial = answer["_provenance"]["collected_at"], any(o["partial"] for o in answer["items"])
        for found in answer["items"]:
            _observe(db, org_id, asset["id"], provider, found, scope, when, user)
        _note_check(db, org_id, asset["id"], provider, scope, "partial" if partial else "complete", next((o["partial"] for o in answer["items"] if o["partial"]), ""), user)
        audit(db, org_id, user, "checked", provider, asset["id"])
    return {"state": "partial" if partial else "complete", "note": next((o["partial"] for o in answer["items"] if o["partial"]), "")}


def _observe(db, org_id: int, asset_id: int, provider: str, found: Dict[str, Any], scope: str, when: str, user: Dict[str, Any]) -> None:
    """An answer that came from memory again has the same time and adds no row."""
    from .db import new_id
    if db.execute("SELECT 1 FROM aem_exposures WHERE asset_id=? AND provider=? AND capability=? AND credential_scope=? AND retrieved_at=?", (asset_id, provider, found["capability"], scope, when)).fetchone():
        return
    db.execute("INSERT INTO aem_exposures(id, org_id, asset_id, provider, capability, type, metric, result, partial, schema_version, credential_scope, observed_at, retrieved_at, retrieved_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
               (new_id(db, "aem_exposures"), org_id, asset_id, provider, found["capability"], found["type"], found["metric"], json.dumps(found["result"]), found["partial"], SCHEMA_VERSION, scope, moment(when), when, user_name(user)))


# ---- GitGuardian and Intruder: an assessment that is read over the API instead of from a file ----
def _fetch(org_id: int, provider: str, assets: List[Dict[str, Any]], fetch: Callable, user: Dict[str, Any]) -> Dict[str, Any]:
    names = {a["value"]: a["id"] for a in assets}
    hosts: Dict[str, Dict[str, Any]] = {}
    for a in assets:  # a web application and its domain can have the same host; the domain or address then takes the report
        host = host_of(a["value"]) if a["type"] == "webapp" else a["value"]
        if host not in hosts or hosts[host]["type"] == "webapp":
            hosts[host] = a
    subject = sorted(hosts) if provider == "intruder" else sorted(names)
    answer, scope = _ask(provider, ep.digest_text(subject), lambda session: fetch(session, subject), user, cache_seconds=0)
    failed = answer.get("lookup_status")
    with connect(write=True) as db:
        _chosen(db, org_id, provider, list(names.values()), user)
        if failed:
            for asset in assets:
                _note_check(db, org_id, asset["id"], provider, scope, "failed", answer["note"], user)
            return {"provider": provider, "results": [{"asset": "", "state": failed, "note": answer["note"]}], "import_id": None}
        org, when = organization(db, org_id, user), answer["_provenance"]["collected_at"]
        when = moment(when)
        digest = hashlib.sha256(json.dumps([time.time_ns(), subject, scope]).encode()).hexdigest()
        import_id = db.execute("INSERT INTO aem_imports(org_id, format, filename, sha256, imported_by, imported_at, name, tool) VALUES(?,?,?,?,?,?,?,?)",
                               (org_id, provider, f"{LABEL[provider]} API", digest, user_name(user), now(), f"{LABEL[provider]}, {when[:16].replace('T', ' ')} UTC", LABEL[provider])).lastrowid
        stats: Counter = Counter()
        read = _read_incidents if provider == "gitguardian" else _read_issues
        results, limits, covered, times = read(db, org, answer, import_id, names if provider == "gitguardian" else hosts, scope, when, stats, user)
        touched = stats.pop("_findings", {})
        missing = findings.mark_not_observed(db, org_id, import_id, set(covered), set(touched), lambda row: row["last_seen"] < covered[row["asset_id"]]) if covered else {"not seen": [], "not covered": []}
        rows = [*touched.items(), *((i, "not_seen") for i in missing["not seen"]), *((i, "not_covered") for i in missing["not covered"])]
        db.executemany("INSERT INTO aem_import_findings VALUES(?,?,?)", [(import_id, i, what) for i, what in rows])
        states = Counter(touched.values())
        summary = {**{k: v for k, v in stats.items() if v}, "assets": len(covered), "new findings": states["new"], "known findings": states["known"], "reopened findings": states["reopened"], "not seen again": len(missing["not seen"])}
        scan = answer.get("scan")
        db.execute("UPDATE aem_imports SET stats=?, coverage=?, started_at=?, finished_at=? WHERE id=?", (json.dumps(summary), json.dumps({"assets": len(covered), "limits": limits, "tools": [LABEL[provider]], **({"scan": scan} if scan else {})}), min(times, default=when), max(times, default=when), import_id))
        by_value = {a["value"]: a["id"] for a in assets}
        for r in results:
            _note_check(db, org_id, by_value[r["asset"]], provider, scope, r["state"], r["note"], user)
        audit(db, org_id, user, "fetched", provider, import_id, assets=len(assets))
    from .relevance import snapshot
    snapshot(org_id, user)
    return {"provider": provider, "results": results, "import_id": import_id, "stats": summary, "limits": limits}


def _report(db, org: Dict[str, Any], asset_id: int, stats: Counter, tool: str, print_: str, note: int, seen: str, event: str, **fields: Any) -> None:
    """Adds an open report to its finding. A finding that somebody resolved here opens again only when the provider saw it later than that.
    That the provider still lists it is not enough, because closing it there is a separate step."""
    known = db.execute("SELECT f.id, f.status, f.closed_at FROM aem_finding_sources s JOIN aem_findings f ON f.id=s.finding_id WHERE s.org_id=? AND s.tool=? AND s.fingerprint=?", (org["id"], tool, print_)).fetchone()
    if known and known["status"] == "resolved" and event <= known["closed_at"]:
        _attach(db, known["id"], note)
        stats.setdefault("_findings", {}).setdefault(known["id"], "known")
        stats["resolved here, open at the provider"] += 1
        return
    imports._finding(db, org, asset_id, stats, tool, print_, note, seen, **fields)


def _attach(db, finding_id: int, note: int) -> None:
    known = json.loads(db.execute("SELECT evidence FROM aem_findings WHERE id=?", (finding_id,)).fetchone()[0])
    db.execute("UPDATE aem_findings SET evidence=?, updated_at=? WHERE id=?", (json.dumps([*known[-49:], note]), now(), finding_id))


def _closed_there(db, org_id: int, stats: Counter, tool: str, prefix: str, note: Callable) -> bool:
    """The provider says that the problem is closed. The finding gets this as evidence and keeps its state, because nobody here verified it."""
    rows = db.execute("SELECT finding_id FROM aem_finding_sources WHERE org_id=? AND tool=? AND (fingerprint=? OR substr(fingerprint, 1, ?)=?)", (org_id, tool, prefix, len(prefix) + 1, f"{prefix}:")).fetchall()
    for row in rows:
        _attach(db, row["finding_id"], note())
        stats.setdefault("_findings", {}).setdefault(row["finding_id"], "known")
    return bool(rows)


_REPOSITORY = {"not_monitored": "This GitGuardian workspace does not monitor the repository.", "not_found": "The repository was not among the first 300 matches. Use its complete address as the asset.",
               "ambiguous": "Several sources have this name. Use the complete address of the repository as the asset."}


def _read_incidents(db, org: Dict[str, Any], answer: Dict[str, Any], import_id: int, names: Dict[str, int], scope: str, when: str, stats: Counter, user: Dict[str, Any]) -> tuple:
    results, covered, limits, tool = [], {}, ["Incidents only. GitGuardian reports what its detectors know, so none is no proof that a repository holds no secret."], LABEL["gitguardian"]
    for repo in answer["items"]:
        asset_id = names[repo["asset"]]
        if repo["state"] != "monitored":
            results.append({"asset": repo["asset"], "state": repo["state"], "note": _REPOSITORY[repo["state"]]})
            continue
        counts: Counter = Counter()
        inventory.observe(db, org["id"], asset_id, tool, "check", f"GitGuardian listed {len(repo['incidents'])} incidents of this repository", when, {}, import_id)
        for i in repo["incidents"]:
            stats["results"] += 1
            counts["open" if i["status"] in ("triggered", "assigned") else i["status"]] += 1
            text = f"GitGuardian incident {i['id']}: {i['detector']}, {i['remediation']} at the provider"
            detail = {k: v for k, v in {"incident": i["id"], "repository": repo["asset"], "category": i["category"], "provider_status": i["status"], "provider_remediation": i["remediation"], "provider_severity": i["severity"], "validity": i["validity"].replace("_", " "), "detected_at": i["detected_at"], "updated_at": i["updated_at"],
                                        "due": i["due"], "occurrences": i["occurrences"], "public_repository": "yes" if i["public"] else "", "url": i["url"]}.items() if v not in ("", None)}
            note = lambda: inventory.observe(db, org["id"], asset_id, tool, "check", text, when, detail, import_id)
            key = f"incident:{asset_id}:{i['id']}"
            if i["status"] in ("ignored", "resolved"):
                if not _closed_there(db, org["id"], stats, tool, key, note):
                    stats["closed at the provider, not added"] += 1
                continue
            _report(db, org, asset_id, stats, tool, key, note(), when, moment(i["updated_at"]) or when, category="secret_exposure", title=f"{i['detector']} in the code, GitGuardian incident {i['id']}", severity=i["severity"] if i["severity"] in findings.SEVERITIES else "medium", first=moment(i["detected_at"]),
                    action="Revoke the secret at its service, issue a new one, and then remove it from the code.")
        partial = "" if repo["complete"] else f"Only the newest {external.GG_PAGES * 100} incidents were read."
        if repo["complete"]:
            covered[asset_id] = when
        else:
            limits.append(f"{repo['asset']}: {partial}")
        _observe(db, org["id"], asset_id, "gitguardian", {"type": "remediation_summary", "capability": "incidents", "metric": "Incidents in the GitGuardian workspace", "partial": partial,
                                                          "result": {"figures": [{"label": label, "count": counts[k]} for k, label in (("open", "Open"), ("resolved", "Resolved at the provider"), ("ignored", "Ignored at the provider"))]}}, scope, answer["_provenance"]["collected_at"], user)
        results.append({"asset": repo["asset"], "state": "partial" if partial else "complete", "note": partial})
    return results, limits, covered, [when]


def _read_issues(db, org: Dict[str, Any], answer: Dict[str, Any], import_id: int, hosts: Dict[str, Dict[str, Any]], scope: str, when: str, stats: Counter, user: Dict[str, Any]) -> tuple:
    tool, limits, scan = LABEL["intruder"], ["Intruder lists what its completed scans found. The date of an asset is the time of its last scan, not of this request.", *answer["limits"]], answer["scan"]
    if scan:
        about = ", ".join(str(part) for part in (scan["id"], scan["type"].replace("_", " "), scan["completed_at"][:10]) if part)
        limits.append(f"Newest completed scan: {about}. It covered {scan['covers']} of the chosen assets.")
    scanned: Dict[str, str] = {}
    for t in answer["targets"]:
        if t["scanned_at"]:
            scanned[t["host"]] = max(scanned.get(t["host"], ""), moment(t["scanned_at"]))
    for host, stamp in scanned.items():
        inventory.observe(db, org["id"], hosts[host]["id"], tool, "scan", f"Scanned by Intruder, {sum(i['host'] == host for i in answer['issues'])} places with an issue", stamp, {}, import_id)
    for i in answer["issues"]:
        stats["results"] += 1
        asset, title, about_secret = hosts[i["host"]], imports.redact(i["title"])[:300] or f"Intruder issue {i['issue']}", bool(imports._ABOUT_SECRET.search(i["title"]))
        seen = moment(i["scanned_at"]) or scanned.get(i["host"]) or when
        severity = i["severity"] if i["severity"] in findings.SEVERITIES else imports._WORDS.get(i["severity"], "medium")
        detail = {k: v for k, v in {"issue": i["issue"], "occurrence": i["occurrence"], "category": imports.redact(i["category"]), "provider_status": i["status"], "provider_severity": i["severity"], "cvss": i["cvss"], "first_seen": i["first_seen"], "scan": scan["id"] if scan else "", "scan_date": i["scanned_at"]}.items() if v not in ("", None)}
        place = f" on port {i['port']}" if i["port"] else ""
        text = f"{title}{place}, {i['status']} at the provider"
        for cve in i["cves"] or [""]:
            note = inventory.observe(db, org["id"], asset["id"], tool, "check", text, seen, {**detail, **({"cve": cve} if cve else {})}, import_id)
            if severity == "info" and not cve:
                stats["information only"] += 1
                continue
            low = f"{title} {i['category']}".lower()
            _report(db, org, asset["id"], stats, tool, f"occurrence:{i['occurrence']}:{cve}", note, seen, seen, category="vulnerability" if cve else "tls_weakness" if any(w in low.split() for w in ("tls", "ssl", "certificate")) else "configuration_weakness", cve=cve, title=title,
                    severity=severity, port=i["port"], action="" if about_secret else imports.excerpt(i["remediation"]), first=moment(i["first_seen"]))
    open_now = {i["occurrence"] for i in answer["issues"]}
    for f in answer["fixed"]:
        stamp = moment(f["fixed_at"]) or when
        if f["occurrence"] not in open_now and _closed_there(db, org["id"], stats, tool, f"occurrence:{f['occurrence']}", lambda: inventory.observe(db, org["id"], hosts[f["host"]]["id"], tool, "check", "Intruder does not find this issue any more", stamp, {"occurrence": f["occurrence"], "provider_status": "fixed", "remediated_at": f["fixed_at"]}, import_id)):
            stats["fixed at the provider"] += 1
    results = []
    known = {t["host"] for t in answer["targets"]}
    for host, asset in hosts.items():
        state = "not_monitored" if host not in known else "partial" if not answer["complete"] else "complete"
        results.append({"asset": asset["value"], "state": state, "note": "This Intruder account has no target with this address." if state == "not_monitored" else "Not all issues were read." if state == "partial" else "" if host in scanned else "The target exists, but it was not scanned yet."})
    covered = {hosts[h]["id"]: stamp for h, stamp in scanned.items()} if answer["complete"] else {}
    return results, limits, covered, list(scanned.values())


# ---- Reading and review ----
_SELECT = "SELECT x.*, a.value AS asset, a.type AS asset_type FROM aem_exposures x JOIN aem_assets a ON a.id=x.asset_id"


def _total(result: Dict[str, Any]) -> int | None:
    """The first figure of an answer, or None. Two figures of one answer count different things and are never added."""
    return result["figures"][0]["count"] if result.get("figures") else None


def _shown(db, row: Any) -> Dict[str, Any]:
    out = loads(row, "result", "cases")
    same = db.execute("SELECT id, result, retrieved_at FROM aem_exposures WHERE asset_id=? AND provider=? AND capability=? AND metric=? AND schema_version=? AND credential_scope=? AND (retrieved_at, id)<(?, ?) ORDER BY retrieved_at DESC, id DESC LIMIT 1",
                      tuple(out[k] for k in ("asset_id", "provider", "capability", "metric", "schema_version", "credential_scope", "retrieved_at", "id"))).fetchone()
    out["previous"] = {**loads(same, "result")} if same else None
    out["zero"] = _is_zero(out["result"])
    out["stale"] = age_days(out["retrieved_at"]) > STALE_DAYS
    out["provider_label"], out["type_label"] = LABEL.get(out["provider"], out["provider"]), TYPES.get(out["type"], out["type"])
    del out["credential_scope"]
    return out


def _is_zero(result: Dict[str, Any]) -> bool:
    return not result["present"] if "present" in result else all(f["count"] == 0 for f in result.get("figures", []))


def observations(org_id: int, user: Dict[str, Any], provider: str = "", type: str = "", asset_id: int = 0, since: str = "", until: str = "", status: str = "", latest: bool = False, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    """Observations that this account may read, newest first. `latest` keeps only the last one of each question."""
    if provider and provider not in PROVIDERS or type and type not in TYPES or status and status not in STATUSES:
        raise ValueError("Choose a valid filter.")
    condition, values = _visible(user)
    where, given = ["x.org_id=?", "a.approval<>'excluded'"], [org_id]
    for column, value in (("x.provider", provider), ("x.type", type), ("x.asset_id", asset_id), ("x.status", status)):
        if value:
            where.append(f"{column}=?")
            given.append(value)
    for sign, value, label in ((">=", since, "from"), ("<=", until, "to")):
        if text := findings._day(value, f"The date \"{label}\""):
            where.append(f"substr(x.retrieved_at, 1, 10){sign}?")
            given.append(text)
    if latest:
        where.append("NOT EXISTS (SELECT 1 FROM aem_exposures y WHERE y.asset_id=x.asset_id AND y.provider=x.provider AND y.capability=x.capability AND y.credential_scope=x.credential_scope AND (y.retrieved_at, y.id)>(x.retrieved_at, x.id))")
    with connect() as db:
        organization(db, org_id, user)
        rows = db.execute(f"{_SELECT} WHERE {' AND '.join(where)} AND {condition} ORDER BY x.retrieved_at DESC, x.id DESC", (*given, *values)).fetchall()
        hidden = db.execute(f"SELECT COUNT(*) FROM aem_exposures x WHERE x.org_id=? AND NOT ({condition})", (org_id, *values)).fetchone()[0]
        return {"items": [_shown(db, r) for r in rows[offset:offset + limit]], "total": len(rows), "hidden": hidden, "types": TYPES}


def _row(db, org_id: int, item_id: int, user: Dict[str, Any]) -> Any:
    condition, values = _visible(user)
    organization(db, org_id, user)
    row = db.execute(f"{_SELECT} WHERE x.id=? AND x.org_id=? AND {condition}", (item_id, org_id, *values)).fetchone()
    if not row:
        raise NotFound("This observation does not exist, or it was read with credentials that you cannot use.")
    return row


def observation(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    with connect() as db:
        row = _row(db, org_id, item_id, user)
        out = _shown(db, row)
        out["history"] = [{**loads(r, "result")} for r in db.execute("SELECT id, result, retrieved_at, partial, status FROM aem_exposures WHERE asset_id=? AND provider=? AND capability=? AND metric=? AND schema_version=? AND credential_scope=? ORDER BY retrieved_at DESC, id DESC LIMIT 100",
                                                                     tuple(row[k] for k in ("asset_id", "provider", "capability", "metric", "schema_version", "credential_scope")))]
        out["last_check"] = next((dict(r) for r in db.execute("SELECT state, note, checked_at, checked_by FROM aem_exposure_checks WHERE asset_id=? AND provider=? AND credential_scope=?", (row["asset_id"], row["provider"], row["credential_scope"]))), None)
        return out


def decide(org_id: int, item_id: int, status: str, note: str, user: Dict[str, Any]) -> Dict[str, Any]:
    if status not in STATUSES:
        raise ValueError(f"Choose {', '.join(STATUSES)}.")
    with connect(write=True) as db:
        before = _row(db, org_id, item_id, user)["status"]
        reviewed = status != "new"
        db.execute("UPDATE aem_exposures SET status=?, note=?, reviewed_by=?, reviewed_at=? WHERE id=?", (status, note.strip()[:2000], user_name(user) if reviewed else "", now() if reviewed else "", item_id))
        audit(db, org_id, user, status if reviewed else "reopened", "exposure", item_id, before=before)
    return observation(org_id, item_id, user)


def delete(org_id: int, item_id: int, user: Dict[str, Any]) -> None:
    with connect(write=True) as db:
        row = _row(db, org_id, item_id, user)
        db.execute("DELETE FROM aem_exposures WHERE id=?", (item_id,))
        audit(db, org_id, user, "deleted", "exposure", item_id, provider=row["provider"])


_FINDING = {"index_matches": ("credential_exposure", "{} lists leaked data for {}", "Find out which accounts are concerned in an approved way, reset their passwords and require a second factor."),
            "index_presence": ("credential_exposure", "{} lists leaked data for {}", "Find out which accounts are concerned in an approved way, reset their passwords and require a second factor."),
            "storage_reference": ("directory_exposure", "{} lists the storage bucket {}", "Check in the cloud account whether the bucket is public. The index does not say whether it still is.")}


def to_finding(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """One finding for each provider and asset. Everybody who may open the profile sees it, so it names no figure."""
    with connect(write=True) as db:
        row = _row(db, org_id, item_id, user)
        if row["type"] not in _FINDING:
            raise Conflict("The incidents behind this summary are already findings.")
        if row["finding_id"]:
            raise Conflict("This observation already has a finding.")
        if _is_zero(json.loads(row["result"])):
            raise Conflict("The provider reported nothing, so there is nothing to follow up.")
        category, title, action = _FINDING[row["type"]]
        label = LABEL[row["provider"]]
        title = title.format(label, row["asset"])
        seen = moment(row["retrieved_at"])
        note = inventory.observe(db, org_id, row["asset_id"], label, "leak", f"{title}. The figures are in observation {item_id}.", seen, {"observation": item_id, "metric": row["metric"]})
        finding_id, what = findings.record(db, org_id, row["asset_id"], label, f"exposure:{row['asset_id']}:{category}", note, seen, category=category, title=title, severity="medium", action=action)
        db.execute("UPDATE aem_exposures SET finding_id=?, status='confirmed', reviewed_by=?, reviewed_at=? WHERE id=?", (finding_id, user_name(user), now(), item_id))
        audit(db, org_id, user, "created findings" if what == "new" else "added to finding", "exposure", item_id, findings=[finding_id])
    return {"finding_ids": [finding_id]}


# ---- Case Manager ----
def case_evidence(org_id: int, item_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """A reference to the observation. A case has other readers, so the figures stay in Exposure Management."""
    row = observation(org_id, item_id, user)
    if row["status"] != "confirmed":
        raise Conflict("Confirm this observation before you add it to a case.")
    with connect() as db:
        name = organization(db, org_id, user)["name"]
    snapshot = {"organization": name, "asset": row["asset"], "provider": row["provider_label"], "what_was_asked": row["metric"], "retrieved_at": row["retrieved_at"][:10], "review_note": row["note"], "reviewed_by": row["reviewed_by"],
                "not_known": ["The answer describes the index of the provider. It does not show that data is still public or that an account was misused.", "The figures are shown only in Exposure Management, to accounts that may use the credentials."]}
    return {"kind": "observation", "title": f"{row['provider_label']}: {row['metric']} ({row['asset']})"[:300], "source": "Exposure Management", "record_id": f"aem:exposure:{org_id}:{item_id}", "url": "", "published_at": "", "collected_at": row["retrieved_at"],
            "verified": False, "note": "", "ttps": [], "snapshot": {k: v for k, v in snapshot.items() if v not in ("", [])}}


def note_case(org_id: int, item_id: int, case_id: int, case_name: str, user: Dict[str, Any]) -> None:
    with connect(write=True) as db:
        _row(db, org_id, item_id, user)
        if findings.link_case(db, "aem_exposures", item_id, case_id, case_name):
            audit(db, org_id, user, "added to case", "exposure", item_id)
