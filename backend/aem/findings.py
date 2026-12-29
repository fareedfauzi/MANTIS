"""Exposure findings: one record for each problem on an asset, whoever reports it, with its work state and history.

A finding never closes by itself, and only a person confirms it. A scan that no longer reports it only leaves a note.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from typing import Any, Dict, List

from .db import LEVELS, Conflict, NotFound, days_ago, audit, connect, loads, new_id, now, organization, user_name

CATEGORIES = {
    "vulnerability": "Vulnerability", "configuration_weakness": "Configuration weakness", "sensitive_file_exposure": "Exposed file", "backup_file_exposure": "Exposed backup", "directory_exposure": "Open directory",
    "tls_weakness": "TLS weakness", "database_exposure": "Exposed database", "cms_finding": "CMS finding", "secret_exposure": "Exposed secret", "subdomain_takeover": "Subdomain takeover", "threat_relevance": "Threat relevance",
    "credential_exposure": "Exposed credentials", "data_breach": "Data breach",
}
DATA_EXPOSURE = ("sensitive_file_exposure", "backup_file_exposure", "directory_exposure", "database_exposure", "secret_exposure", "credential_exposure", "data_breach")  # shown with the leaks
SEVERITIES = (*LEVELS, "info")
STATES = {
    "new": ("needs_validation", "confirmed", "dismissed"), "needs_validation": ("confirmed", "dismissed"), "confirmed": ("in_remediation", "risk_accepted", "resolved", "needs_validation", "dismissed"),
    "in_remediation": ("awaiting_verification", "resolved", "risk_accepted", "confirmed"), "awaiting_verification": ("resolved", "in_remediation", "confirmed"), "risk_accepted": ("confirmed", "in_remediation", "resolved"), "resolved": ("needs_validation", "confirmed"), "dismissed": ("needs_validation",),
}
CLOSED = ("resolved", "dismissed")
AFFECTED = ("confirmed_affected", "version_match")


def _history(db, finding_id: int, who: str, field: str, old: Any, new: Any, reason: str = "") -> None:
    db.execute("INSERT INTO aem_finding_history(finding_id, username, field, old_value, new_value, reason, changed_at) VALUES(?,?,?,?,?,?,?)", (finding_id, who, field, str(old or ""), str(new or ""), reason[:2000], now()))


def _key(asset_id: int | None, category: str, cve: str, title: str, port: int | None, place: str) -> str:
    # A CVE on an asset is one problem, also when one tool names a port and another does not.
    parts = (asset_id or 0, cve) if cve else (asset_id or 0, category, port or 0, re.sub(r"\W+", " ", title.lower()).strip(), place)
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


def record(db, org_id: int, asset_id: int | None, tool: str, fingerprint: str, evidence: int | None, seen: str, *, category: str, title: str, cve: str = "", severity: str = "medium", port: int | None = None, action: str = "", place: str = "", first: str = "") -> tuple[int, str]:
    """Adds a report to the finding it belongs to. Returns its ID and "new", "known" or "reopened". `first`: when the tool saw it for the first time."""
    first = min(first or seen, seen)
    key = _key(asset_id, category, cve, title, port, place)
    row = db.execute("SELECT f.* FROM aem_finding_sources s JOIN aem_findings f ON f.id=s.finding_id WHERE s.org_id=? AND s.tool=? AND s.fingerprint=?", (org_id, tool, fingerprint)).fetchone() \
        or db.execute("SELECT * FROM aem_findings WHERE org_id=? AND dedup_key=?", (org_id, key)).fetchone()
    stamp, what = now(), "known"
    if not row:
        finding_id = db.execute("INSERT INTO aem_findings(id, org_id, asset_id, category, cve, title, severity, port, dedup_key, recommended_action, evidence, first_seen, last_seen, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (new_id(db, "aem_findings"), org_id, asset_id, category, cve, title[:300], severity, port, key, action[:2000], json.dumps([evidence] if evidence else []), first, seen, stamp)).lastrowid
        _history(db, finding_id, tool, "status", "", "new")
        what = "new"
    else:
        finding_id, known = row["id"], json.loads(row["evidence"])
        if evidence and evidence not in known:
            known = [*known[-49:], evidence]
        latest = seen >= row["last_seen"]
        db.execute("UPDATE aem_findings SET first_seen=MIN(first_seen, ?), last_seen=MAX(last_seen, ?), evidence=?, not_observed=CASE WHEN ? THEN 0 ELSE not_observed END, updated_at=? WHERE id=?", (first, seen, json.dumps(known), latest, stamp, finding_id))
        if SEVERITIES.index(severity) < SEVERITIES.index(row["severity"]):  # tools rate differently; the higher rating stays visible
            db.execute("UPDATE aem_findings SET severity=? WHERE id=?", (severity, finding_id))
            _history(db, finding_id, tool, "severity", row["severity"], severity)
        if row["status"] == "resolved" and seen > row["closed_at"]:
            db.execute("UPDATE aem_findings SET status='needs_validation', reopen_count=reopen_count+1, closed_at='' WHERE id=?", (finding_id,))
            _history(db, finding_id, tool, "status", "resolved", "needs_validation", "Reported again after it was resolved")
            what = "reopened"
    db.execute("INSERT INTO aem_finding_sources VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen)", (org_id, finding_id, tool, fingerprint, seen))
    return finding_id, what


def mark_not_observed(db, org_id: int, import_id: int, assets: set, touched: set, covered: Any = None) -> Dict[str, List[int]]:
    """Notes open findings that this tool reported earlier for the same assets and does not report now. Their state stays.

    `covered(finding)` says whether the tool looked at the same place again: True, False, or None when the file does not tell.
    not_observed is then 1 for a place that was looked at and 2 when that is not known. Nothing changes when the place was left out."""
    tools = [r[0] for r in db.execute("SELECT DISTINCT source FROM aem_observations WHERE import_id=?", (import_id,))]
    when = db.execute("SELECT MAX(observed_at) FROM aem_observations WHERE import_id=?", (import_id,)).fetchone()[0]
    out: Dict[str, List[int]] = {"not seen": [], "not covered": []}
    for asset_id in assets if tools and when else ():
        rows = db.execute(f"""SELECT f.* FROM aem_findings f WHERE f.org_id=? AND f.asset_id=? AND f.status NOT IN ('resolved','dismissed') AND f.last_seen<?
            AND EXISTS (SELECT 1 FROM aem_finding_sources s WHERE s.finding_id=f.id AND s.tool IN ({','.join('?' * len(tools))}))""", (org_id, asset_id, when, *tools)).fetchall()
        for row in rows:
            if row["id"] in touched:
                continue
            looked = covered(row) if covered else None
            if looked is False:
                out["not covered"].append(row["id"])
                continue
            out["not seen"].append(row["id"])
            mark = 1 if looked else 2
            if row["not_observed"] not in (1, mark):
                db.execute("UPDATE aem_findings SET not_observed=?, updated_at=? WHERE id=?", (mark, now(), row["id"]))
                _history(db, row["id"], tools[0], "observation", "", "checked again and not reported" if looked else "not in the latest file, which does not say whether this was checked again")
    return out


# ---- Priority ----
def signals(finding: Dict[str, Any], intel: Dict[str, Any] | None) -> Dict[str, Any]:
    """Five separate facts instead of one score, and the rule that sorts them."""
    from .inventory import freshness
    exposure = "shared network" if finding["shared_network"] else finding["exposure"] or "unknown"
    applicability = finding["applicability"] or ("observed" if not finding["cve"] else "not evaluated")
    epss = (intel or {}).get("epss")
    exploited, likely = bool((intel or {}).get("kev")), bool(epss and epss >= 0.5)
    affected = applicability in AFFECTED or (applicability == "observed" and finding["status"] in ("confirmed", "in_remediation"))
    important, severe, internet = finding["criticality"] in ("critical", "high"), finding["severity"] in ("critical", "high"), exposure == "internet"
    fresh, pending = freshness(finding["last_seen"]), finding.get("approval") == "pending"
    foreign = finding.get("ownership") == "third_party"
    why = [text for ok, text in ((internet, "reachable from the internet"), (exploited, "listed in CISA KEV"), (likely, f"EPSS {epss:.0%}" if epss else ""), (applicability == "confirmed_affected", "confirmed as affected"),
                                 (applicability == "version_match", "version is in the affected range"), (important, f"{finding['criticality']} asset"), (severe, f"{finding['severity']} severity"), (fresh == "stale", "last seen more than 30 days ago"), (pending, "the asset waits for approval"), (foreign, "the asset belongs to a third party")) if ok]
    if applicability in ("not_applicable", "remediated") or exposure == "shared network" or finding["severity"] == "info":
        tier = "low"
    elif internet and affected and important and fresh != "stale" and not pending and not foreign and (exploited or likely or (not finding["cve"] and severe)):
        tier = "immediate"
    elif exploited or likely or (severe and (internet or important)):
        tier = "high"
    else:
        tier = "normal"
    return {"tier": tier, "why": why, "applicability": applicability, "exposure": exposure, "kev": exploited, "epss": epss, "public_exploits": (intel or {}).get("exploits", 0), "criticality": finding["criticality"] or "medium", "freshness": fresh, "cvss": (intel or {}).get("cvss")}


TIERS = ("immediate", "high", "normal", "low")
_SELECT = """SELECT f.*, a.value AS asset, a.type AS asset_type, a.criticality, a.exposure, a.shared_network, a.approval, a.ownership,
    (SELECT MIN(h.changed_at) FROM aem_finding_history h WHERE h.finding_id=f.id) AS created_at,
    (SELECT COALESCE(NULLIF(p.override_state,''), p.state) FROM aem_applicability p WHERE p.org_id=f.org_id AND p.cve=f.cve AND f.cve<>'' AND COALESCE(p.asset_id,0)=COALESCE(f.asset_id,0)
        ORDER BY CASE COALESCE(NULLIF(p.override_state,''), p.state) WHEN 'confirmed_affected' THEN 0 WHEN 'version_match' THEN 1 WHEN 'not_applicable' THEN 8 WHEN 'remediated' THEN 9 ELSE 5 END LIMIT 1) AS applicability
    FROM aem_findings f LEFT JOIN aem_assets a ON a.id=f.asset_id"""


def _shown(row: Dict[str, Any]) -> Dict[str, Any]:
    from .applicability import intelligence
    out = loads(row, "evidence", "cases")
    out["signals"] = signals(out, intelligence(out["cve"]) if out["cve"] else None)
    out["acceptance_expired"] = out["status"] == "risk_accepted" and out["accepted_until"] < date.today().isoformat()
    out["overdue"] = bool(out["due_date"]) and out["status"] not in CLOSED and out["due_date"] < date.today().isoformat()
    out["next"] = STATES[out["status"]]
    del out["dedup_key"]
    return out


CONFIRMED = ("confirmed", "in_remediation", "awaiting_verification", "risk_accepted")
RECENT_DAYS = 14
CHANGES = {"new": "New", "reopened": "Reopened", "not_seen": "Not seen again", "resolved": "Resolved", "known": "Previously known"}


def _change(row: Dict[str, Any], recent: str) -> str:
    """What happened to a finding lately. A finding that nobody reports any more is "not seen again", never resolved."""
    if row["status"] == "resolved":
        return "resolved"
    if row["reopen_count"] and row["status"] == "needs_validation":
        return "reopened"
    return "not_seen" if row["not_observed"] else "new" if row["created_at"] >= recent else "known"


def _assigned(row: Dict[str, Any]) -> bool:
    return bool(row["owner"] or row["due_date"] or row["status"] in ("in_remediation", "awaiting_verification", "risk_accepted"))


def findings(org_id: int, user: Dict[str, Any], q: str = "", status: str = "", category: str = "", tier: str = "", asset_id: int = 0, assigned: bool = False, limit: int = 50, offset: int = 0, group: str = "", change: str = "", severity: str = "", cve: str = "") -> Dict[str, Any]:
    """Findings of assets that were not excluded, the most urgent first. `group` is "exposure" for exposed data and "vulnerability" for the rest."""
    if group not in ("", "exposure", "vulnerability") or change not in ("", *CHANGES):
        raise ValueError("Choose a valid filter.")
    with connect() as db:
        organization(db, org_id, user)
        rows = [_shown(dict(r)) for r in db.execute(f"{_SELECT} WHERE f.org_id=? AND COALESCE(a.approval,'')<>'excluded'", (org_id,)) if not group or (r["category"] in DATA_EXPOSURE) == (group == "exposure")]
    recent = days_ago(RECENT_DAYS)
    for row in rows:
        row["change"] = _change(row, recent)
    opened = [r for r in rows if r["status"] not in CLOSED]
    counts = {"open": len(opened), "all": len(rows), "overdue": sum(r["overdue"] for r in rows), "resolved": sum(r["status"] == "resolved" for r in rows), "confirmed": sum(r["status"] in CONFIRMED for r in rows), "assigned": sum(_assigned(r) for r in rows),
              "severe": sum(r["severity"] in ("critical", "high") for r in opened), "changes": {c: sum(r["change"] == c for r in rows) for c in CHANGES}, "statuses": {s: sum(r["status"] == s for r in rows) for s in STATES}, **{t: sum(r["signals"]["tier"] == t for r in opened) for t in TIERS}}
    text = q.strip().lower()
    keep = [r for r in (opened if status in ("", "open") and not change else rows) if (status in ("", "open", "all") or (status == "active" and r["status"] in CONFIRMED) or (status == "overdue" and r["overdue"]) or r["status"] == status) and (not category or r["category"] == category) and (not tier or r["signals"]["tier"] == tier)
            and (not asset_id or r["asset_id"] == asset_id) and (not assigned or _assigned(r)) and (not change or r["change"] == change)
            and (not severity or r["severity"] == severity or (severity == "severe" and r["severity"] in ("critical", "high"))) and (not cve or r["cve"] == cve.upper()) and (not text or text in f"{r['title']} {r['cve']} {r['asset'] or ''} {r['owner']}".lower())]
    keep.sort(key=lambda r: r["last_seen"], reverse=True)
    keep.sort(key=lambda r: (TIERS.index(r["signals"]["tier"]), SEVERITIES.index(r["severity"])))
    return {"items": keep[offset:offset + limit], "total": len(keep), "counts": counts}


def finding(org_id: int, finding_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    with connect() as db:
        organization(db, org_id, user)
        row = db.execute(f"{_SELECT} WHERE f.org_id=? AND f.id=?", (org_id, finding_id)).fetchone()
        if not row:
            raise NotFound("This finding does not exist.")
        out = _shown(dict(row))
        out["history"] = [dict(r) for r in db.execute("SELECT * FROM aem_finding_history WHERE finding_id=? ORDER BY id DESC LIMIT 200", (finding_id,))]
        out["sources"] = [dict(r) for r in db.execute("SELECT tool, last_seen FROM aem_finding_sources WHERE finding_id=? ORDER BY last_seen DESC", (finding_id,))]
        marks = ",".join("?" * len(out["evidence"]))
        out["observations"] = [loads(r, "details") for r in db.execute(f"SELECT id, source, kind, summary, details, observed_at FROM aem_observations WHERE org_id=? AND id IN ({marks}) ORDER BY observed_at DESC", (org_id, *out["evidence"]))]
        out["imports"] = [dict(r) for r in db.execute("SELECT i.id, i.name, i.filename, i.tool, i.finished_at, i.imported_at, l.result FROM aem_import_findings l JOIN aem_imports i ON i.id=l.import_id WHERE l.finding_id=? ORDER BY i.id DESC LIMIT 50", (finding_id,))]
        out["leaks"] = [dict(r) for r in db.execute("SELECT id, source, ref, title FROM aem_relevance WHERE finding_id=? AND org_id=? ORDER BY published_at DESC LIMIT 100", (finding_id, org_id))]
        return out


def add(org_id: int, data: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    from .inventory import _asset_row, observe
    title, category, severity = re.sub(r"\s+", " ", str(data.get("title") or "")).strip(), data.get("category") or "configuration_weakness", data.get("severity") or "medium"
    cve = str(data.get("cve") or "").strip().upper()
    if not 3 <= len(title) <= 300 or category not in CATEGORIES or severity not in SEVERITIES or (cve and not re.fullmatch(r"CVE-\d{4}-\d{4,19}", cve)):
        raise ValueError("Enter a title of 3 to 300 characters and a valid category, severity and CVE number.")
    with connect(write=True) as db:
        organization(db, org_id, user)
        asset_id, stamp = data.get("asset_id"), now()
        if asset_id is not None:
            _asset_row(db, org_id, asset_id)
        if old := db.execute("SELECT id FROM aem_findings WHERE org_id=? AND dedup_key=?", (org_id, _key(asset_id, category, cve, title, None, ""))).fetchone():
            raise Conflict(f"This finding already exists (number {old['id']}).")
        note = observe(db, org_id, asset_id, "manual", "finding", f"{user_name(user)} reported: {title}", stamp)
        finding_id, _ = record(db, org_id, asset_id, "manual", f"{stamp}|{title}", note, stamp, category=category, cve=cve, title=title, severity=severity, action=str(data.get("recommended_action") or ""))
        audit(db, org_id, user, "added", "finding", finding_id)
    return finding(org_id, finding_id, user)


def _day(value: Any, label: str) -> str:
    text = str(value or "").strip()
    if text:
        try:
            date.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"{label} must be a date.") from exc
    return text


def change(org_id: int, finding_id: int, data: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    with connect(write=True) as db:
        organization(db, org_id, user)
        row = db.execute("SELECT * FROM aem_findings WHERE id=? AND org_id=?", (finding_id, org_id)).fetchone()
        if not row:
            raise NotFound("This finding does not exist.")
        if data.get("expected") and data["expected"] != row["updated_at"]:
            raise Conflict("This finding changed in the meantime. Load it again before you save.")
        reason, status = str(data.get("reason") or "").strip(), data.get("status") or row["status"]
        changes: Dict[str, Any] = {k: str(data[k]).strip()[:n] for k, n in (("owner", 200), ("notes", 10000), ("recommended_action", 2000)) if data.get(k) is not None}
        if data.get("severity"):
            if data["severity"] not in SEVERITIES:
                raise ValueError("Choose a valid severity.")
            changes["severity"] = data["severity"]
        for field, label in (("due_date", "The due date"), ("accepted_until", "The end of the acceptance")):
            if data.get(field) is not None:
                changes[field] = _day(data[field], label)
        if status != row["status"]:
            if status not in STATES[row["status"]]:
                raise Conflict(f"A finding cannot go from {row['status'].replace('_', ' ')} to {str(status).replace('_', ' ')}.")
            changes |= {"status": status, "dismissal_reason": "", "closed_at": now() if status in CLOSED else ""}
            if status == "dismissed":
                if data.get("dismissal_reason") not in ("false_positive", "not_applicable"):
                    raise ValueError("Say whether this is a false positive or not applicable.")
                changes["dismissal_reason"] = data["dismissal_reason"]
            if status == "awaiting_verification" and not reason:
                raise ValueError("Say what was done, so that somebody can verify it.")
            if status == "resolved" and not reason:
                raise ValueError("Say how the fix was verified.")
            if row["status"] == "resolved":
                changes["reopen_count"] = row["reopen_count"] + 1
            if status != "risk_accepted":
                changes["accepted_until"] = ""
        if status == "risk_accepted" and (status != row["status"] or "accepted_until" in changes):
            if not reason or changes.get("accepted_until", "") <= date.today().isoformat():
                raise ValueError("An accepted risk needs a reason and an end date in the future.")
        changes = {k: v for k, v in changes.items() if row[k] != v}
        if changes:
            db.execute(f"UPDATE aem_findings SET {','.join(f'{k}=?' for k in changes)}, updated_at=? WHERE id=?", (*changes.values(), now(), finding_id))
            for field, value in changes.items():
                if field not in ("closed_at", "reopen_count"):
                    _history(db, finding_id, user_name(user), field, row[field], value, reason if field == "status" or status == row["status"] else "")
            audit(db, org_id, user, "changed", "finding", finding_id, fields=sorted(changes), **({"status": status} if "status" in changes else {}))
    return finding(org_id, finding_id, user)


# ---- Case Manager ----
def link_case(db, table: str, row_id: int, case_id: int, case_name: str) -> bool:
    """Notes in which case a record is. False when that was known. `table` is a name from this package."""
    cases = json.loads(db.execute(f"SELECT cases FROM {table} WHERE id=?", (row_id,)).fetchone()[0])
    if any(c["id"] == case_id for c in cases):
        return False
    db.execute(f"UPDATE {table} SET cases=? WHERE id=?", (json.dumps([*cases, {"id": case_id, "name": case_name[:200], "at": now()}]), row_id))
    return True


def case_evidence(org_id: int, finding_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The finding as evidence for the Case Manager. Only a person decides that a finding is worth a case, so it must be confirmed first."""
    row = finding(org_id, finding_id, user)
    if row["status"] not in CONFIRMED and row["status"] != "resolved":
        raise Conflict("Confirm this finding before you add it to a case.")
    with connect() as db:
        name = organization(db, org_id, user)["name"]
    shown = row["signals"]
    snapshot = {"organization": name, "asset": row["asset"] or "Whole organization", "ownership": (row["ownership"] or "unknown").replace("_", " "), "category": CATEGORIES[row["category"]], "severity": row["severity"], "status": row["status"].replace("_", " "),
                **({"cve": row["cve"], "applicability": shown["applicability"].replace("_", " ")} if row["cve"] else {}), "priority": f"{shown['tier']}: {', '.join(shown['why']) or 'no raising fact'}", "reported_by": [s["tool"] for s in row["sources"]],
                "first_seen": row["first_seen"][:10], "last_seen": row["last_seen"][:10], "observations": [o["summary"] for o in row["observations"][:5]], "recommended_action": row["recommended_action"]}
    return {"kind": "observation", "title": f"{row['title']} ({row['asset']})"[:300] if row["asset"] else row["title"], "source": "Exposure Management", "record_id": f"aem:finding:{org_id}:{finding_id}", "url": "", "published_at": "", "collected_at": row["last_seen"],
            "verified": True, "note": "", "ttps": [], "snapshot": {k: v for k, v in snapshot.items() if v not in ("", [])}}


def note_case(org_id: int, finding_id: int, case_id: int, case_name: str, user: Dict[str, Any]) -> None:
    with connect(write=True) as db:
        organization(db, org_id, user)
        if not db.execute("SELECT 1 FROM aem_findings WHERE id=? AND org_id=?", (finding_id, org_id)).fetchone():
            raise NotFound("This finding does not exist.")
        if link_case(db, "aem_findings", finding_id, case_id, case_name):
            _history(db, finding_id, user_name(user), "case", "", case_name)
            audit(db, org_id, user, "added to case", "finding", finding_id)
