"""Exposure findings: one record for each problem on an asset, whoever reports it, with its work state and history.

A finding never closes by itself, and only a person confirms it. A scan that no longer reports it only leaves a note.
"""
from __future__ import annotations

import hashlib
import json
import re
from datetime import date
from typing import Any, Dict, List

from .db import LEVELS, Conflict, NotFound, audit, connect, loads, now, organization, user_name

CATEGORIES = {
    "vulnerability": "Vulnerability", "configuration_weakness": "Configuration weakness", "sensitive_file_exposure": "Exposed file", "backup_file_exposure": "Exposed backup", "directory_exposure": "Open directory",
    "tls_weakness": "TLS weakness", "database_exposure": "Exposed database", "cms_finding": "CMS finding", "secret_exposure": "Exposed secret", "subdomain_takeover": "Subdomain takeover", "threat_relevance": "Threat relevance",
}
SEVERITIES = (*LEVELS, "info")
STATES = {
    "new": ("needs_validation", "confirmed", "dismissed"), "needs_validation": ("confirmed", "dismissed"), "confirmed": ("in_remediation", "risk_accepted", "resolved", "needs_validation", "dismissed"),
    "in_remediation": ("resolved", "risk_accepted", "confirmed"), "risk_accepted": ("confirmed", "in_remediation", "resolved"), "resolved": ("needs_validation", "confirmed"), "dismissed": ("needs_validation",),
}
CLOSED = ("resolved", "dismissed")
AFFECTED = ("confirmed_affected", "version_match")


def _history(db, finding_id: int, who: str, field: str, old: Any, new: Any, reason: str = "") -> None:
    db.execute("INSERT INTO aem_finding_history(finding_id, username, field, old_value, new_value, reason, changed_at) VALUES(?,?,?,?,?,?,?)", (finding_id, who, field, str(old or ""), str(new or ""), reason[:2000], now()))


def _key(asset_id: int | None, category: str, cve: str, title: str, port: int | None, place: str) -> str:
    # A CVE on an asset is one problem, also when one tool names a port and another does not.
    parts = (asset_id or 0, cve) if cve else (asset_id or 0, category, port or 0, re.sub(r"\W+", " ", title.lower()).strip(), place)
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()


def record(db, org_id: int, asset_id: int | None, tool: str, fingerprint: str, evidence: int | None, seen: str, *, category: str, title: str, cve: str = "", severity: str = "medium", port: int | None = None, action: str = "", place: str = "") -> tuple[int, str]:
    """Adds a report to the finding it belongs to. Returns its ID and "new", "known" or "reopened"."""
    key = _key(asset_id, category, cve, title, port, place)
    row = db.execute("SELECT f.* FROM aem_finding_sources s JOIN aem_findings f ON f.id=s.finding_id WHERE s.org_id=? AND s.tool=? AND s.fingerprint=?", (org_id, tool, fingerprint)).fetchone() \
        or db.execute("SELECT * FROM aem_findings WHERE org_id=? AND dedup_key=?", (org_id, key)).fetchone()
    stamp, what = now(), "known"
    if not row:
        finding_id = db.execute("INSERT INTO aem_findings(org_id, asset_id, category, cve, title, severity, port, dedup_key, recommended_action, evidence, first_seen, last_seen, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                (org_id, asset_id, category, cve, title[:300], severity, port, key, action[:2000], json.dumps([evidence] if evidence else []), seen, seen, stamp)).lastrowid
        _history(db, finding_id, tool, "status", "", "new")
        what = "new"
    else:
        finding_id, known = row["id"], json.loads(row["evidence"])
        if evidence and evidence not in known:
            known = [*known[-49:], evidence]
        latest = seen >= row["last_seen"]
        db.execute("UPDATE aem_findings SET first_seen=MIN(first_seen, ?), last_seen=MAX(last_seen, ?), evidence=?, not_observed=CASE WHEN ? THEN 0 ELSE not_observed END, updated_at=? WHERE id=?", (seen, seen, json.dumps(known), latest, stamp, finding_id))
        if SEVERITIES.index(severity) < SEVERITIES.index(row["severity"]):  # tools rate differently; the higher rating stays visible
            db.execute("UPDATE aem_findings SET severity=? WHERE id=?", (severity, finding_id))
            _history(db, finding_id, tool, "severity", row["severity"], severity)
        if row["status"] == "resolved" and seen > row["closed_at"]:
            db.execute("UPDATE aem_findings SET status='needs_validation', reopen_count=reopen_count+1, closed_at='' WHERE id=?", (finding_id,))
            _history(db, finding_id, tool, "status", "resolved", "needs_validation", "Reported again after it was resolved")
            what = "reopened"
    db.execute("INSERT INTO aem_finding_sources VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen)", (org_id, finding_id, tool, fingerprint, seen))
    return finding_id, what


def mark_not_observed(db, org_id: int, import_id: int, assets: set, touched: set) -> int:
    """Notes open findings that this tool reported earlier for the same assets and does not report now. Their state stays."""
    tools = [r[0] for r in db.execute("SELECT DISTINCT source FROM aem_observations WHERE import_id=?", (import_id,))]
    when = db.execute("SELECT MAX(observed_at) FROM aem_observations WHERE import_id=?", (import_id,)).fetchone()[0]
    count = 0
    for asset_id in assets if tools and when else ():
        rows = db.execute(f"""SELECT f.id FROM aem_findings f WHERE f.org_id=? AND f.asset_id=? AND f.status NOT IN ('resolved','dismissed') AND f.not_observed=0 AND f.last_seen<?
            AND EXISTS (SELECT 1 FROM aem_finding_sources s WHERE s.finding_id=f.id AND s.tool IN ({','.join('?' * len(tools))}))""", (org_id, asset_id, when, *tools)).fetchall()
        for row in rows:
            if row["id"] not in touched:
                db.execute("UPDATE aem_findings SET not_observed=1 WHERE id=?", (row["id"],))
                _history(db, row["id"], tools[0], "observation", "", "not reported by the latest import")
                count += 1
    return count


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
    why = [text for ok, text in ((internet, "reachable from the internet"), (exploited, "listed in CISA KEV"), (likely, f"EPSS {epss:.0%}" if epss else ""), (applicability == "confirmed_affected", "confirmed as affected"),
                                 (applicability == "version_match", "version is in the affected range"), (important, f"{finding['criticality']} asset"), (severe, f"{finding['severity']} severity"), (fresh == "stale", "last seen more than 30 days ago"), (pending, "the asset waits for approval")) if ok]
    if applicability in ("not_applicable", "remediated") or exposure == "shared network" or finding["severity"] == "info":
        tier = "low"
    elif internet and affected and important and fresh != "stale" and not pending and (exploited or likely or (not finding["cve"] and severe)):
        tier = "immediate"
    elif exploited or likely or (severe and (internet or important)):
        tier = "high"
    else:
        tier = "normal"
    return {"tier": tier, "why": why, "applicability": applicability, "exposure": exposure, "kev": exploited, "epss": epss, "public_exploits": (intel or {}).get("exploits", 0), "criticality": finding["criticality"] or "medium", "freshness": fresh}


TIERS = ("immediate", "high", "normal", "low")
_SELECT = """SELECT f.*, a.value AS asset, a.type AS asset_type, a.criticality, a.exposure, a.shared_network, a.approval,
    (SELECT COALESCE(NULLIF(p.override_state,''), p.state) FROM aem_applicability p WHERE p.org_id=f.org_id AND p.cve=f.cve AND f.cve<>'' AND COALESCE(p.asset_id,0)=COALESCE(f.asset_id,0)
        ORDER BY CASE COALESCE(NULLIF(p.override_state,''), p.state) WHEN 'confirmed_affected' THEN 0 WHEN 'version_match' THEN 1 WHEN 'not_applicable' THEN 8 WHEN 'remediated' THEN 9 ELSE 5 END LIMIT 1) AS applicability
    FROM aem_findings f LEFT JOIN aem_assets a ON a.id=f.asset_id"""


def _shown(row: Dict[str, Any]) -> Dict[str, Any]:
    from .applicability import intelligence
    out = loads(row, "evidence")
    out["signals"] = signals(out, intelligence(out["cve"]) if out["cve"] else None)
    out["acceptance_expired"] = out["status"] == "risk_accepted" and out["accepted_until"] < date.today().isoformat()
    out["overdue"] = bool(out["due_date"]) and out["status"] not in CLOSED and out["due_date"] < date.today().isoformat()
    out["next"] = STATES[out["status"]]
    del out["dedup_key"]
    return out


def findings(org_id: int, user: Dict[str, Any], q: str = "", status: str = "", category: str = "", tier: str = "", asset_id: int = 0, assigned: bool = False, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    """Findings of assets that were not excluded, the most urgent first."""
    with connect() as db:
        organization(db, org_id, user)
        rows = [_shown(dict(r)) for r in db.execute(f"{_SELECT} WHERE f.org_id=? AND COALESCE(a.approval,'')<>'excluded'", (org_id,))]
    opened = [r for r in rows if r["status"] not in CLOSED]
    counts = {"open": len(opened), "all": len(rows), "overdue": sum(r["overdue"] for r in rows), **{t: sum(r["signals"]["tier"] == t for r in opened) for t in TIERS}}
    text = q.strip().lower()
    keep = [r for r in (opened if status in ("", "open") else rows) if (status in ("", "open", "all") or r["status"] == status) and (not category or r["category"] == category) and (not tier or r["signals"]["tier"] == tier)
            and (not asset_id or r["asset_id"] == asset_id) and (not assigned or r["owner"] or r["due_date"] or r["status"] in ("in_remediation", "risk_accepted")) and (not text or text in f"{r['title']} {r['cve']} {r['asset'] or ''} {r['owner']}".lower())]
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
