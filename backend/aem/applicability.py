"""Whether a CVE concerns a technology of the organization, and how well that is known.

The nine states are analytical states of MANTIS. VEX names the state they map to in CycloneDX. A product name alone never
makes an asset affected. "Confirmed" needs two independent facts, a version in the affected range and a check of another
source, or the decision of an analyst.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Set, Tuple

import cve_enrichment
import pocindex_mod

from . import products
from .db import NotFound, age_days, audit, connect, loads, now, organization, user_name

VEX = {
    "confirmed_affected": "exploitable", "version_match": "in_triage", "potentially_affected": "in_triage", "product_match": "in_triage", "version_unknown": "in_triage", "configuration_unknown": "in_triage",
    "not_applicable": "not_affected", "remediated": "resolved", "insufficient_evidence": "in_triage",
}
JUSTIFICATIONS = ("code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency", "requires_environment", "protected_by_compiler", "protected_at_runtime", "protected_at_perimeter", "protected_by_mitigating_control")
CONFIRM_DAYS = 30   # an older check no longer proves the present state
STALE_DAYS = 90     # an older inventory says little about the version that runs today
RECENT_DAYS = 365   # CVEs without exploitation are looked at when they are newer than this
MAX_CVES = 2000
_OS = {"windows": ("windows",), "linux": ("linux_kernel", "linux", "ubuntu_linux", "debian_linux", "enterprise_linux", "centos", "fedora"), "macos": ("macos", "mac_os_x")}


# ---- One decision, from facts only ----
def assess(tech: Dict[str, Any], cve: Dict[str, Any], check: Dict[str, Any] | None = None, platform: str = "", earlier: str = "") -> Tuple[str, List[str]] | None:
    """(state, reasons), or None when the CVE names another product.

    `tech` has product_key, version, conflict and last_seen. `cve` has products (keys) and ranges (None when they are not
    known on this computer). `check` is the newest assessment result for this CVE on the asset. Its `verified` belongs to
    the template of the scanner, not to this result, so a check alone is a report and never a confirmation."""
    ranges = cve.get("ranges")
    named = [k for k in cve.get("products") or [] if products.same_product(tech["product_key"], k)]
    own = [r for r in ranges or [] if products.same_product(tech["product_key"], products.key(r["vendor"], r["product"]))]
    if not named and not own and not check:
        return None
    version, days = tech.get("version") or "", age_days(tech["last_seen"])
    if tech.get("conflict"):  # also with a verified check: conflicting facts never count as confirmed
        return "insufficient_evidence", ["Sources report different versions. Decide which one is right."]
    if products.is_ambiguous(tech["product_key"]) and not check:
        return "insufficient_evidence", ["The product name is an everyday word. Add the vendor."]
    checked_days = age_days(check["at"]) if check else 0.0
    where = _position(version, own, platform) if version and own else ""
    if own and platform and _wrong_platform(own, platform):
        if check:
            return "insufficient_evidence", [f"The CVE needs another operating system than {platform}, but {check['source']} reported it. Decide which one is right."]
        return "not_applicable", [f"The CVE needs another operating system than {platform}."]
    if where == "outside" and not products.is_distribution_build(version):
        if check and tech["last_seen"] <= check["at"]:
            return "insufficient_evidence", [f"Version {version} is outside the affected range, but {check['source']} reported this later. Decide which one is right."]
        if earlier in ("confirmed_affected", "version_match") and days > STALE_DAYS:
            return "insufficient_evidence", [f"Version {version} is outside the affected range, but it was last seen {int(days)} days ago. Check it again before this counts as fixed."]
        if earlier in ("confirmed_affected", "version_match", "remediated"):
            return "remediated", [f"Version {version} is outside the affected range. An earlier evaluation was affected."]
        return "not_applicable", [f"Version {version} is outside the affected range."]
    shown = where == "inside" and days <= STALE_DAYS and not products.is_distribution_build(version)
    if check and shown and not (missing := _not_confirmed(tech, check, checked_days, days)):
        return "confirmed_affected", [f"Version {version} is in the affected range, and a {check['source']} check found the CVE on {check['at'][:10]}."]
    # A weak or old check never lowers what the version already shows.
    if check and shown:
        return "version_match", [f"Version {version} is in the affected range.", f"{check['source']} reported it too, but {missing}."]
    if check:
        if checked_days > CONFIRM_DAYS:
            return "insufficient_evidence", [f"{check['source']} reported this {int(checked_days)} days ago. Check again."]
        return "potentially_affected", [f"{check['source']} reported this on {check['at'][:10]}. " + ("The version is not known." if not version else f"Version {version} does not prove it.")]
    if days > STALE_DAYS:
        return "insufficient_evidence", [f"The technology was last seen {int(days)} days ago."]
    if ranges is None:
        return "product_match", ["The product matches. The affected versions are not on this computer yet."]
    if not own:
        return "product_match", ["The CVE record names the product. NVD lists no version range for it."]
    if not version:
        return "version_unknown", ["The CVE has affected versions, and the version of this product is not known."]
    if where == "unclear":
        return "product_match", [f"Version {version} cannot be compared with the affected range."]
    if where == "outside":  # only a distribution build gets here
        return "not_applicable", [f"Version {version} is outside the affected range."]
    if products.is_distribution_build(version):
        return "potentially_affected", [f"Version {version} is in the affected range, but it is a build of a Linux distribution that may already contain the fix."]
    if where == "conditional":
        return "configuration_unknown", ["The version is affected only together with: " + ", ".join(_conditions(own)[:4]) + "."]
    return "version_match", [f"Version {version} is in the affected range."]


def _not_confirmed(tech: Dict[str, Any], check: Dict[str, Any], checked_days: float, days: float) -> str:
    """Why a check and a version together are no confirmation. Empty when they are."""
    return next((why for failed, why in (
        (not check["verified"], "the check is not marked as verified"), (check.get("undated"), "the file does not state when"), (checked_days > CONFIRM_DAYS, f"that was {int(checked_days)} days ago"),
        (days > CONFIRM_DAYS, f"the version was last seen {int(days)} days ago"), (tech.get("source") == check["source"], "the version comes from the same tool"),
        (tech.get("approval", "approved") != "approved", "nobody approved this asset yet")) if failed), "")


def _conditions(ranges: List[Dict[str, Any]]) -> List[str]:
    # Firmware always runs on its own hardware, so NVD naming the device is no open question.
    found = {n for r in ranges for n in r.get("needs") or [] if not (r["part"] == "o" and n.startswith("h:"))}
    return sorted(n.split(":", 1)[1].replace(":", " ").replace("_", " ") for n in found)


def _needs(limits: Dict[str, Any], platform: str) -> str:
    """"met", "open" or "wrong" for what a range requires besides the product."""
    needs = [n for n in limits.get("needs") or [] if not (limits["part"] == "o" and n.startswith("h:"))]
    systems = {name for name, words in _OS.items() if any(n.startswith("o:") and n.split(":")[2].startswith(words) for n in needs) or str(limits.get("platform", "")).startswith(words)}
    if systems and platform in _OS:
        return "wrong" if platform not in systems else "met" if not needs or all(n.startswith("o:") for n in needs) else "open"
    return "open" if needs or systems else "met"


def _wrong_platform(ranges: List[Dict[str, Any]], platform: str) -> bool:
    return all(_needs(r, platform) == "wrong" for r in ranges)


def _position(version: str, ranges: List[Dict[str, Any]], platform: str) -> str:
    """"inside", "conditional", "outside" or "unclear"."""
    results = []
    for limits in ranges:
        if (need := _needs(limits, platform)) == "wrong":
            continue
        inside = None if limits.get("no_version") or limits.get("unclear") else products.in_range(version, limits)
        results.append("unclear" if inside is None else "outside" if not inside else "inside" if need == "met" else "conditional")
    return next((r for r in ("inside", "conditional", "unclear") if r in results), "outside")


# ---- What MANTIS already has on this computer ----
_index: Dict[str, Any] = {"dataset": None, "by_product": {}}


def dataset_ready() -> bool:
    """Starts reading the local vulnerability data when that has not happened yet. Never downloads it."""
    pocindex_mod.lookup("")
    return bool(pocindex_mod.state.get("ready"))


def _entry(cve: str) -> Dict[str, Any]:
    return (pocindex_mod._by_cve().get(cve) if pocindex_mod.state.get("ready") else None) or {}


def _entry_products(entry: Dict[str, Any]) -> Set[str]:
    vendors, names = pocindex_mod.as_list(entry.get("vendor")), pocindex_mod.as_list(entry.get("product"))
    pairs = [(v, n) for v in vendors[:4] or [""] for n in names[:20]] + [(entry.get("kev_vendor_project"), entry.get("kev_product"))]
    # KEV writes "NetScaler ADC and NetScaler Gateway".
    return {products.key(str(v or ""), part) for v, n in pairs if n for part in re.split(r"\s+and\s+|,\s*", str(n)) if part.strip()}


def _by_product() -> Dict[str, List[str]]:
    rows = pocindex_mod.state.get("dataset") or []
    if _index["dataset"] is not rows:
        found: Dict[str, List[str]] = {}
        for entry in rows:
            for name in {k.split(":", 1)[1] for k in _entry_products(entry)}:
                found.setdefault(name, []).append(entry["cve"])
        _index.update(dataset=rows, by_product=found)
    return _index["by_product"]


def intelligence(cve: str) -> Dict[str, Any]:
    """Threat activity of a CVE from local data. Public exploits are counted, never opened."""
    entry = _entry(cve)
    if not entry:
        return {}
    return {"title": entry.get("title") or entry.get("kev_vulnerability_name") or "", "summary": str(entry.get("desc") or "")[:600], "cvss": entry.get("cvss"), "severity": str(entry.get("severity") or "").lower(), "epss": entry.get("epss"),
            "kev": bool(entry.get("kev")), "kev_added": entry.get("kev_date_added") or "", "kev_action": entry.get("kev_required_action") or "", "ransomware": str(entry.get("kev_known_ransomware_campaign_use") or "").lower() == "known",
            "published": str(entry.get("published") or "")[:10], "exploits": len(entry.get("_allLinks") or [])}


def _record(cve: str) -> Dict[str, Any]:
    return {"cve": cve, "products": sorted(_entry_products(_entry(cve))), "ranges": cve_enrichment.saved_ranges(cve)}


def _worth_a_look(entry: Dict[str, Any], since: str) -> bool:
    return bool(entry.get("kev") or (entry.get("epss") or 0) >= 0.1 or str(entry.get("published") or "") >= since)


# ---- Evaluation of a profile ----
def evaluate(org_id: int, user: Dict[str, Any], cves: Iterable[str] = ()) -> Dict[str, Any]:
    """Compares the inventory with local vulnerability data. `cves` are looked at in any case."""
    ready = dataset_ready()
    asked = {c.upper() for c in cves}
    with connect() as db:
        organization(db, org_id, user)
        techs = [dict(r) for r in db.execute("""SELECT t.*, COALESCE(a.platform,'') AS platform, COALESCE(a.approval,'approved') AS approval FROM aem_technologies t LEFT JOIN aem_assets a ON a.id=t.asset_id
            WHERE t.org_id=? AND t.superseded=0 AND t.origin<>'inferred' AND COALESCE(a.approval,'approved')<>'excluded'""", (org_id,))]
        checks: Dict[Tuple[int, str], Dict[str, Any]] = {}
        for r in db.execute("SELECT id, asset_id, source, observed_at, details FROM aem_observations WHERE org_id=? AND kind='check' AND details LIKE '%\"cve\"%' ORDER BY observed_at, id", (org_id,)):
            detail = json.loads(r["details"])
            old, new = checks.get((r["asset_id"], detail["cve"])), {"at": r["observed_at"], "source": r["source"], "verified": detail.get("verified_template", False), "undated": detail.get("undated", False), "observation": r["id"]}
            if not old or new["verified"] or not old["verified"]:  # a later unverified report does not replace a verified one
                checks[(r["asset_id"], detail["cve"])] = new
        excluded = {r[0] for r in db.execute("SELECT id FROM aem_assets WHERE org_id=? AND approval='excluded'", (org_id,))}
        before = {(r["asset_id"], r["technology_id"], r["cve"]): r["state"] for r in db.execute("SELECT asset_id, technology_id, cve, state FROM aem_applicability WHERE org_id=?", (org_id,))}
    # One version for each product on an asset: a conflict is a result of its own, and a row with a version says more than one without.
    chosen: Dict[Tuple[int, str], Dict[str, Any]] = {}
    for tech in sorted(techs, key=lambda t: (bool(t["version"]), t["origin"] == "asserted", t["last_seen"])):
        chosen[(tech["asset_id"] or 0, tech["product_key"])] = tech
    since, index = (datetime.now(timezone.utc) - timedelta(days=RECENT_DAYS)).date().isoformat(), _by_product() if ready else {}
    results: Dict[Tuple[int | None, int | None, str], Tuple[str, List[str], List[int]]] = {}
    used, limited, records = set(), 0, {}
    record = lambda cve: records.setdefault(cve, None) or records.update({cve: _record(cve)}) or records[cve]
    known = {k[2] for k in before}
    asked_by_name: Dict[str, Set[str]] = {}
    for cve in asked:
        for name in {k.split(":", 1)[1] for k in record(cve)["products"]} | {products.key(r["vendor"], r["product"]).split(":", 1)[1] for r in record(cve)["ranges"] or []}:
            asked_by_name.setdefault(name, set()).add(cve)
    for tech in chosen.values():
        if tech["ecosystem"]:
            continue  # packages are compared with the list of malicious packages, see relevance.py
        name = tech["product_key"].split(":", 1)[1]
        candidates = set() if products.is_ambiguous(tech["product_key"]) else {c for c in index.get(name, ()) if c in asked or c in known or _worth_a_look(_entry(c), since)}
        candidates |= asked_by_name.get(name, set()) | {cve for asset_id, cve in checks if asset_id == tech["asset_id"]}
        ordered = sorted(candidates, key=lambda c: (c not in asked, not _entry(c).get("kev"), -(_entry(c).get("epss") or 0), c))
        limited += max(0, len(ordered) - MAX_CVES)
        for cve in ordered[:MAX_CVES]:
            found = assess(tech, record(cve), None, tech["platform"], before.get((tech["asset_id"], tech["id"], cve), ""))
            check = checks.get((tech["asset_id"], cve)) if found else None
            if check:
                found = assess(tech, record(cve), check, tech["platform"], before.get((tech["asset_id"], tech["id"], cve), ""))
                used.add((tech["asset_id"], cve))
            if found:
                results[(tech["asset_id"], tech["id"], cve)] = (*found, [i for i in (tech["observation_id"], check and check["observation"]) if i])
    for (asset_id, cve), check in checks.items():
        if (asset_id, cve) not in used and asset_id not in excluded:  # reported on an asset whose software is not listed
            state, why = assess({"product_key": ":", "version": "", "last_seen": check["at"]}, {"products": [], "ranges": None}, check)
            results[(asset_id, None, cve)] = (state, why, [check["observation"]])
    stamp = now()
    with connect(write=True) as db:
        organization(db, org_id, user)
        alive = {r[0] for r in db.execute("SELECT id FROM aem_technologies WHERE org_id=?", (org_id,))}
        assets = {r[0] for r in db.execute("SELECT id FROM aem_assets WHERE org_id=?", (org_id,))}
        results = {k: v for k, v in results.items() if (k[0] is None or k[0] in assets) and (k[1] is None or k[1] in alive)}
        versions = {t["id"]: t["version"] for t in techs}
        for (asset_id, tech_id, cve), (state, why, evidence) in results.items():
            db.execute("""INSERT INTO aem_applicability(org_id, asset_id, technology_id, cve, state, basis, evidence, evaluated_at) VALUES(?,?,?,?,?,?,?,?)
                ON CONFLICT(org_id, COALESCE(asset_id, 0), COALESCE(technology_id, 0), cve) DO UPDATE SET state=excluded.state, basis=excluded.basis, evidence=excluded.evidence, evaluated_at=excluded.evaluated_at""",
                       (org_id, asset_id, tech_id, cve, state, json.dumps(why), json.dumps(evidence), stamp))
        for row in db.execute("SELECT id, asset_id, technology_id, cve, override_state, override_version FROM aem_applicability WHERE org_id=?", (org_id,)).fetchall():
            key = (row["asset_id"], row["technology_id"], row["cve"])
            if key not in results and not row["override_state"]:
                db.execute("DELETE FROM aem_applicability WHERE id=?", (row["id"],))
            elif row["override_state"] and row["technology_id"] in versions and versions[row["technology_id"]] != row["override_version"]:
                # The decision was about another version.
                db.execute("UPDATE aem_applicability SET override_state='', justification='', override_version='', override_note='Withdrawn, because the version changed: ' || override_note WHERE id=?", (row["id"],))
        created = _to_findings(db, org_id, stamp)
        db.execute("UPDATE aem_organizations SET evaluated_at=? WHERE id=?", (stamp, org_id))
        audit(db, org_id, user, "evaluated", "applicability", None, results=len(results), new_findings=created)
        ranges = sum(r["ranges"] is None for r in records.values() if r)
    return {"ready": ready, "evaluated": len(results), "technologies": len(chosen), "new_findings": created, "limited": limited, "without_ranges": ranges}


def _to_findings(db, org_id: int, stamp: str) -> int:
    """Affected technologies become findings. The other states wait in the list for a decision."""
    from . import findings
    created = 0
    for row in db.execute("""SELECT p.*, t.product, t.version, t.last_seen FROM aem_applicability p LEFT JOIN aem_technologies t ON t.id=p.technology_id
            WHERE p.org_id=? AND COALESCE(NULLIF(p.override_state,''), p.state) IN ('confirmed_affected','version_match') AND p.technology_id IS NOT NULL""", (org_id,)).fetchall():
        intel, evidence = intelligence(row["cve"]), json.loads(row["evidence"])
        severity = intel.get("severity") if intel.get("severity") in findings.SEVERITIES else "medium"
        _, what = findings.record(db, org_id, row["asset_id"], "inventory", f"{row['technology_id']}|{row['cve']}", evidence[-1] if evidence else None, row["last_seen"], category="vulnerability", cve=row["cve"], severity=severity,
                                  title=(f"{row['cve']}: {intel['title']}" if intel.get("title") and row["cve"] not in intel["title"] else intel.get("title") or f"{row['cve']} in {row['product']} {row['version']}".strip()), action=intel.get("kev_action") or "")
        created += what == "new"
    return created


# ---- Reading and decisions ----
AFFECTED = ("confirmed_affected", "version_match")
CLOSED = ("not_applicable", "remediated")
GROUPS = {"affected": AFFECTED, "review": tuple(s for s in VEX if s not in AFFECTED + CLOSED), "closed": CLOSED}


def rows(org_id: int, user: Dict[str, Any], q: str = "", state: str = "", kev: bool = False, limit: int = 50, offset: int = 0, asset_id: int = 0, sort: str = "priority") -> Dict[str, Any]:
    """`state` is one of the nine states or a group of them. The order "priority" is: open before closed, KEV, state, EPSS."""
    if state and state not in VEX and state not in GROUPS or sort not in ("priority", "cvss", "epss", "last_seen"):
        raise ValueError("Choose a valid state and order.")
    with connect() as db:
        organization(db, org_id, user)
        found = [loads(r, "basis", "evidence") for r in db.execute("""SELECT p.*, a.value AS asset, a.criticality, a.exposure, a.shared_network, t.vendor, t.product, t.version, t.origin, t.source, t.first_seen, t.last_seen, a.ownership FROM aem_applicability p
            LEFT JOIN aem_assets a ON a.id=p.asset_id LEFT JOIN aem_technologies t ON t.id=p.technology_id WHERE p.org_id=? AND COALESCE(a.approval,'')<>'excluded'""", (org_id,))]
        catalog = {r[0] for r in db.execute("SELECT DISTINCT cve FROM aem_catalog WHERE cve<>''")}
        reported = {(r["cve"], r["asset_id"] or 0): r for r in db.execute("SELECT id, status, cve, asset_id FROM aem_findings WHERE org_id=? AND cve<>''", (org_id,))}
    known = {cve: intelligence(cve) for cve in {r["cve"] for r in found}}
    text = q.strip().lower()
    for row in found:
        row["state"], row["evaluated_state"] = row["override_state"] or row["state"], row["state"]
        row["vex"] = VEX[row["state"]]
    counts = {s: sum(r["state"] == s for r in found) for s in VEX}
    counts |= {name: sum(counts[s] for s in states) for name, states in GROUPS.items()}
    wanted = GROUPS.get(state, (state,) if state else ())
    keep = []
    for row in found:
        if (wanted and row["state"] not in wanted) or (asset_id and row["asset_id"] != asset_id) or (text and text not in f"{row['cve']} {row['asset'] or ''} {row['vendor'] or ''} {row['product'] or ''}".lower()):
            continue
        row["intel"] = known[row["cve"]]
        if not kev or row["intel"].get("kev"):
            keep.append(row)
    order = list(VEX)
    keep.sort(key=lambda r: (r["state"] in ("not_applicable", "remediated"), not r["intel"].get("kev"), order.index(r["state"]), -(r["intel"].get("epss") or 0), r["cve"]))
    if sort in ("cvss", "epss"):
        keep.sort(key=lambda r: -(_number(r["intel"].get(sort))))
    elif sort == "last_seen":
        keep.sort(key=lambda r: r["last_seen"] or r["evaluated_at"], reverse=True)
    page = keep[offset:offset + limit]
    for row in page:
        row["versions_known"] = cve_enrichment.saved_ranges(row["cve"]) is not None
        row["check_available"] = row["cve"] in catalog
        finding = reported.get((row["cve"], row["asset_id"] or 0))
        row["finding_id"], row["finding_status"] = (finding["id"], finding["status"]) if finding else (0, "")
    return {"items": page, "total": len(keep), "counts": counts, "exploited": sum(r["state"] in GROUPS["affected"] and bool(known[r["cve"]].get("kev")) for r in found), "ready": bool(pocindex_mod.state.get("ready"))}


def _number(value: Any) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def detail(org_id: int, row_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """One comparison with the records it rests on."""
    with connect() as db:
        organization(db, org_id, user)
        row = db.execute("""SELECT p.*, a.value AS asset, a.ownership, a.exposure, a.criticality, t.vendor, t.product, t.version, t.origin, t.source, t.first_seen, t.last_seen FROM aem_applicability p LEFT JOIN aem_assets a ON a.id=p.asset_id
            LEFT JOIN aem_technologies t ON t.id=p.technology_id WHERE p.id=? AND p.org_id=?""", (row_id, org_id)).fetchone()
        if not row:
            raise NotFound("This evaluation does not exist.")
        out = loads(row, "basis", "evidence")
        out["observations"] = [loads(r, "details") for r in db.execute("SELECT id, source, kind, summary, details, observed_at FROM aem_observations WHERE org_id=? AND id IN (SELECT value FROM json_each(?)) ORDER BY observed_at DESC", (org_id, json.dumps(out["evidence"])))]
        out["finding"] = next((dict(r) for r in db.execute("SELECT id, status, owner, due_date FROM aem_findings WHERE org_id=? AND cve=? AND COALESCE(asset_id,0)=?", (org_id, out["cve"], out["asset_id"] or 0))), None)
    out["state"], out["evaluated_state"] = out["override_state"] or out["state"], out["state"]
    return {**out, "vex": VEX[out["state"]], "intel": intelligence(out["cve"]), "versions_known": cve_enrichment.saved_ranges(out["cve"]) is not None}


def cve_summary(cve: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """Assets of the profiles that this person may open and that a CVE may concern. For Vulnerability Intel. Creates no database."""
    from . import db as store
    empty = {"available": False, "tracked_assets": 0, "matching_assets": 0, "states": {}, "assets": []}
    if not store.DB.exists():
        return empty
    allowed = {o["id"]: o["name"] for o in store.organizations(user)}
    if not allowed:
        return empty
    ids = json.dumps(list(allowed))
    with connect() as db:
        tracked = db.execute("SELECT COUNT(*) FROM aem_assets WHERE approval<>'excluded' AND org_id IN (SELECT value FROM json_each(?))", (ids,)).fetchone()[0]
        found = db.execute("""SELECT p.id, p.org_id, p.asset_id, a.value AS name, a.type, COALESCE(NULLIF(p.override_state,''), p.state) AS state, p.evaluated_at FROM aem_applicability p LEFT JOIN aem_assets a ON a.id=p.asset_id
            WHERE p.cve=? AND p.org_id IN (SELECT value FROM json_each(?)) AND COALESCE(a.approval,'')<>'excluded'""", (cve.upper(), ids)).fetchall()
    order = list(VEX)
    found = sorted(found, key=lambda r: order.index(r["state"]))
    best: Dict[Tuple[int, int], Any] = {}
    for row in found:  # one asset can run two products that the CVE names
        best.setdefault((row["org_id"], row["asset_id"] or 0), row)
    states: Dict[str, int] = {}
    for row in best.values():
        states[row["state"]] = states.get(row["state"], 0) + 1
    return {"available": True, "tracked_assets": tracked, "matching_assets": len(best), "states": states,
            "assets": [{"id": r["asset_id"], "row_id": r["id"], "org_id": r["org_id"], "name": r["name"] or "Whole organization", "environment": allowed[r["org_id"]], "asset_type": r["type"] or "", "state": r["state"], "updated_at": r["evaluated_at"]} for r in list(best.values())[:15]]}


def override(org_id: int, row_id: int, state: str, justification: str, note: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """The decision of an analyst. An empty state withdraws it."""
    note = note.strip()[:2000]
    if state and state not in VEX:
        raise ValueError("Choose a valid state.")
    if state == "not_applicable" and justification not in JUSTIFICATIONS:
        raise ValueError("Say why the CVE does not apply.")
    if state and not note:
        raise ValueError("Add a note that explains the decision.")
    with connect(write=True) as db:
        organization(db, org_id, user)
        row = db.execute("SELECT p.*, COALESCE(t.version,'') AS version FROM aem_applicability p LEFT JOIN aem_technologies t ON t.id=p.technology_id WHERE p.id=? AND p.org_id=?", (row_id, org_id)).fetchone()
        if not row:
            raise NotFound("This evaluation does not exist.")
        db.execute("UPDATE aem_applicability SET override_state=?, justification=?, override_note=?, override_by=?, override_version=? WHERE id=?",
                   (state, justification if state == "not_applicable" else "", note, user_name(user), row["version"], row_id))
        audit(db, org_id, user, "decided" if state else "withdrew decision", "applicability", row_id, cve=row["cve"], before=row["override_state"] or row["state"], after=state or row["state"])
        _to_findings(db, org_id, now())
        out = db.execute("SELECT * FROM aem_applicability WHERE id=?", (row_id,)).fetchone()
        return {**loads(out, "basis", "evidence"), "vex": VEX[out["override_state"] or out["state"]]}


def vex(org_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """CycloneDX 1.5 VEX document with the present states."""
    with connect() as db:
        org = organization(db, org_id, user)
        items = [loads(r, "basis") for r in db.execute("SELECT p.*, t.product, t.version, t.vendor, t.cpe, a.value AS asset FROM aem_applicability p LEFT JOIN aem_technologies t ON t.id=p.technology_id LEFT JOIN aem_assets a ON a.id=p.asset_id WHERE p.org_id=? AND COALESCE(a.approval,'')<>'excluded' ORDER BY p.cve", (org_id,))]
    parts, found = {}, []
    for r in items:
        ref = f"asset-{r['asset_id'] or 0}-technology-{r['technology_id'] or 0}"
        parts[ref] = {"type": "application", "bom-ref": ref, "name": r["product"] or r["asset"] or "unknown", **({"version": r["version"]} if r["version"] else {}), **({"publisher": r["vendor"]} if r["vendor"] else {}), **({"cpe": r["cpe"]} if r["cpe"] else {}),
                      "properties": [{"name": "mantis:asset", "value": r["asset"] or "whole organization"}]}
        state = r["override_state"] or r["state"]
        found.append({"id": r["cve"], "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{r['cve']}"}, "affects": [{"ref": ref}],
                      "analysis": {"state": VEX[state], **({"justification": r["justification"]} if r["justification"] else {}), "detail": r["override_note"] if r["override_state"] else " ".join(r["basis"])}, "properties": [{"name": "mantis:state", "value": state}, {"name": "mantis:decided-by", "value": "analyst" if r["override_state"] else "automatic comparison"}, {"name": "mantis:evaluated-at", "value": r["evaluated_at"]}]})
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1, "metadata": {"timestamp": now(), "component": {"type": "application", "name": org["name"]}}, "components": list(parts.values()), "vulnerabilities": found}
