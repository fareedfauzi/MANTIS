"""What other modules already know about an organization or one of its assets.

Suggestions come from saved investigations, stealer logs and earlier imports. Nothing here searches for hosts: every value
was stored before, keeps its source, and becomes an asset only when a person says whose it is.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
from typing import Any, Callable, Dict, List

from . import inventory
from .db import NotFound, _scope_domain, audit, connect, in_scope, moment, now, organization, user_name

logger = logging.getLogger("mantis.aem")
MAX_RUNS = 100
SOURCES = {"infra": "Infra Search", "stealer": "Stealer logs", "profile": "Organization profile"}


def _kind(value: str) -> str:
    try:
        ipaddress.ip_address(value)
        return "ip"
    except ValueError:
        return "domain"


def _from_investigations(org: Dict[str, Any], user: Dict[str, Any], add: Callable) -> None:
    """Hosts in the investigations that this person saved or ran. Other people's investigations stay with them."""
    import infra_hunt_service
    for run in infra_hunt_service.list_investigations(user, limit=MAX_RUNS)["items"]:
        found = infra_hunt_service.get_investigation(run["id"], user)
        if not found:
            continue
        seed = str(found.get("seed") or "").strip().lower()
        host = inventory.host_of(seed) or seed
        own_seed, searched = in_scope(org, _kind(host), host), found["persistence"].get("searched_at") or run["started_at"]
        if own_seed:
            add(_kind(host), host, "infra", "in_scope", f"You searched for it in Infra Search on {searched[:10]}.", str(run["id"]), searched, [])
        for row in found.get("associated_hosts") or []:
            value, kind = str(row.get("value") or "").lower(), row.get("value_type")
            # Every user of a shared profile reads its assets, so the terms of the source must allow a case as well.
            if kind not in ("ip", "domain") or not (row.get("permissions") or {}).get("case"):
                continue
            providers = [str(p) for p in row.get("providers") or []]
            own = in_scope(org, kind, value)
            if own or own_seed:
                text = f"{', '.join(providers) or 'A provider'} named it in the records about {host}."
                add(kind, value, "infra", "in_scope" if own else "related", text, str(run["id"]), row.get("last_seen") or searched, providers, row.get("shared", {}).get("status") == "possibly_shared")


def _from_stealer(org: Dict[str, Any], user: Dict[str, Any], add: Callable) -> None:
    import credential_stealer
    hosts: Dict[str, Dict[str, Any]] = {}
    for row in credential_stealer.organization_references(org["domains"])["items"] if org["domains"] else ():
        if row["host"]:
            seen = hosts.setdefault(row["host"], {"count": 0, "last": ""})
            seen["count"] += 1
            seen["last"] = max(seen["last"], row["last_seen"])
    for host, seen in hosts.items():
        add(_kind(host), host, "stealer", "in_scope", f"{seen['count']} stolen login{'s' if seen['count'] != 1 else ''} name this site.", "", seen["last"], [])


def suggestions(org_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """Hosts that are not in the inventory yet, and domains of owned assets that the profile does not name."""
    with connect() as db:
        org = organization(db, org_id, user)
        known = {(r[0], r[1]) for r in db.execute("SELECT type, value FROM aem_assets WHERE org_id=?", (org_id,))}
        outside = [r[0] for r in db.execute("SELECT value FROM aem_assets WHERE org_id=? AND type='domain' AND approval='approved' AND ownership='owned'", (org_id,)) if not in_scope(org, "domain", r[0])]
    found: Dict[tuple, Dict[str, Any]] = {}

    def add(kind: str, value: str, source: str, scope: str, reason: str, ref: str, seen: str, providers: List[str], shared: bool = False) -> None:
        try:
            kind, value = inventory.canonical(kind, value)
        except ValueError:
            return
        if (kind, value) in known:
            return
        row = found.setdefault((kind, value), {"type": kind, "value": value, "scope": scope, "last_seen": "", "shared_network": inventory.is_shared_network(kind, value) or shared, "evidence": []})
        row["scope"] = "in_scope" if "in_scope" in (scope, row["scope"]) else scope
        row["last_seen"] = max(row["last_seen"], moment(seen))
        if len(row["evidence"]) < 5 and reason not in [e["text"] for e in row["evidence"]]:
            row["evidence"].append({"source": source, "label": SOURCES[source], "text": reason, "ref": ref, "providers": providers})

    problems = []
    for name, call in (("infra", _from_investigations), ("stealer", _from_stealer)):
        try:
            call(org, user, add)
        except Exception as exc:
            logger.warning("%s could not be read for asset suggestions (%s)", SOURCES[name], type(exc).__name__)
            problems.append(f"{SOURCES[name]} could not be read.")
    domains = []
    for value in outside:
        labels = value.split(".")
        for size in (2, 3):
            try:
                domains.append(_scope_domain(".".join(labels[-size:])))
                break
            except ValueError:
                continue
    items = sorted(found.values(), key=lambda r: (r["scope"] != "in_scope", r["value"]))
    return {"items": items, "total": len(items), "domains": sorted(set(domains)), "problems": problems, "checked": bool(org["domains"] or org["networks"])}


def accept(org_id: int, wanted: List[Dict[str, str]], ownership: str, user: Dict[str, Any]) -> int:
    """Adds suggestions to the inventory, or excludes them. The values are looked up again, so a browser cannot invent a source."""
    if ownership not in (*inventory.OWNERSHIP, "excluded"):
        raise ValueError("Say whose the asset is.")
    offered = {(r["type"], r["value"]): r for r in suggestions(org_id, user)["items"]}
    rows = [offered.get((w.get("type"), w.get("value"))) for w in wanted]
    if not rows or None in rows:
        raise NotFound("This suggestion does not exist any more. Load the list again.")
    with connect(write=True) as db:
        org = organization(db, org_id, user)
        for row in rows:
            seen, labels = row["last_seen"] or now(), sorted({e["label"] for e in row["evidence"]})
            asset_id, _ = inventory.put_asset(db, org, row["type"], row["value"], "observed", ", ".join(labels), seen, shared_network=int(row["shared_network"]))
            for e in row["evidence"]:
                inventory.observe(db, org_id, asset_id, e["label"], "suggestion", e["text"], seen, {"reference": e["ref"], "providers": e["providers"], "relationship": "in the profile" if row["scope"] == "in_scope" else "possible relationship"})
            approval = "excluded" if ownership == "excluded" else "approved"
            db.execute("UPDATE aem_assets SET approval=?, ownership=? WHERE id=?", (approval, "unknown" if approval == "excluded" else ownership, asset_id))
            inventory.observe(db, org_id, asset_id, "manual", "decision", f"{user_name(user)} {'excluded this suggestion' if approval == 'excluded' else 'accepted this suggestion as ' + ownership.replace('_', ' ')}", now())
            audit(db, org_id, user, approval, "asset", asset_id, before="suggested", ownership=ownership)
    return len(rows)


# ---- One asset in the other modules ----
def context(org_id: int, asset_id: int, user: Dict[str, Any]) -> List[Dict[str, Any]]:
    """What the other modules store about this asset, read now and not copied. Each entry says whether the module answered."""
    with connect() as db:
        organization(db, org_id, user)
        row = dict(inventory._asset_row(db, org_id, asset_id))
    kind, value = row["type"], row["value"]
    if kind == "webapp":
        value = inventory.host_of(value)
        kind = _kind(value)
    if kind not in ("ip", "domain", "asn", "network"):
        return []

    def registry() -> Dict[str, Any]:
        import ti_cases
        found = ti_cases.lookup(value, kind, str(user.get("username") or ""), str(user.get("role") or "") == "admin") if kind in ("ip", "domain") else None
        cases = [{"id": c["id"], "label": c.get("name") or c.get("case_id") or "", "note": c.get("case_id") or ""} for c in (found or {}).get("related_cases") or []]
        return {"total": len(cases) or int(bool(found)), "text": f"In the indicator registry as {found['assessment'].replace('_', ' ')}." if found else "", "items": cases[:10]}

    def exposure() -> Dict[str, Any]:
        import exposure_monitor
        found = exposure_monitor.lookup(value, kind) if kind in ("ip", "domain") else {"matches": [], "note": ""}
        return {"total": len(found["matches"]), "text": found["note"] if found["matches"] else "", "items": [{"id": m["tool_id"], "label": m["name"], "note": f"port {m['port'] or 'unknown'}, last checked {str(m['last_checked'])[:10]}"} for m in found["matches"][:10]]}

    def articles() -> Dict[str, Any]:
        import cti_query
        found = cti_query.article_mentions(kind, value, 10) if kind in ("ip", "domain") else {"total": 0, "articles": []}
        return {"total": found["total"], "text": "", "items": [{"id": a["id"], "label": a["title"], "note": f"{a['source']}, {str(a['published'])[:10]}"} for a in found["articles"][:10]]}

    def stealer() -> Dict[str, Any]:
        import credential_stealer
        found = [r for r in credential_stealer.organization_references([value], 200)["items"] if r["host"] == value or r["account_domain"] == value] if kind == "domain" else []
        return {"total": len(found), "text": "", "items": [{"id": r["id"], "label": f"{r['stealer_family'] or 'Unknown family'} log", "note": f"last seen {r['last_seen'][:10]}"} for r in found[:5]]}

    def investigations() -> Dict[str, Any]:
        import infra_hunt_service
        found = infra_hunt_service.list_investigations(user, q=value, limit=5)
        return {"total": found["total"], "text": "", "items": [{"id": r["id"], "label": r["title"] or r["seed"], "note": str(r["started_at"])[:10]} for r in found["items"]]}

    out = []
    for key, label, call in (("cases", "Case Manager", registry), ("infra", "Infra Search", investigations), ("exposure", "C2 and Tool Exposure", exposure), ("articles", "CTI Articles", articles), ("stealer", "Credential Stealer Intelligence", stealer)):
        try:
            out.append({"key": key, "label": label, "state": "ok", **call()})
        except Exception as exc:
            logger.warning("%s could not be read for an asset (%s)", label, type(exc).__name__)
            out.append({"key": key, "label": label, "state": "unavailable", "total": 0, "text": f"{label} could not be read.", "items": []})
    return out


# ---- Relationships, for Visualization Tools ----
_MAX_NODES = 60


def diagram(org_id: int, user: Dict[str, Any], asset_id: int = 0) -> Dict[str, Any]:
    """Nodes and lines for the diagram editor. A line stands for a stored relation, and its label says which one."""
    with connect() as db:
        org = organization(db, org_id, user)
        rows = {r["id"]: dict(r) for r in db.execute("SELECT * FROM aem_assets WHERE org_id=? AND approval<>'excluded'", (org_id,))}
        if asset_id and asset_id not in rows:
            inventory._asset_row(db, org_id, asset_id)  # refuses an asset of another profile
            raise ValueError("This asset was excluded from the profile.")
        links = [tuple(r) for r in db.execute("SELECT left_id, right_id, kind FROM aem_relations WHERE org_id=?", (org_id,)) if r[0] in rows and r[1] in rows]
        findings = [dict(r) for r in db.execute("SELECT id, asset_id, title, cve, severity FROM aem_findings WHERE org_id=? AND asset_id IS NOT NULL AND status NOT IN ('resolved','dismissed') ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END, id", (org_id,))]
        techs = [dict(r) for r in db.execute("SELECT asset_id, product, version FROM aem_technologies WHERE org_id=? AND asset_id IS NOT NULL AND superseded=0 ORDER BY product", (org_id,))]
    if asset_id:
        near = {asset_id} | {b for a, b, _ in links if a == asset_id} | {a for a, b, _ in links if b == asset_id}
    else:
        busy: Dict[int, int] = {}
        for f in findings:
            busy[f["asset_id"]] = busy.get(f["asset_id"], 0) + 1
        near = set(sorted((i for i, r in rows.items() if r["approval"] == "approved"), key=lambda i: (-busy.get(i, 0), rows[i]["value"]))[:25])
    nodes, edges = [], []

    def node(key: str, kind: str, label: str, sub: str, column: int) -> None:
        line = sum(n["_c"] == column for n in nodes)
        nodes.append({"id": key, "type": kind, "label": label[:80], "sub": sub[:80], "x": 80 + column * 300, "y": 80 + line * 110, "color": "#facc15" if column < 2 else "#94a3b8", "status": "none", "_c": column})

    edge = lambda a, b, label: edges.append({"id": f"e{len(edges) + 1}", "from": a, "to": b, "label": label, "color": "#94a3b8", "dir": "none", "width": 1.5})
    if not asset_id:
        node("org", "workstation", org["name"], "Organization", 0)
    for i in sorted(near, key=lambda i: rows[i]["value"]):
        r = rows[i]
        node(f"a{i}", "workstation", r["name"] if r["type"] == "certificate" and r["name"] else r["value"], f"{r['type']}, {r['ownership'].replace('_', ' ')}", 1 if i != asset_id else 0)
        if not asset_id:
            edge("org", f"a{i}", r["ownership"].replace("_", " "))
    for a, b, kind in links:
        if a in near and b in near:
            edge(f"a{a}", f"a{b}", kind)
    for t in [t for t in techs if t["asset_id"] == asset_id][:12] if asset_id else ():
        node(f"t{len(nodes)}", "workstation", f"{t['product']} {t['version']}".strip(), "Technology", 2)
        edge(f"a{asset_id}", nodes[-1]["id"], "runs")
    for f in [f for f in findings if f["asset_id"] in near]:
        if len(nodes) >= _MAX_NODES:
            break
        node(f"f{f['id']}", "workstation", f["cve"] or f["title"], f"{f['severity']} finding", 3)
        edge(f"a{f['asset_id']}", f"f{f['id']}", "open finding")
    for n in nodes:
        del n["_c"]
    title = f"{rows[asset_id]['value'] if asset_id else org['name']}: exposure"
    return {"title": title[:120], "nodes": nodes, "edges": edges, "shown": len(near), "total": len(rows) if not asset_id else len(near)}
