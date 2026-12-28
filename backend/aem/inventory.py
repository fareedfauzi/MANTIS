"""Assets, services and technologies.

`origin` says how a fact became known: asserted by the organization, observed by an assessment, or inferred. An
observation never turns into an assertion by itself, and sources that disagree are kept side by side.
"""
from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from typing import Any, Dict, Iterable, List

import ioc_identity
from infra_hunt_service import CONTENT_NETWORKS

from . import products
from .db import LEVELS, Conflict, NotFound, age_days, audit, connect, host_of, in_scope, loads, now, organization, user_name

TYPES = ("domain", "ip", "network", "webapp", "app", "repo", "cloud", "asn")
ORIGINS = ("asserted", "observed", "inferred")
EXPOSURES = ("internet", "internal", "unknown")
PLATFORMS = ("", "windows", "linux", "macos", "network")
MAX_ROWS = 50_000
CSV_FIELDS = ("type", "value", "name", "criticality", "exposure", "platform", "owner", "vendor", "product", "version", "cpe", "ecosystem")
# Published IPv4 ranges of Cloudflare and Fastly. An address there serves many unrelated customers.
_SHARED_NETWORKS = [ipaddress.ip_network(n) for n in ("173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 "
                                                      "162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 151.101.0.0/16 199.232.0.0/16 146.75.0.0/17").split()]


def freshness(stamp: str) -> str:
    days = age_days(stamp)
    return "fresh" if days < 7 else "aging" if days <= 30 else "stale"


def canonical(kind: str, value: str) -> tuple[str, str]:
    """(type, canonical value). An empty type is recognized from the value."""
    value, kind = str(value or "").strip(), str(kind or "").strip().lower()
    kind = {"subdomain": "domain", "host": "domain", "hostname": "domain", "cidr": "network", "url": "webapp", "application": "app", "repository": "repo", "bucket": "cloud", "cloud_bucket": "cloud"}.get(kind, kind)
    if not value or len(value) > 500:
        raise ValueError("Enter a value of up to 500 characters.")
    if not kind:
        if re.fullmatch(r"(?i)as\d{1,10}", value):
            kind = "asn"
        elif "/" in value and re.match(r"[0-9a-fA-F.:]+/\d+$", value):
            kind = "network"
        else:
            kind = {"ip": "ip", "domain": "domain", "url": "webapp"}.get(ioc_identity.normalize(value)[1], "app")
    if kind not in TYPES:
        raise ValueError(f'"{kind}" is not an asset type. Use {", ".join(TYPES)}.')
    if kind == "domain":
        return kind, ioc_identity.normalize(value.removeprefix("*."), "domain")[2]
    if kind == "ip":
        return kind, ioc_identity.normalize(value, "ip")[2]
    if kind == "network":
        return kind, str(ipaddress.ip_network(value, strict=False))
    if kind == "webapp":  # the page belongs to a finding, not to the asset
        url = ioc_identity.normalize(value if "://" in value else f"https://{value}", "url")[2]
        return kind, re.match(r"[a-z]+://[^/]+", url)[0]
    if kind == "asn":
        if not (match := re.fullmatch(r"(?i)(?:as)?(\d{1,10})", value)):
            raise ValueError(f'"{value}" is not an AS number.')
        return kind, f"AS{int(match[1])}"
    return kind, re.sub(r"\s+", " ", value).lower()


def is_shared_network(kind: str, value: str, network_name: str = "") -> bool:
    if any(word in network_name.lower() for word in CONTENT_NETWORKS):
        return True
    host = host_of(value) if kind == "webapp" else value
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(address in network for network in _SHARED_NETWORKS if network.version == address.version)


def _choice(value: Any, allowed: Iterable[str], default: str, label: str) -> str:
    text = str(value or "").strip().lower() or default
    if text not in allowed:
        raise ValueError(f'"{value}" is not a valid {label}. Use {", ".join(a for a in allowed if a)}.')
    return text


# ---- Writing. These functions run inside a transaction of the caller. ----
def observe(db, org_id: int, asset_id: int | None, source: str, kind: str, summary: str, observed_at: str, details: Dict[str, Any] | None = None, import_id: int | None = None) -> int:
    return db.execute("INSERT INTO aem_observations(org_id, asset_id, import_id, source, kind, summary, details, observed_at, recorded_at) VALUES(?,?,?,?,?,?,?,?,?)",
                      (org_id, asset_id, import_id, source, kind, summary[:500], json.dumps(details or {}), observed_at, now())).lastrowid


def put_asset(db, org: Dict[str, Any], kind: str, value: str, origin: str, source: str, seen: str, **fields: Any) -> tuple[int, bool]:
    """(asset ID, whether it is new). Observations wait for approval and never change what the organization asserted."""
    kind, value = canonical(kind, value)
    row = db.execute("SELECT * FROM aem_assets WHERE org_id=? AND type=? AND value=?", (org["id"], kind, value)).fetchone()
    given = {k: v for k, v in fields.items() if v}
    if not row:
        shared = is_shared_network(kind, value, given.pop("network_name", ""))
        data = {"org_id": org["id"], "type": kind, "value": value, "origin": origin, "approval": "approved" if origin == "asserted" else "pending", "shared_network": int(shared), "discovered_by": source,
                "first_seen": seen, "last_seen": seen, **given}
        return db.execute(f"INSERT INTO aem_assets({','.join(data)}) VALUES({','.join('?' * len(data))})", tuple(data.values())).lastrowid, True
    changes: Dict[str, Any] = {"first_seen": min(row["first_seen"], seen), "last_seen": max(row["last_seen"], seen)}
    given.pop("network_name", "")
    if origin == "asserted":
        changes |= {"origin": "asserted", "approval": "approved", **given}
    else:  # only fills what nobody stated
        changes |= {k: v for k, v in given.items() if row[k] in ("", "unknown")}
    db.execute(f"UPDATE aem_assets SET {','.join(f'{k}=?' for k in changes)} WHERE id=?", (*changes.values(), row["id"]))
    return row["id"], False


def put_technology(db, org_id: int, asset_id: int | None, origin: str, source: str, seen: str, vendor: str = "", product: str = "", version: str = "", cpe: str = "", ecosystem: str = "", observation_id: int | None = None) -> int:
    cpe, parts = products.cpe_23(cpe), products.cpe_parts(cpe)
    product = re.sub(r"\s+", " ", product or (parts[2].replace("_", " ") if parts else "")).strip()[:200]
    version, ecosystem = re.sub(r"\s+", " ", str(version or (parts[3] if parts else ""))).strip()[:80], str(ecosystem or "").strip().lower()[:40]
    if not product:
        raise ValueError("Enter a product or a CPE name.")
    product_key = f"{ecosystem}:{product.lower()}" if ecosystem else products.key(vendor, product, cpe)
    row = db.execute("SELECT * FROM aem_technologies WHERE org_id=? AND COALESCE(asset_id,0)=? AND product_key=? AND origin=? AND source=?", (org_id, asset_id or 0, product_key, origin, source)).fetchone()
    if row:
        if seen >= row["last_seen"]:  # an older file adds history but does not replace the present version
            changed = bool(version) and version != row["version"]
            db.execute("UPDATE aem_technologies SET version=?, cpe=?, vendor=?, last_seen=?, observation_id=COALESCE(?, observation_id), superseded=CASE WHEN ? THEN 0 ELSE superseded END WHERE id=?",
                       (version or row["version"], cpe or row["cpe"], vendor or row["vendor"], seen, observation_id, changed, row["id"]))
        else:
            db.execute("UPDATE aem_technologies SET first_seen=MIN(first_seen, ?) WHERE id=?", (seen, row["id"]))
        tech_id = row["id"]
    else:
        tech_id = db.execute("INSERT INTO aem_technologies(org_id, asset_id, vendor, product, product_key, version, cpe, ecosystem, origin, source, observation_id, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (org_id, asset_id, vendor.strip()[:200], product, product_key, version, cpe, ecosystem, origin, source, observation_id, seen, seen)).lastrowid
    flag_conflicts(db, org_id, asset_id, product_key)
    return tech_id


def flag_conflicts(db, org_id: int, asset_id: int | None, product_key: str) -> None:
    rows = db.execute("SELECT id, version FROM aem_technologies WHERE org_id=? AND COALESCE(asset_id,0)=? AND product_key=? AND superseded=0", (org_id, asset_id or 0, product_key)).fetchall()
    versions = [r["version"] for r in rows if r["version"]]
    differs = any(v != versions[0] and products.compare(versions[0], v) != 0 for v in versions[1:])
    db.execute("UPDATE aem_technologies SET conflict=? WHERE org_id=? AND COALESCE(asset_id,0)=? AND product_key=? AND superseded=0", (int(differs), org_id, asset_id or 0, product_key))


def put_service(db, org_id: int, asset_id: int, protocol: str, port: int, seen: str, name: str = "", product: str = "", version: str = "", confidence: int | None = None) -> None:
    db.execute("""INSERT INTO aem_services(org_id, asset_id, protocol, port, name, product, version, confidence, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(asset_id, protocol, port) DO UPDATE SET name=CASE WHEN excluded.last_seen>=last_seen THEN excluded.name ELSE name END, product=CASE WHEN excluded.last_seen>=last_seen THEN excluded.product ELSE product END,
        version=CASE WHEN excluded.last_seen>=last_seen THEN excluded.version ELSE version END, confidence=CASE WHEN excluded.last_seen>=last_seen THEN excluded.confidence ELSE confidence END,
        first_seen=MIN(first_seen, excluded.first_seen), last_seen=MAX(last_seen, excluded.last_seen)""", (org_id, asset_id, protocol, port, name[:80], product[:200], version[:80], confidence, seen, seen))


def _asset_fields(data: Dict[str, Any]) -> Dict[str, Any]:
    out = {}
    if data.get("criticality"):
        out["criticality"] = _choice(data["criticality"], LEVELS, "medium", "criticality")
    if data.get("exposure"):
        out["exposure"] = _choice(data["exposure"], EXPOSURES, "unknown", "exposure")
    if data.get("platform"):
        out["platform"] = _choice(data["platform"], PLATFORMS, "", "platform")
    for field in ("name", "owner"):
        if data.get(field):
            out[field] = str(data[field]).strip()[:200]
    return out


# ---- Entry by hand and from an inventory file ----
def add_asset(org_id: int, data: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    with connect(write=True) as db:
        org, stamp = organization(db, org_id, user), now()
        asset_id, new = put_asset(db, org, data.get("type", ""), data.get("value", ""), "asserted", f"entered by {user_name(user)}", stamp, **_asset_fields(data))
        if data.get("product") or data.get("cpe"):
            note = observe(db, org_id, asset_id, "manual", "inventory", f"{user_name(user)} entered {data.get('product') or data.get('cpe')} {data.get('version') or ''}".strip(), stamp)
            put_technology(db, org_id, asset_id, "asserted", "inventory", stamp, observation_id=note, **{k: str(data.get(k) or "") for k in ("vendor", "product", "version", "cpe", "ecosystem")})
        audit(db, org_id, user, "added" if new else "changed", "asset", asset_id)
    return {**asset(org_id, asset_id, user), "new": new}


def add_technology(org_id: int, data: Dict[str, Any], user: Dict[str, Any]) -> int:
    with connect(write=True) as db:
        organization(db, org_id, user)
        asset_id, stamp = data.get("asset_id"), now()
        if asset_id is not None:
            _asset_row(db, org_id, asset_id)
        text = {k: str(data.get(k) or "") for k in ("vendor", "product", "version", "cpe", "ecosystem")}
        note = observe(db, org_id, asset_id, "manual", "inventory", f"{user_name(user)} entered {text['product'] or text['cpe']} {text['version']}".strip(), stamp)
        tech_id = put_technology(db, org_id, asset_id, "asserted", "inventory", stamp, observation_id=note, **text)
        audit(db, org_id, user, "added", "technology", tech_id)
        return tech_id


def delete_technology(org_id: int, tech_id: int, user: Dict[str, Any]) -> None:
    with connect(write=True) as db:
        organization(db, org_id, user)
        row = db.execute("SELECT * FROM aem_technologies WHERE id=? AND org_id=?", (tech_id, org_id)).fetchone()
        if not row:
            raise NotFound("This technology does not exist.")
        db.execute("DELETE FROM aem_technologies WHERE id=?", (tech_id,))
        flag_conflicts(db, org_id, row["asset_id"], row["product_key"])
        audit(db, org_id, user, "deleted", "technology", tech_id)


def read_table(raw: bytes) -> List[Dict[str, str]]:
    """Rows of a CSV file or of a JSON list of objects."""
    text = raw.decode("utf-8-sig")
    if text.lstrip()[:1] in ("[", "{"):
        data = json.loads(text)
        data = data if isinstance(data, list) else data.get("assets")
        if not isinstance(data, list) or not all(isinstance(r, dict) for r in data):
            raise ValueError("The JSON file must hold a list of assets.")
        rows = [{str(k).strip().lower(): "" if v is None else str(v) for k, v in r.items()} for r in data[:MAX_ROWS + 1]]
    else:
        lines = csv.DictReader(io.StringIO(text), dialect=_dialect(text))
        if "value" not in [str(f or "").strip().lower() for f in lines.fieldnames or []]:
            raise ValueError(f'The file has no column "value". Known columns: {", ".join(CSV_FIELDS)}.')
        rows = []
        for row in lines:
            rows.append({str(k).strip().lower(): v or "" for k, v in row.items() if k and not isinstance(v, list)})
            if len(rows) > MAX_ROWS:
                break
    if len(rows) > MAX_ROWS:
        raise ValueError(f"The file has more than {MAX_ROWS:,} rows. Split it.")
    return rows


def _dialect(text: str):
    first = text.lstrip().split("\n", 1)[0]
    return type("Table", (csv.excel,), {"delimiter": max(",;\t", key=first.count)})


def import_inventory(db, org: Dict[str, Any], raw: bytes, import_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The organization's own list: its rows count as asserted."""
    stats: Dict[str, Any] = {"rows": 0, "new_assets": 0, "known_assets": 0, "technologies": 0, "rejected": 0, "problems": []}
    stamp = now()
    for number, row in enumerate(read_table(raw), start=2):
        if not any(row.values()):
            continue
        stats["rows"] += 1
        db.execute("SAVEPOINT inventory_row")
        try:
            if row.get("origin", "").strip() not in ("", "asserted"):
                raise ValueError("this fact was observed, not stated by the organization. Clear the column origin to state it.")
            clean = {k: re.sub(r"^'(?=[=+\-@])", "", row.get(k, "")).strip() for k in CSV_FIELDS}  # as MANTIS exports it
            asset_id, new = put_asset(db, org, clean["type"], clean["value"], "asserted", "inventory file", stamp, **_asset_fields(clean))
            if clean["product"] or clean["cpe"]:
                note = observe(db, org["id"], asset_id, "inventory", "inventory", f"Inventory lists {clean['product'] or clean['cpe']} {clean['version']}".strip(), stamp, import_id=import_id)
                put_technology(db, org["id"], asset_id, "asserted", "inventory", stamp, observation_id=note, **{k: clean[k] for k in ("vendor", "product", "version", "cpe", "ecosystem")})
                stats["technologies"] += 1
            stats["new_assets" if new else "known_assets"] += 1
            db.execute("RELEASE inventory_row")
        except ValueError as exc:
            db.execute("ROLLBACK TO inventory_row")
            db.execute("RELEASE inventory_row")
            stats["rejected"] += 1
            if len(stats["problems"]) < 50:
                stats["problems"].append(f"Row {number}: {exc}"[:300])
    return stats


# ---- Reading ----
def _asset_row(db, org_id: int, asset_id: int):
    row = db.execute("SELECT * FROM aem_assets WHERE id=? AND org_id=?", (asset_id, org_id)).fetchone()
    if not row:
        raise NotFound("This asset does not exist.")
    return row


def assets(org_id: int, user: Dict[str, Any], q: str = "", type: str = "", origin: str = "", approval: str = "", exposure: str = "", criticality: str = "", conflicts: bool = False, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    where, args = ["a.org_id=?"], [org_id]
    for column, value in (("type", type), ("origin", origin), ("approval", approval), ("exposure", exposure), ("criticality", criticality)):
        if value:
            where.append(f"a.{column}=?")
            args.append(value)
    if conflicts:
        where.append("EXISTS (SELECT 1 FROM aem_technologies t WHERE t.asset_id=a.id AND t.conflict=1)")
    if q.strip():
        like = "%" + re.sub(r"([%_^])", r"^\1", q.strip().lower()) + "%"
        where.append("(a.value LIKE ? ESCAPE '^' OR LOWER(a.name) LIKE ? ESCAPE '^' OR EXISTS (SELECT 1 FROM aem_technologies t WHERE t.asset_id=a.id AND LOWER(t.vendor || ' ' || t.product || ' ' || t.version) LIKE ? ESCAPE '^'))")
        args += [like] * 3
    clause = " AND ".join(where)
    with connect() as db:
        org = organization(db, org_id, user)
        rows = [dict(r) for r in db.execute(f"""SELECT a.*, (SELECT COUNT(*) FROM aem_services s WHERE s.asset_id=a.id) AS services,
            (SELECT COUNT(*) FROM aem_findings f WHERE f.asset_id=a.id AND f.status NOT IN ('resolved','dismissed')) AS open_findings FROM aem_assets a WHERE {clause}
            ORDER BY CASE a.criticality WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, a.value LIMIT ? OFFSET ?""", (*args, limit, offset))]
        found: Dict[int, List[Dict[str, Any]]] = {}
        if rows:
            for t in db.execute(f"SELECT * FROM aem_technologies WHERE superseded=0 AND asset_id IN ({','.join('?' * len(rows))}) ORDER BY product", [r["id"] for r in rows]):
                found.setdefault(t["asset_id"], []).append(dict(t))
        for row in rows:
            row.update(technologies=found.get(row["id"], []), in_scope=in_scope(org, row["type"], row["value"]), freshness=freshness(row["last_seen"]))
        counts = {name: db.execute(f"SELECT COUNT(*) FROM aem_assets a WHERE a.org_id=? AND {extra}", (org_id,)).fetchone()[0] for name, extra in
                  (("all", "1"), ("pending", "a.approval='pending'"), ("conflicts", "EXISTS (SELECT 1 FROM aem_technologies t WHERE t.asset_id=a.id AND t.conflict=1)"))}
        return {"items": rows, "total": db.execute(f"SELECT COUNT(*) FROM aem_assets a WHERE {clause}", args).fetchone()[0], "counts": counts}


def asset(org_id: int, asset_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    with connect() as db:
        org = organization(db, org_id, user)
        row = dict(_asset_row(db, org_id, asset_id))
        some = lambda sql, *more: [dict(r) for r in db.execute(sql, (asset_id, *more))]
        return {**row, "in_scope": in_scope(org, row["type"], row["value"]), "freshness": freshness(row["last_seen"]),
                "services": some("SELECT * FROM aem_services WHERE asset_id=? ORDER BY port"),
                "technologies": [{**t, "freshness": freshness(t["last_seen"])} for t in some("SELECT * FROM aem_technologies WHERE asset_id=? ORDER BY product_key, superseded, origin")],
                "related": some("SELECT a.id, a.type, a.value, r.kind FROM aem_relations r JOIN aem_assets a ON a.id = CASE WHEN r.left_id=?1 THEN r.right_id ELSE r.left_id END WHERE ?1 IN (r.left_id, r.right_id)"),
                "findings": some("SELECT id, title, cve, severity, status FROM aem_findings WHERE asset_id=? ORDER BY last_seen DESC LIMIT 100"),
                "observations": [loads(o, "details") for o in some("SELECT id, source, kind, summary, details, observed_at, recorded_at FROM aem_observations WHERE asset_id=? ORDER BY observed_at DESC, id DESC LIMIT 200")]}


def technologies(org_id: int, user: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Technologies of the whole organization, which no single asset names."""
    with connect() as db:
        organization(db, org_id, user)
        return [dict(r) for r in db.execute("SELECT * FROM aem_technologies WHERE org_id=? AND asset_id IS NULL ORDER BY product", (org_id,))]


# ---- Decisions ----
def change_asset(org_id: int, asset_id: int, data: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    with connect(write=True) as db:
        organization(db, org_id, user)
        before = _asset_row(db, org_id, asset_id)
        changes: Dict[str, Any] = {}
        for field, allowed in (("criticality", LEVELS), ("exposure", EXPOSURES), ("platform", PLATFORMS)):
            if data.get(field) is not None:
                changes[field] = _choice(data[field], allowed, "" if field == "platform" else before[field], field)
        for field in ("name", "owner"):
            if data.get(field) is not None:
                changes[field] = str(data[field]).strip()[:200]
        if data.get("shared_network") is not None:
            changes["shared_network"] = int(bool(data["shared_network"]))
        changes = {k: v for k, v in changes.items() if before[k] != v}
        if changes:
            db.execute(f"UPDATE aem_assets SET {','.join(f'{k}=?' for k in changes)} WHERE id=?", (*changes.values(), asset_id))
            audit(db, org_id, user, "changed", "asset", asset_id, fields=sorted(changes))
    return asset(org_id, asset_id, user)


def decide(org_id: int, asset_id: int, approval: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """Approval says that the asset belongs to the organization. The origin stays: it was still observed, not asserted."""
    if approval not in ("approved", "excluded", "pending"):
        raise ValueError("Choose approved, excluded or pending.")
    with connect(write=True) as db:
        organization(db, org_id, user)
        before = _asset_row(db, org_id, asset_id)["approval"]
        if before != approval:
            db.execute("UPDATE aem_assets SET approval=? WHERE id=?", (approval, asset_id))
            audit(db, org_id, user, approval, "asset", asset_id, before=before)
    return asset(org_id, asset_id, user)


def resolve_conflict(org_id: int, asset_id: int, technology_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The analyst says which version is right. The other rows stay as history, and a new version opens the question again."""
    with connect(write=True) as db:
        organization(db, org_id, user)
        _asset_row(db, org_id, asset_id)
        row = db.execute("SELECT * FROM aem_technologies WHERE id=? AND asset_id=? AND org_id=?", (technology_id, asset_id, org_id)).fetchone()
        if not row:
            raise NotFound("This technology does not exist.")
        if not row["conflict"]:
            raise Conflict("The sources agree on this version. Load the asset again.")
        db.execute("UPDATE aem_technologies SET superseded=(id<>?), conflict=0 WHERE org_id=? AND asset_id=? AND product_key=?", (technology_id, org_id, asset_id, row["product_key"]))
        observe(db, org_id, asset_id, "manual", "decision", f"{user_name(user)} confirmed {row['product']} {row['version']} from {row['source']}", now())
        audit(db, org_id, user, "resolved conflict", "technology", technology_id, product=row["product"], version=row["version"])
    return asset(org_id, asset_id, user)


def delete_asset(org_id: int, asset_id: int, user: Dict[str, Any]) -> None:
    with connect(write=True) as db:
        organization(db, org_id, user)
        _asset_row(db, org_id, asset_id)
        db.execute("DELETE FROM aem_assets WHERE id=?", (asset_id,))
        audit(db, org_id, user, "deleted", "asset", asset_id)


def export_csv(org_id: int, user: Dict[str, Any]) -> str:
    safe = lambda v: "'" + v if str(v)[:1] in ("=", "+", "-", "@", "\t", "\r") else v
    with connect(write=True) as db:
        organization(db, org_id, user)
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow([*CSV_FIELDS, "origin", "approval", "source", "last_seen"])
        for r in db.execute("SELECT a.*, t.vendor, t.product, t.version, t.cpe, t.ecosystem, t.source AS tech_source, t.origin AS tech_origin, t.last_seen AS tech_seen FROM aem_assets a LEFT JOIN aem_technologies t ON t.asset_id=a.id AND t.superseded=0 WHERE a.org_id=? ORDER BY a.value, t.product", (org_id,)):
            writer.writerow([safe(r[f] or "") for f in CSV_FIELDS] + [r["tech_origin"] or r["origin"], r["approval"], safe(r["tech_source"] or r["discovered_by"]), r["tech_seen"] or r["last_seen"]])
        audit(db, org_id, user, "exported", "assets")
        return out.getvalue()
