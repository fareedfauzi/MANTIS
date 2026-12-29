"""aem.db: tables, access to organization profiles, and the audit log.

Each row belongs to one organization. Every function that reads or changes one takes the profile from `organization()`,
which is the only place that decides who may open it.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List

import data_safety
import ioc_identity

DB = Path(data_safety.DATA_DIR) / "aem.db"
LEVELS = ("critical", "high", "medium", "low")
_ready: set = set()
_ready_lock = threading.Lock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS aem_organizations (
    id INTEGER PRIMARY KEY, owner_id TEXT NOT NULL, owner_name TEXT NOT NULL DEFAULT '', name TEXT NOT NULL,
    aliases TEXT NOT NULL DEFAULT '[]', sector TEXT NOT NULL DEFAULT '', country TEXT NOT NULL DEFAULT '', regions TEXT NOT NULL DEFAULT '[]',
    domains TEXT NOT NULL DEFAULT '[]', networks TEXT NOT NULL DEFAULT '[]', interests TEXT NOT NULL DEFAULT '[]', notes TEXT NOT NULL DEFAULT '',
    is_lab INTEGER NOT NULL DEFAULT 0, is_shared INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    evaluated_at TEXT NOT NULL DEFAULT '', correlated_at TEXT NOT NULL DEFAULT '', run_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS aem_audit_log (  -- without a foreign key: the note about a deletion must stay
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, user_id TEXT NOT NULL, username TEXT NOT NULL, action TEXT NOT NULL, entity TEXT NOT NULL,
    entity_id INTEGER, details TEXT NOT NULL DEFAULT '{}', created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aem_assets (
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, type TEXT NOT NULL, value TEXT NOT NULL, name TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL, approval TEXT NOT NULL, criticality TEXT NOT NULL DEFAULT 'medium', exposure TEXT NOT NULL DEFAULT 'unknown', platform TEXT NOT NULL DEFAULT '',
    shared_network INTEGER NOT NULL DEFAULT 0, owner TEXT NOT NULL DEFAULT '', discovered_by TEXT NOT NULL DEFAULT '', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    UNIQUE(org_id, type, value)
);
CREATE TABLE IF NOT EXISTS aem_relations (
    org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, left_id INTEGER NOT NULL REFERENCES aem_assets(id) ON DELETE CASCADE,
    right_id INTEGER NOT NULL REFERENCES aem_assets(id) ON DELETE CASCADE, kind TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(left_id, right_id, kind)
);
CREATE TABLE IF NOT EXISTS aem_imports (
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, format TEXT NOT NULL, filename TEXT NOT NULL, sha256 TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '', imported_by TEXT NOT NULL, imported_at TEXT NOT NULL, stats TEXT NOT NULL DEFAULT '{}', UNIQUE(org_id, format, sha256, target)
);
CREATE TABLE IF NOT EXISTS aem_observations (  -- never changed after it was written
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, asset_id INTEGER REFERENCES aem_assets(id) ON DELETE CASCADE,
    import_id INTEGER REFERENCES aem_imports(id) ON DELETE SET NULL, source TEXT NOT NULL, kind TEXT NOT NULL, summary TEXT NOT NULL, details TEXT NOT NULL DEFAULT '{}',
    observed_at TEXT NOT NULL, recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aem_services (
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, asset_id INTEGER NOT NULL REFERENCES aem_assets(id) ON DELETE CASCADE,
    protocol TEXT NOT NULL, port INTEGER NOT NULL, name TEXT NOT NULL DEFAULT '', product TEXT NOT NULL DEFAULT '', version TEXT NOT NULL DEFAULT '', confidence INTEGER,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, UNIQUE(asset_id, protocol, port)
);
CREATE TABLE IF NOT EXISTS aem_technologies (  -- one row for each source, so that a difference between sources stays visible
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, asset_id INTEGER REFERENCES aem_assets(id) ON DELETE CASCADE,
    vendor TEXT NOT NULL DEFAULT '', product TEXT NOT NULL, product_key TEXT NOT NULL, version TEXT NOT NULL DEFAULT '', cpe TEXT NOT NULL DEFAULT '', ecosystem TEXT NOT NULL DEFAULT '',
    origin TEXT NOT NULL, source TEXT NOT NULL, conflict INTEGER NOT NULL DEFAULT 0, superseded INTEGER NOT NULL DEFAULT 0, observation_id INTEGER, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS aem_technology_once ON aem_technologies(org_id, COALESCE(asset_id, 0), product_key, origin, source);
CREATE TABLE IF NOT EXISTS aem_applicability (
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, asset_id INTEGER REFERENCES aem_assets(id) ON DELETE CASCADE,
    technology_id INTEGER REFERENCES aem_technologies(id) ON DELETE CASCADE, cve TEXT NOT NULL, state TEXT NOT NULL, basis TEXT NOT NULL DEFAULT '[]',
    override_state TEXT NOT NULL DEFAULT '', justification TEXT NOT NULL DEFAULT '', override_note TEXT NOT NULL DEFAULT '', override_by TEXT NOT NULL DEFAULT '', override_version TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '[]', evaluated_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS aem_applicability_once ON aem_applicability(org_id, COALESCE(asset_id, 0), COALESCE(technology_id, 0), cve);
CREATE TABLE IF NOT EXISTS aem_findings (
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, asset_id INTEGER REFERENCES aem_assets(id) ON DELETE CASCADE,
    category TEXT NOT NULL, cve TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'medium', port INTEGER, dedup_key TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'new', dismissal_reason TEXT NOT NULL DEFAULT '', reopen_count INTEGER NOT NULL DEFAULT 0, not_observed INTEGER NOT NULL DEFAULT 0,
    recommended_action TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', due_date TEXT NOT NULL DEFAULT '', accepted_until TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '[]', first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, closed_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL,
    UNIQUE(org_id, dedup_key)
);
CREATE TABLE IF NOT EXISTS aem_finding_sources (  -- the name a tool gives to the finding
    org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, finding_id INTEGER NOT NULL REFERENCES aem_findings(id) ON DELETE CASCADE,
    tool TEXT NOT NULL, fingerprint TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(org_id, tool, fingerprint)
);
CREATE TABLE IF NOT EXISTS aem_finding_history (
    id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL REFERENCES aem_findings(id) ON DELETE CASCADE, username TEXT NOT NULL, field TEXT NOT NULL,
    old_value TEXT NOT NULL DEFAULT '', new_value TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL DEFAULT '', changed_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS aem_relevance (
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, source TEXT NOT NULL, ref TEXT NOT NULL, title TEXT NOT NULL,
    url TEXT NOT NULL DEFAULT '', published_at TEXT NOT NULL DEFAULT '', tier INTEGER NOT NULL, matches TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', note TEXT NOT NULL DEFAULT '',
    reviewed_by TEXT NOT NULL DEFAULT '', reviewed_at TEXT NOT NULL DEFAULT '', changed INTEGER NOT NULL DEFAULT 0, finding_id INTEGER REFERENCES aem_findings(id) ON DELETE SET NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL, UNIQUE(org_id, source, ref)
);
CREATE TABLE IF NOT EXISTS aem_catalog (  -- descriptions of public checks, the same for every profile
    source TEXT NOT NULL, name TEXT NOT NULL, title TEXT NOT NULL DEFAULT '', severity TEXT NOT NULL DEFAULT '', categories TEXT NOT NULL DEFAULT '[]', cve TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', imported_at TEXT NOT NULL, PRIMARY KEY(source, name)
);
CREATE TABLE IF NOT EXISTS aem_import_findings (  -- what one import said about a finding, so that two imports can be compared
    import_id INTEGER NOT NULL REFERENCES aem_imports(id) ON DELETE CASCADE, finding_id INTEGER NOT NULL REFERENCES aem_findings(id) ON DELETE CASCADE, result TEXT NOT NULL, PRIMARY KEY(import_id, finding_id)
);
CREATE TABLE IF NOT EXISTS aem_snapshots (  -- the figures of the dashboard, once a day
    org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, day TEXT NOT NULL, counts TEXT NOT NULL, PRIMARY KEY(org_id, day)
);
CREATE TABLE IF NOT EXISTS aem_last_ids (  -- numbers that cases refer to are never given to another record, also after a deletion
    name TEXT PRIMARY KEY, id INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS aem_exposures (  -- version 3: what an external provider answered about one approved asset. Figures and states only, never a record
    id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, asset_id INTEGER NOT NULL REFERENCES aem_assets(id) ON DELETE CASCADE,
    provider TEXT NOT NULL, capability TEXT NOT NULL, type TEXT NOT NULL, metric TEXT NOT NULL, result TEXT NOT NULL, partial TEXT NOT NULL DEFAULT '', schema_version INTEGER NOT NULL,
    credential_scope TEXT NOT NULL, observed_at TEXT NOT NULL, retrieved_at TEXT NOT NULL, retrieved_by TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', note TEXT NOT NULL DEFAULT '',
    reviewed_by TEXT NOT NULL DEFAULT '', reviewed_at TEXT NOT NULL DEFAULT '', finding_id INTEGER REFERENCES aem_findings(id) ON DELETE SET NULL, cases TEXT NOT NULL DEFAULT '[]',
    UNIQUE(asset_id, provider, capability, credential_scope, retrieved_at)
);
CREATE TABLE IF NOT EXISTS aem_exposure_checks (  -- the last request for an asset, also when it failed. A failure never removes an observation
    asset_id INTEGER NOT NULL REFERENCES aem_assets(id) ON DELETE CASCADE, org_id INTEGER NOT NULL REFERENCES aem_organizations(id) ON DELETE CASCADE, provider TEXT NOT NULL,
    credential_scope TEXT NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', checked_at TEXT NOT NULL, checked_by TEXT NOT NULL, PRIMARY KEY(asset_id, provider, credential_scope)
);
CREATE INDEX IF NOT EXISTS aem_exposure_org ON aem_exposures(org_id, retrieved_at);
CREATE INDEX IF NOT EXISTS aem_import_finding ON aem_import_findings(finding_id);
CREATE INDEX IF NOT EXISTS aem_audit_org ON aem_audit_log(org_id, id);
CREATE INDEX IF NOT EXISTS aem_observation_asset ON aem_observations(asset_id, id);
CREATE INDEX IF NOT EXISTS aem_technology_asset ON aem_technologies(asset_id);
CREATE INDEX IF NOT EXISTS aem_applicability_place ON aem_applicability(org_id, cve, COALESCE(asset_id, 0));
CREATE INDEX IF NOT EXISTS aem_finding_asset ON aem_findings(org_id, asset_id);
CREATE INDEX IF NOT EXISTS aem_history_finding ON aem_finding_history(finding_id);
CREATE INDEX IF NOT EXISTS aem_catalog_cve ON aem_catalog(cve);
"""

# Version 2 (see data_safety.SCHEMA_VERSIONS). Added to the tables above in this order, in new and in existing databases.
_COLUMNS = (
    ("aem_organizations", "subsidiaries", "TEXT NOT NULL DEFAULT '[]'"), ("aem_organizations", "vendors", "TEXT NOT NULL DEFAULT '[]'"),
    ("aem_assets", "ownership", "TEXT NOT NULL DEFAULT 'unknown'"), ("aem_assets", "tags", "TEXT NOT NULL DEFAULT '[]'"), ("aem_assets", "notes", "TEXT NOT NULL DEFAULT ''"),
    ("aem_imports", "name", "TEXT NOT NULL DEFAULT ''"), ("aem_imports", "tool", "TEXT NOT NULL DEFAULT ''"), ("aem_imports", "started_at", "TEXT NOT NULL DEFAULT ''"), ("aem_imports", "finished_at", "TEXT NOT NULL DEFAULT ''"),
    ("aem_imports", "coverage", "TEXT NOT NULL DEFAULT '{}'"), ("aem_imports", "status", "TEXT NOT NULL DEFAULT 'complete'"), ("aem_imports", "error", "TEXT NOT NULL DEFAULT ''"),
    ("aem_findings", "cases", "TEXT NOT NULL DEFAULT '[]'"), ("aem_relevance", "cases", "TEXT NOT NULL DEFAULT '[]'"),
)


_REFERENCED = ("aem_organizations", "aem_findings", "aem_relevance", "aem_exposures")
_KINDS = {"finding": "aem_findings", "relevance": "aem_relevance", "exposure": "aem_exposures"}  # in the reference of a case


def _prepare(db: sqlite3.Connection, path: str) -> None:
    """Creates the tables, and adds what an older database lacks after a checked copy was made. Runs again without effect."""
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("BEGIN IMMEDIATE")
    try:
        existing = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        statements = [s for s in re.sub(r"--[^\n]*", "", SCHEMA).split(";") if s.strip()]
        if "aem_organizations" not in existing:
            for statement in statements:
                db.execute(statement)
        missing = [c for c in _COLUMNS if c[1] not in {r[1] for r in db.execute(f"PRAGMA table_info({c[0]})")}]
        if "aem_organizations" in existing and missing:
            data_safety.ensure_backup(path, "before-v2")
        elif "aem_organizations" in existing and "aem_exposures" not in existing:
            data_safety.ensure_backup(path, "before-v3")
        for table, column, kind in missing:
            db.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        if "aem_organizations" in existing and ("aem_assets", "ownership") in {c[:2] for c in missing}:
            # An approved asset was "part of the organization". Nobody has said yet whose the others are.
            db.execute("UPDATE aem_assets SET ownership='owned' WHERE approval='approved'")
        for statement in statements:  # also new tables of an older database
            db.execute(statement)
        for table in _REFERENCED:
            db.execute(f"INSERT INTO aem_last_ids VALUES(?, (SELECT COALESCE(MAX(id),0) FROM {table})) ON CONFLICT DO UPDATE SET id=MAX(id, excluded.id)", (table,))
        db.execute("UPDATE aem_last_ids SET id=MAX(id, (SELECT COALESCE(MAX(org_id),0) FROM aem_audit_log)) WHERE name='aem_organizations'")
        db.commit()
    except BaseException:
        db.rollback()
        raise


class NotFound(LookupError):
    """The record does not exist, or the person may not know that it does."""


class NotAllowed(PermissionError):
    pass


class Conflict(ValueError):
    """The change contradicts the present state."""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def days_ago(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(timespec="seconds")


def moment(value: Any) -> str:
    """A time in UTC as text that sorts by time. Empty when the value is not a date."""
    text = str(value or "").strip()
    try:
        when = datetime.fromtimestamp(int(text), timezone.utc) if re.fullmatch(r"\d{9,10}", text) else datetime.fromisoformat(re.sub(r"\.\d+", "", text.replace("Z", "+00:00")))
    except (ValueError, OverflowError, OSError):
        return ""
    return (when if when.tzinfo else when.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat(timespec="seconds")


def seen_at(value: Any) -> str:
    """The time a file states for an observation. A time in the future cannot be right and would hide later changes."""
    return min(moment(value) or now(), now())


def age_days(stamp: str) -> float:
    stamp = moment(stamp)
    return (datetime.now(timezone.utc) - datetime.fromisoformat(stamp)).total_seconds() / 86400 if stamp else 9999.0


@contextmanager
def connect(write: bool = False):
    path = str(DB)
    db = sqlite3.connect(path, timeout=60)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys=ON")
        if path not in _ready:
            with _ready_lock:
                if path not in _ready:
                    _prepare(db, path)
                    _ready.add(path)
        with db:
            if write:  # taken first, so that what is read cannot change before it is saved
                db.execute("BEGIN IMMEDIATE")
            yield db
    finally:
        db.close()


def loads(row: sqlite3.Row | Dict[str, Any], *fields: str) -> Dict[str, Any]:
    out = dict(row)
    for field in fields:
        out[field] = json.loads(out[field] or "null")
    return out


def audit(db: sqlite3.Connection, org_id: int, user: Dict[str, Any], action: str, entity: str, entity_id: int | None = None, **details: Any) -> None:
    """`details` holds names, counts and states. Never file content or evidence."""
    db.execute("INSERT INTO aem_audit_log(org_id, user_id, username, action, entity, entity_id, details, created_at) VALUES(?,?,?,?,?,?,?,?)",
               (org_id, str(user.get("id") or ""), user_name(user), action, entity, entity_id, json.dumps(details), now()))


def new_id(db: sqlite3.Connection, table: str) -> int:
    """The next number of a table in _REFERENCED. SQLite alone would use the number of a deleted last row again."""
    db.execute(f"UPDATE aem_last_ids SET id=MAX(id, (SELECT COALESCE(MAX(id),0) FROM {table}))+1 WHERE name=?", (table,))
    return db.execute("SELECT id FROM aem_last_ids WHERE name=?", (table,)).fetchone()[0]


def user_name(user: Dict[str, Any]) -> str:
    return str(user.get("username") or user.get("id") or "")


# ---- Organization profiles ----
_ORG_LISTS = ("aliases", "regions", "domains", "networks", "interests", "subsidiaries", "vendors")
# Registries sell names below these endings, so an entry would cover other organizations too.
_SHARED_ENDINGS = re.compile(r"(?:co|com|net|org|gov|ac|edu|go|or|ne|gob|gouv)\.[a-z]{2}|(?:github|gitlab|netlify|vercel|web|firebaseapp|azurewebsites|cloudfront|herokuapp|blogspot|pages|workers)\.(?:io|app|net|com|dev)")


def _is_admin(user: Dict[str, Any]) -> bool:
    return str(user.get("role") or "").lower() == "admin"


def _may_manage(org: sqlite3.Row, user: Dict[str, Any]) -> bool:
    return org["owner_id"] == str(user.get("id") or "") or _is_admin(user)


def organization(db: sqlite3.Connection, org_id: int, user: Dict[str, Any], manage: bool = False) -> Dict[str, Any]:
    """The profile, for its owner, for administrators, and for everybody when it is shared. Only the first two may change or delete the profile itself."""
    row = db.execute("SELECT * FROM aem_organizations WHERE id=?", (org_id,)).fetchone()
    if not row or not (row["is_shared"] or _may_manage(row, user)):
        raise NotFound("This organization profile does not exist.")
    if manage and not _may_manage(row, user):
        raise NotAllowed("Only the owner or an administrator can change this profile.")
    return {**loads(row, *_ORG_LISTS, "run_json"), "can_manage": _may_manage(row, user)}


def organizations(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    with connect() as db:
        rows = db.execute("SELECT id FROM aem_organizations WHERE owner_id=? OR is_shared=1 OR ? ORDER BY name COLLATE NOCASE", (str(user.get("id") or ""), _is_admin(user))).fetchall()
        return [organization(db, r["id"], user) for r in rows]


def _texts(values: Iterable[Any], limit: int = 200) -> List[str]:
    out = list(dict.fromkeys(text for v in values or [] if (text := re.sub(r"\s+", " ", str(v)).strip())))
    if len(out) > limit or any(len(t) > 200 for t in out):
        raise ValueError(f"A list can hold {limit} entries of up to 200 characters.")
    return out


def _scope_domain(value: str) -> str:
    _, _, domain = ioc_identity.normalize(value.removeprefix("*."), "domain")
    if domain.count(".") < 1 or _SHARED_ENDINGS.fullmatch(domain):
        raise ValueError(f'"{value}" is shared by many organizations. Enter the domain of this organization.')
    return domain


def _scope_network(value: str) -> str:
    try:
        network = ipaddress.ip_network(value.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f'"{value}" is not an IP address or network such as 203.0.113.0/28.') from exc
    if network.prefixlen < (8 if network.version == 4 else 19):
        raise ValueError(f'"{value}" is too large for one organization.')
    return str(network)


def clean_organization(data: Dict[str, Any]) -> Dict[str, Any]:
    name = re.sub(r"\s+", " ", str(data.get("name") or "")).strip()
    if not 2 <= len(name) <= 200:
        raise ValueError("Enter a name of 2 to 200 characters.")
    lists = {field: _texts(data.get(field)) for field in _ORG_LISTS}
    lists["domains"] = list(dict.fromkeys(_scope_domain(v) for v in lists["domains"]))
    lists["networks"] = list(dict.fromkeys(_scope_network(v) for v in lists["networks"]))
    return {"name": name, "sector": str(data.get("sector") or "").strip()[:120], "country": str(data.get("country") or "").strip()[:120], "notes": str(data.get("notes") or "")[:10000],
            "is_lab": int(bool(data.get("is_lab"))), "is_shared": int(bool(data.get("is_shared"))), **{k: json.dumps(v) for k, v in lists.items()}}


def save_organization(data: Dict[str, Any], user: Dict[str, Any], org_id: int | None = None) -> Dict[str, Any]:
    clean, stamp = clean_organization(data), now()
    with connect(write=True) as db:
        if org_id is None:
            fields = {"id": new_id(db, "aem_organizations"), **clean, "owner_id": str(user.get("id") or ""), "owner_name": user_name(user), "created_at": stamp, "updated_at": stamp}
            org_id = db.execute(f"INSERT INTO aem_organizations({','.join(fields)}) VALUES({','.join('?' * len(fields))})", tuple(fields.values())).lastrowid
            audit(db, org_id, user, "created", "organization", org_id, name=clean["name"])
        else:
            organization(db, org_id, user, manage=True)
            before = db.execute("SELECT * FROM aem_organizations WHERE id=?", (org_id,)).fetchone()
            if data.get("expected") and data["expected"] != before["updated_at"]:
                raise Conflict("Someone else changed this profile. Open it again before you save.")
            changed = [k for k, v in clean.items() if before[k] != v]
            if changed:
                db.execute(f"UPDATE aem_organizations SET {','.join(f'{k}=?' for k in clean)}, updated_at=? WHERE id=?", (*clean.values(), stamp, org_id))
                audit(db, org_id, user, "changed", "organization", org_id, fields=changed)
        return organization(db, org_id, user)


def delete_organization(org_id: int, user: Dict[str, Any]) -> None:
    with connect(write=True) as db:
        organization(db, org_id, user, manage=True)
        db.execute("DELETE FROM aem_organizations WHERE id=?", (org_id,))
        db.execute("DELETE FROM aem_audit_log WHERE org_id=?", (org_id,))  # its entries name the assets
        audit(db, org_id, user, "deleted", "organization", org_id)


def source_state(reference: str, added_at: str, user: Dict[str, Any]) -> Dict[str, str] | None:
    """Whether the record that a case refers to still exists, for example "aem:finding:3:12". None for other references.

    Only a person who may read the case gets here, and the case already names the organization."""
    match = re.fullmatch(r"aem:(finding|relevance|exposure):(\d{1,15}):(\d{1,15})", str(reference or ""))
    if not match:
        return None
    kind, org_id, number = match[1], int(match[2]), int(match[3])
    if not Path(DB).exists():
        return {"state": "unavailable", "text": "Exposure Management has no records on this computer, so the original cannot be opened. The copy in this case stays."}
    with connect() as db:
        org = db.execute("SELECT owner_id, is_shared, created_at FROM aem_organizations WHERE id=?", (org_id,)).fetchone()
        added = moment(added_at) or now()
        if not org or moment(org["created_at"]) > added:
            gone = db.execute("SELECT created_at FROM aem_audit_log WHERE org_id=? AND entity='organization' AND action='deleted' ORDER BY id DESC LIMIT 1", (org_id,)).fetchone()
            return {"state": "deleted", "text": f"The profile that this came from was deleted{f' on {gone[0][:10]}' if gone else ''}. The original cannot be opened or checked again. The copy in this case stays."}
        created = "(SELECT MIN(changed_at) FROM aem_finding_history WHERE finding_id=r.id)" if kind == "finding" else "r.retrieved_at" if kind == "exposure" else "r.created_at"
        row = db.execute(f"SELECT {created} AS created_at FROM {_KINDS[kind]} r WHERE r.id=? AND r.org_id=?", (number, org_id)).fetchone()
        if not row or moment(row["created_at"]) > added:  # a later record with the same number is another one
            return {"state": "deleted", "text": "The original record was deleted in Exposure Management. It cannot be opened or checked again. The copy in this case stays."}
        if not (org["is_shared"] or _may_manage(org, user)):
            return {"state": "no_access", "text": "The original is in a profile that you may not open. Ask its owner or an administrator."}
    return {"state": "available", "text": ""}


def audit_log(org_id: int, user: Dict[str, Any], limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    with connect() as db:
        organization(db, org_id, user)
        rows = db.execute("SELECT id, username, action, entity, entity_id, details, created_at FROM aem_audit_log WHERE org_id=? ORDER BY id DESC LIMIT ? OFFSET ?", (org_id, limit, offset)).fetchall()
        return {"items": [loads(r, "details") for r in rows], "total": db.execute("SELECT COUNT(*) FROM aem_audit_log WHERE org_id=?", (org_id,)).fetchone()[0]}


def in_scope(org: Dict[str, Any], kind: str, value: str) -> bool:
    """Whether the profile names the domain or network of an asset."""
    host = host_of(value) if kind == "webapp" else value
    try:
        network = ipaddress.ip_network(host, strict=False)
    except ValueError:
        return any(host == d or host.endswith("." + d) for d in org["domains"])
    return any(network.version == own.version and network.subnet_of(own) for own in map(ipaddress.ip_network, org["networks"]))


def host_of(url: str) -> str:
    match = re.match(r"(?i)(?:[a-z][a-z0-9+.-]*://)?(?:[^@/?#]*@)?(\[[0-9a-f:.]+\]|[^:/?#]+)", url.strip())
    return match[1].strip("[]").lower() if match else ""
