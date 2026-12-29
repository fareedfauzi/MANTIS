"""Shared TI cases and canonical IOC registry for the current MANTIS installation."""
import json
import logging
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from ioc_identity import AmbiguousError, TYPES, normalize, refang, stored_key

logger = logging.getLogger(__name__)

DATA = Path(__file__).resolve().parent / "data"
DB = DATA / "ti_cases.db"
UPLOADS = DATA / "malware_db" / "samples"
DATA.mkdir(exist_ok=True)


class ConflictError(Exception):
    """The change would overwrite or contradict something that already exists."""


class TypeExistsError(ConflictError):
    """The same text is already stored as another type."""


@contextmanager
def connect(write=False):
    """`write` takes the write lock first, so that what is read cannot change before it is saved."""
    db = sqlite3.connect(DB, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    db.execute("PRAGMA busy_timeout=5000")
    db.create_function("fold", 1, lambda value: str(value or "").casefold(), deterministic=True)
    try:
        with db:
            if write:
                db.execute("BEGIN IMMEDIATE")
            yield db
    finally:
        db.close()


def init():
    if Path(DB).is_file():
        with connect() as db:
            case_fields = {row[1] for row in db.execute("PRAGMA table_info(cases)")}
            link_fields = {row[1] for row in db.execute("PRAGMA table_info(case_iocs)")}
        if case_fields and ("visibility" not in case_fields or not {"case_assessment", "case_confidence"} <= link_fields):
            from data_safety import ensure_backup
            ensure_backup(str(DB), "before-case-visibility")
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
            id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'Open', notes TEXT NOT NULL DEFAULT '',
            tags TEXT NOT NULL DEFAULT '[]', ttps TEXT NOT NULL DEFAULT '[]',
            references_json TEXT NOT NULL DEFAULT '[]',
            created_by TEXT NOT NULL, updated_by TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS iocs (
            id INTEGER PRIMARY KEY, value TEXT NOT NULL, normalized TEXT NOT NULL,
            type TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
            assessment TEXT NOT NULL DEFAULT 'Unknown', confidence TEXT NOT NULL DEFAULT 'Low',
            first_seen TEXT, last_seen TEXT, tags TEXT NOT NULL DEFAULT '[]',
            references_json TEXT NOT NULL DEFAULT '[]',
            added_by TEXT NOT NULL, updated_by TEXT NOT NULL,
            created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
            UNIQUE(type, normalized)
        );
        CREATE TABLE IF NOT EXISTS case_iocs (
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
            note TEXT NOT NULL DEFAULT '', PRIMARY KEY(case_id, ioc_id)
        );
        CREATE TABLE IF NOT EXISTS case_samples (
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            sha256 TEXT NOT NULL, source TEXT NOT NULL DEFAULT 'local',
            filename TEXT NOT NULL DEFAULT '', md5 TEXT NOT NULL DEFAULT '',
            sha1 TEXT NOT NULL DEFAULT '', size INTEGER NOT NULL DEFAULT 0,
            metadata TEXT NOT NULL DEFAULT '{}', added_by TEXT NOT NULL,
            created_at TEXT NOT NULL, PRIMARY KEY(case_id, sha256, source)
        );
        CREATE TABLE IF NOT EXISTS case_relations (
            left_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            right_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            reason TEXT NOT NULL DEFAULT '', PRIMARY KEY(left_id, right_id),
            CHECK(left_id < right_id)
        );
        CREATE TABLE IF NOT EXISTS case_activity (
            id INTEGER PRIMARY KEY, case_id INTEGER, actor TEXT NOT NULL,
            action TEXT NOT NULL, details TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ioc_enrichments (
            id INTEGER PRIMARY KEY, ioc_id INTEGER NOT NULL REFERENCES iocs(id) ON DELETE CASCADE,
            provider TEXT NOT NULL, feed_version TEXT NOT NULL DEFAULT '',
            observed_at TEXT NOT NULL DEFAULT '', record_json TEXT NOT NULL,
            saved_by TEXT NOT NULL, saved_at TEXT NOT NULL,
            UNIQUE(ioc_id, provider, feed_version, record_json)
        );
        CREATE TABLE IF NOT EXISTS case_evidence (
            id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            kind TEXT NOT NULL, title TEXT NOT NULL, source TEXT NOT NULL DEFAULT '',
            record_id TEXT NOT NULL, url TEXT NOT NULL DEFAULT '',
            published_at TEXT NOT NULL DEFAULT '', collected_at TEXT NOT NULL DEFAULT '',
            verified INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
            ttps TEXT NOT NULL DEFAULT '[]', snapshot TEXT NOT NULL DEFAULT '{}',
            added_by TEXT NOT NULL, created_at TEXT NOT NULL,
            UNIQUE(case_id, kind, source, record_id)
        );
        CREATE TABLE IF NOT EXISTS case_entities (
            id INTEGER PRIMARY KEY,
            case_id INTEGER NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
            entity_kind TEXT NOT NULL,
            entity_id TEXT NOT NULL,
            entity_name TEXT NOT NULL,
            confidence TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            added_by TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(case_id, entity_kind, entity_id)
        );
        CREATE INDEX IF NOT EXISTS idx_case_activity_case ON case_activity(case_id, id DESC);
        CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_iocs_updated ON iocs(updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_case_iocs_ioc ON case_iocs(ioc_id);
        CREATE INDEX IF NOT EXISTS idx_ioc_enrichments_ioc ON ioc_enrichments(ioc_id, saved_at DESC);
        CREATE INDEX IF NOT EXISTS idx_case_entities_case ON case_entities(case_id);
        """)
        # Additive backward-compatible migrations (existing cases stay 'shared', existing IOC verdicts stay global)
        case_cols = {r[1] for r in db.execute("PRAGMA table_info(cases)").fetchall()}
        if "visibility" not in case_cols:
            db.execute("ALTER TABLE cases ADD COLUMN visibility TEXT NOT NULL DEFAULT 'shared'")
        ci_cols = {r[1] for r in db.execute("PRAGMA table_info(case_iocs)").fetchall()}
        if "case_assessment" not in ci_cols:
            db.execute("ALTER TABLE case_iocs ADD COLUMN case_assessment TEXT NOT NULL DEFAULT ''")
        if "case_confidence" not in ci_cols:
            db.execute("ALTER TABLE case_iocs ADD COLUMN case_confidence TEXT NOT NULL DEFAULT ''")


class AccessDeniedError(PermissionError):
    """Raised when a Team Server user attempts to read or modify another user's private case."""


def _can_access_row(row, actor="", is_admin=True):
    if is_admin or not row:
        return True
    vis = str(row["visibility"] if "visibility" in row.keys() else "shared").lower()
    if vis != "private":
        return True
    owner = str(row["created_by"] or "").strip().lower()
    return bool(owner and actor and owner == actor.strip().lower())


def _visibility_clause(alias="c", actor="", is_admin=True):
    if is_admin:
        return "", []
    clean = (actor or "").strip().lower()
    return f"({alias}.visibility != 'private' OR lower({alias}.created_by) = ?)", [clean]


def check_case_access(db, case_id, actor="", is_admin=True):
    row = db.execute("SELECT * FROM cases WHERE id=?", (case_id,)).fetchone()
    if not row:
        raise KeyError("Case not found")
    if not _can_access_row(row, actor=actor, is_admin=is_admin):
        raise AccessDeniedError("This case is private and can only be accessed by its owner or an administrator.")
    return row


def require_case_access(case_id, actor, is_admin):
    with connect() as db:
        check_case_access(db, case_id, actor, is_admin)


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def items(value, maximum=100):
    """Clean list. Too much content is refused, because cutting it would lose data without notice."""
    if isinstance(value, str):
        value = re.split(r"[,\n]", value)
    if not isinstance(value, list):
        raise ValueError("Expected a list")
    result = list(dict.fromkeys(str(v).strip() for v in value if str(v).strip()))
    if len(result) > maximum:
        raise ValueError(f"At most {maximum} entries are allowed; {len(result)} were given. Nothing was saved.")
    if any(len(v) > 500 for v in result):
        raise ValueError("An entry is longer than 500 characters. Nothing was saved.")
    return result


def merged(old, new, maximum=100):
    """Existing entries always stay; new ones are added while there is room."""
    return list(dict.fromkeys([*old, *(v for v in new if v and len(v) <= 500)]))[:max(maximum, len(old))]


def text(value, maximum, label):
    value = str(value or "")
    if len(value) > maximum:
        raise ValueError(f"{label} is longer than {maximum:,} characters. Nothing was saved.")
    return value


def check_expected(current, expected, label):
    """`expected` holds the values that the editor had loaded."""
    changed = [key for key, value in (expected or {}).items() if key in current and current[key] != value]
    if changed:
        raise ConflictError(f"{current['updated_by']} changed the {', '.join(changed).replace('_', ' ')} of this {label} "
                            "after you opened it. Nothing was saved. Copy your text, then reload to see the new version.")


_techniques = (None, {})


def known_techniques():
    """Techniques by ID from the local MITRE ATT&CK copy. Empty when it has not been downloaded."""
    global _techniques
    path = DATA / "misp" / "mitre-attack-pattern.json"
    try:
        stamp = path.stat().st_mtime_ns
        if _techniques[0] != stamp:
            rows = json.loads(path.read_text(encoding="utf-8")).get("values") or []
            found = {}
            for row in rows:
                meta = row.get("meta") or {}
                key = str(meta.get("external_id") or "")
                tactics = [entry.rpartition(":")[2].replace("-", " ") for entry in meta.get("kill_chain") or []]
                url = next((ref for ref in meta.get("refs") or [] if ref.startswith("https://attack.mitre.org/")), "")
                found[key] = {"id": key, "name": str(row.get("value") or "").removesuffix(f" - {key}"),
                              "tactics": list(dict.fromkeys(tactics)), "url": url}
            _techniques = (stamp, found)
        return _techniques[1]
    except (OSError, ValueError, AttributeError):
        return {}


def find_techniques(q="", limit=30):
    known, q = known_techniques(), q.strip().casefold()
    rows = [t for t in known.values() if q in t["id"].casefold() or q in t["name"].casefold()]
    rows.sort(key=lambda t: (not t["id"].casefold().startswith(q), not t["name"].casefold().startswith(q), t["id"]))
    return {"available": bool(known), "total": len(rows), "items": rows[:limit]}


def techniques(value, existing=()):
    """Valid technique IDs. Entries that the case already has are kept as they are."""
    result = []
    for entry in items(value):
        if entry not in existing:
            if not re.fullmatch(r"T\d{4}(?:\.\d{3})?", entry.upper()):
                raise ValueError(f'"{entry[:60]}" is not an ATT&CK technique ID such as T1059 or T1059.001.')
            entry = entry.upper()
        result.append(entry)
    return list(dict.fromkeys(result))


def check_dates(first, last):
    parsed = []
    for label, date in (("First seen", first), ("Last seen", last)):
        if date:
            try:
                value = datetime.fromisoformat(str(date).replace("Z", "+00:00"))
            except ValueError as exc:
                raise ValueError(f"{label} is not a date such as 2026-01-31 or 2026-01-31T10:00:00Z") from exc
            parsed.append(value if value.tzinfo else value.replace(tzinfo=timezone.utc))
    if len(parsed) == 2 and parsed[0] > parsed[1]:
        raise ValueError("First seen is later than last seen")


def activity(db, case_id, actor, action, details=""):
    db.execute("INSERT INTO case_activity(case_id,actor,action,details,created_at) VALUES (?,?,?,?,?)",
               (case_id, actor, action, details[:500], now()))


def _activity_visibility(actor, is_admin):
    visibility, args = _visibility_clause("related", actor, is_admin)
    if not visibility:
        return "1=1", []
    return (
        "(action NOT IN ('linked case', 'unlinked case') OR EXISTS ("
        "SELECT 1 FROM cases related WHERE substr(case_activity.details, 1, 9)=printf('TI-%06d', related.id)"
        f" AND {visibility}))",
        args,
    )


def case_exists(db, case_id):
    if not db.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
        raise KeyError("Case not found")


def row_json(row, fields=("tags", "ttps", "references_json", "metadata", "snapshot")):
    out = dict(row)
    for field in fields:
        if field in out:
            out[field] = json.loads(out[field])
    if "references_json" in out:
        out["references"] = out.pop("references_json")
    return out


def case_detail(case_id, actor="", is_admin=True):
    with connect() as db:
        row = check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        result = row_json(row)
        result["case_id"] = f"TI-{case_id:06d}"
        result["visibility"] = result.get("visibility") or "shared"
        known = known_techniques()
        result["unknown_ttps"] = [t for t in result["ttps"] if t not in known] if known else []
        result["iocs"] = [row_json(r) for r in db.execute(
            "SELECT i.*, ci.note, ci.case_assessment, ci.case_confidence FROM iocs i JOIN case_iocs ci ON ci.ioc_id=i.id WHERE ci.case_id=? ORDER BY i.updated_at DESC", (case_id,))]
        for ioc in result["iocs"]:
            ca = str(ioc.get("case_assessment") or "")
            ioc["has_assessment_conflict"] = bool(ca and ca != ioc.get("assessment"))
            ioc["enrichments"] = [row_json(row, fields=("record_json",)) for row in db.execute(
                "SELECT id,provider,feed_version,observed_at,record_json,saved_by,saved_at "
                "FROM ioc_enrichments WHERE ioc_id=? ORDER BY saved_at DESC", (ioc["id"],))]
        result["samples"] = [row_json(r) for r in db.execute(
            "SELECT * FROM case_samples WHERE case_id=? ORDER BY created_at DESC", (case_id,))]
        vis_sql, vis_args = _visibility_clause("c", actor=actor, is_admin=is_admin)
        rel_where = "(r.left_id=? OR r.right_id=?)" + (f" AND {vis_sql}" if vis_sql else "")
        result["related_cases"] = [dict(r) for r in db.execute(
            f"""SELECT c.id,c.name,c.visibility,r.reason FROM case_relations r JOIN cases c
               ON c.id=CASE WHEN r.left_id=? THEN r.right_id ELSE r.left_id END
               WHERE {rel_where}""", (case_id, case_id, case_id, *vis_args))]
        result["entities"] = [dict(r) for r in db.execute(
            "SELECT id,entity_kind,entity_id,entity_name,confidence,note,added_by,created_at FROM case_entities WHERE case_id=? ORDER BY created_at DESC", (case_id,))]
        visible_activity, activity_args = _activity_visibility(actor, is_admin)
        result["activity"] = [dict(r) for r in db.execute(
            f"""SELECT actor,action,details,created_at FROM case_activity WHERE case_id=? AND id > coalesce(
               (SELECT max(id) FROM case_activity WHERE case_id=? AND action='deleted'), 0)
               AND {visible_activity} ORDER BY id DESC LIMIT 100""", (case_id, case_id, *activity_args))]
        return result


def case_overview(case_id, actor="", is_admin=True):
    """The case without its indicators, samples and evidence, but with their counts."""
    with connect() as db:
        row = check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        result = row_json(row)
        result["case_id"] = f"TI-{case_id:06d}"
        result["visibility"] = result.get("visibility") or "shared"
        count = lambda table: db.execute(f"SELECT count(*) FROM {table} WHERE case_id=?", (case_id,)).fetchone()[0]
        result["counts"] = {"iocs": count("case_iocs"), "ttps": len(result["ttps"]), "evidence": count("case_evidence"),
                            "samples": db.execute("SELECT count(DISTINCT sha256) FROM case_samples WHERE case_id=?", (case_id,)).fetchone()[0],
                            "entities": count("case_entities")}
        covered = {r["url"] for r in db.execute("SELECT url FROM case_evidence WHERE case_id=?", (case_id,))}
        result["counts"]["evidence"] += sum(value not in covered for value in result["references"])
        result["related_cases"] = _related(db, case_id, actor=actor, is_admin=is_admin)
        result["entities"] = [dict(r) for r in db.execute(
            "SELECT id,entity_kind,entity_id,entity_name,confidence,note,added_by,created_at FROM case_entities WHERE case_id=? ORDER BY created_at DESC", (case_id,))]
    result["activity"] = list_activity(case_id, limit=6, actor=actor, is_admin=is_admin)["items"]
    return result


def _related(db, case_id, actor="", is_admin=True):
    vis_sql, vis_args = _visibility_clause("c", actor=actor, is_admin=is_admin)
    where = "(r.left_id=? OR r.right_id=?)" + (f" AND {vis_sql}" if vis_sql else "")
    return [dict(r, case_id=f"TI-{r['id']:06d}") for r in db.execute(
        f"""SELECT c.id,c.name,c.status,r.reason FROM case_relations r JOIN cases c
           ON c.id=CASE WHEN r.left_id=? THEN r.right_id ELSE r.left_id END
           WHERE {where} ORDER BY c.updated_at DESC""", (case_id, case_id, case_id, *vis_args))]


def list_samples(case_id):
    with connect() as db:
        case_exists(db, case_id)
        return [row_json(r) for r in db.execute("SELECT * FROM case_samples WHERE case_id=? ORDER BY created_at DESC", (case_id,))]


# Recorded actions by the group that the history filter shows.
ACTIVITY_KINDS = {
    "indicators": ("linked IOC", "unlinked IOC", "added to IOC note", "updated IOC note", "imported IOCs", "changed shared IOC",
                   "replaced IOC", "IOC deleted from registry", "saved IOC enrichment"),
    "samples": ("linked sample", "unlinked sample", "linked Binary Lab analysis"),
    "evidence": ("added evidence", "updated evidence", "removed evidence"),
    "visualizations": ("linked visualization", "unlinked visualization"),
    "relations": ("linked case", "unlinked case"),
    "case": ("created", "updated"),
}


def list_activity(case_id, kind="", since="", until="", limit=50, offset=0, actor="", is_admin=True):
    """History of a case, newest first. Entries of a deleted case that had the same number are left out."""
    clauses = ["case_id=?", "id > coalesce((SELECT max(id) FROM case_activity WHERE case_id=? AND action='deleted'), 0)"]
    params = [case_id, case_id]
    visible_activity, activity_args = _activity_visibility(actor, is_admin)
    clauses.append(visible_activity)
    params.extend(activity_args)
    if kind in ("status", "notes", "ttps"):
        clauses.append("action='updated' AND instr(details, ?)"); params.append(kind)
    elif kind:
        actions = ACTIVITY_KINDS.get(kind)
        if not actions:
            raise ValueError("Unsupported activity type")
        clauses.append(f"action IN ({','.join('?' * len(actions))})"); params += actions
    if since:
        clauses.append("substr(created_at, 1, 10) >= ?"); params.append(since[:10])
    if until:
        clauses.append("substr(created_at, 1, 10) <= ?"); params.append(until[:10])
    where = " AND ".join(clauses)
    with connect() as db:
        check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        total = db.execute(f"SELECT count(*) FROM case_activity WHERE {where}", params).fetchone()[0]
        rows = db.execute(f"SELECT id,actor,action,details,created_at FROM case_activity WHERE {where} ORDER BY id DESC LIMIT ? OFFSET ?", [*params, limit, offset])
        return {"total": total, "items": [dict(row) for row in rows]}


def log_visualization(case_id, actor, title, linked):
    """Visualizations are in their own database, so the case only records that one was linked or unlinked."""
    with connect(write=True) as db:
        if db.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
            activity(db, case_id, actor, "linked visualization" if linked else "unlinked visualization", title)
            _touch(db, case_id, actor)


CASE_SORTS = {"updated": "c.updated_at DESC, c.id DESC", "created": "c.created_at DESC, c.id DESC", "name": "fold(c.name), c.id"}
HAS_TAG = "EXISTS (SELECT 1 FROM json_each({}.tags) WHERE fold(value) IN ({}))"


def _tag_filter(alias, tags):
    """Clause and values for records that have at least one of the tags."""
    values = [tag.strip().casefold() for tag in ([tags] if isinstance(tags, str) else tags or []) if tag.strip()]
    return ([HAS_TAG.format(alias, ",".join("?" * len(values)))], values) if values else ([], [])


def list_cases(q="", status="", tag="", limit=50, offset=0, sort="updated", actor="", is_admin=True):
    clauses, params = [], []
    vis_sql, vis_args = _visibility_clause("c", actor=actor, is_admin=is_admin)
    if vis_sql:
        clauses.append(vis_sql); params += vis_args
    if q := q.strip():
        match = re.fullmatch(r"TI-(\d{1,12})", q, re.IGNORECASE)
        text, ioc = q.casefold(), refang(q).casefold()
        clauses.append("""(instr(fold(c.name), ?) OR instr(fold(c.description), ?) OR c.id=? OR EXISTS (SELECT 1 FROM case_iocs ci
            JOIN iocs i ON i.id=ci.ioc_id WHERE ci.case_id=c.id AND (instr(fold(i.value), ?) OR instr(i.normalized, ?))))""")
        params += [text, text, int(match.group(1)) if match else -1, ioc, ioc]
    if status:
        clauses.append("c.status=?"); params.append(status)
    tag_clause, values = _tag_filter("c", tag)
    clauses += tag_clause; params += values
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    if sort not in CASE_SORTS:
        raise ValueError("Unsupported sort order")
    with connect() as db:
        count = db.execute(f"SELECT count(*) FROM cases c {where}", params).fetchone()[0]
        rows = db.execute(f"""SELECT c.*, (SELECT count(*) FROM case_iocs WHERE case_id=c.id) ioc_count
            FROM cases c {where} ORDER BY {CASE_SORTS[sort]} LIMIT ? OFFSET ?""", [*params, limit, offset])
        return {"total": count, "items": [dict(row_json(r), case_id=f"TI-{r['id']:06d}", visibility=r["visibility"] if "visibility" in r.keys() else "shared") for r in rows]}


def case_summary(actor="", is_admin=True):
    """Counts over authorized cases, and the tags in use."""
    vis_sql, vis_args = _visibility_clause("c", actor=actor, is_admin=is_admin)
    where = f"WHERE {vis_sql}" if vis_sql else ""
    with connect() as db:
        statuses = {"Open": 0, "Investigating": 0, "Closed": 0}
        statuses.update(db.execute(f"SELECT c.status, count(*) FROM cases c {where} GROUP BY c.status", vis_args).fetchall())
        links, unique = db.execute(
            f"SELECT count(*), count(DISTINCT ci.ioc_id) FROM case_iocs ci JOIN cases c ON c.id=ci.case_id {where}", vis_args
        ).fetchone()
        tags = db.execute(f"""SELECT min(value) tag, count(DISTINCT c.id) count FROM cases c, json_each(c.tags)
            {where} GROUP BY fold(value) ORDER BY count DESC, fold(value)""", vis_args).fetchall()
    return {"total": sum(statuses.values()), "statuses": statuses, "linked_iocs": unique, "ioc_links": links,
            "tags": [dict(row) for row in tags]}


def save_case(data, actor, case_id=None, expected=None, first_ioc=None, is_admin=True):
    """Create a case, or change the given fields of one. A new case and its first indicator are saved together or not at all."""
    with connect(write=True) as db:
        case_id = _save_case(db, data, actor, case_id, expected, is_admin=is_admin)
        if first_ioc:
            _add_ioc(db, case_id, first_ioc, actor)
    return case_detail(case_id, actor=actor, is_admin=is_admin)


def _case_changes(old, new):
    changes = []
    for key in new:
        if new[key] == old[key]:
            continue
        if key == "status":
            changes.append(f"status: {old[key]} to {new[key]}")
        elif key == "ttps":
            parts = [("added", [t for t in new[key] if t not in old[key]]), ("removed", [t for t in old[key] if t not in new[key]])]
            changes.append("ttps: " + ", ".join(f"{word} {' '.join(ids)}" for word, ids in parts if ids) if any(ids for _, ids in parts) else key)
        else:
            changes.append(key)
    return ", ".join(changes)


def _save_case(db, data, actor, case_id=None, expected=None, is_admin=True):
    current = {}
    if case_id:
        row = check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        current = row_json(row)
        check_expected(current, expected, "case")
        if "visibility" in data and data["visibility"] != current.get("visibility", "shared"):
            if not is_admin and str(current.get("created_by") or "").strip().lower() != str(actor or "").strip().lower():
                raise AccessDeniedError("Only the case creator or an administrator can change case visibility.")
    data = {**current, **data}
    name = text(data.get("name"), 200, "The case name").strip()
    if not name:
        raise ValueError("Case name required")
    status = data.get("status", "Open")
    if status not in ("Open", "Investigating", "Closed"):
        raise ValueError("Invalid case status")
    visibility = str(data.get("visibility") or "shared").strip().lower()
    if visibility not in ("shared", "private"):
        raise ValueError("Invalid case visibility")
    new = {"name": name, "description": text(data.get("description"), 10000, "The description"), "status": status,
           "visibility": visibility,
           "notes": text(data.get("notes"), 100000, "The notes"),
           **{key: items(data.get(key, [])) for key in ("tags", "references")},
           "ttps": techniques(data.get("ttps", []), current.get("ttps", ()))}
    fields = [json.dumps(new[key]) if isinstance(new[key], list) else new[key]
              for key in ("name", "description", "status", "visibility", "notes", "tags", "ttps", "references")]
    if case_id:
        db.execute("""UPDATE cases SET name=?,description=?,status=?,visibility=?,notes=?,tags=?,ttps=?,
            references_json=?,updated_by=?,updated_at=? WHERE id=?""",
            (*fields, actor, now(), case_id))
        if changes := _case_changes(current, new):
            activity(db, case_id, actor, "updated", changes)
    else:
        # The number of a deleted case is never given to a new one: its history is kept under that number.
        case_id = 1 + db.execute("""SELECT max(coalesce((SELECT max(id) FROM cases), 0),
            coalesce((SELECT max(case_id) FROM case_activity), 0))""").fetchone()[0]
        db.execute("""INSERT INTO cases(id,name,description,status,visibility,notes,tags,ttps,references_json,
            created_by,updated_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (case_id, *fields, actor, actor, now(), now()))
        activity(db, case_id, actor, "created")
    return case_id


def delete_case(case_id, actor):
    with connect() as db:
        case_exists(db, case_id)
        activity(db, case_id, actor, "deleted")
        db.execute("DELETE FROM cases WHERE id=?", (case_id,))
    return retry_case_cleanup(case_id)


def retry_case_cleanup(case_id):
    """Retry unlinking references to a deleted case; no evidence objects are removed."""
    with connect() as db:
        if db.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
            raise ConflictError("This case still exists.")
        if not db.execute("SELECT 1 FROM case_activity WHERE case_id=? AND action='deleted'", (case_id,)).fetchone():
            raise KeyError("Deleted case not found")
    cleanup_warnings = []
    try:
        import visualizations_store
        visualizations_store.unlink_case(case_id)
    except Exception:
        logger.exception("Case %s was deleted, but its visualizations still name it", case_id)
        cleanup_warnings.append("visualizations_store")
    try:
        import evidence_collections
        evidence_collections.unlink_case(case_id)
    except Exception:
        logger.exception("Case %s was deleted, but evidence_collections.db still references it", case_id)
        cleanup_warnings.append("evidence_collections")
    return {"deleted": case_id, "cleanup_warnings": cleanup_warnings}


def ioc_detail(ioc_id, actor="", is_admin=True):
    with connect() as db:
        row = db.execute("SELECT * FROM iocs WHERE id=?", (ioc_id,)).fetchone()
        if not row:
            raise KeyError("IOC not found")
        result = row_json(row)
        vis_sql, vis_args = _visibility_clause("c", actor=actor, is_admin=is_admin)
        rel_where = "ci.ioc_id=?" + (f" AND {vis_sql}" if vis_sql else "")
        related = [dict(r) for r in db.execute(
            f"SELECT c.id,c.name,c.status,c.visibility,ci.note,ci.case_assessment,ci.case_confidence FROM cases c JOIN case_iocs ci ON ci.case_id=c.id WHERE {rel_where} ORDER BY c.updated_at DESC",
            (ioc_id, *vis_args))]
        result["related_cases"] = related
        case_verdicts = {r["case_assessment"] for r in related if r.get("case_assessment")}
        result["has_assessment_conflict"] = bool(case_verdicts and (len(case_verdicts) > 1 or any(v != result["assessment"] for v in case_verdicts)))
        value = result["value"][:500]
        allowed_ids = {r["id"] for r in related}
        acts = [dict(r) for r in db.execute(
            """SELECT a.case_id,a.actor,a.action,a.details,a.created_at,c.visibility,c.created_by FROM case_activity a
               LEFT JOIN cases c ON c.id=a.case_id
               WHERE a.action IN ('linked IOC','unlinked IOC','changed shared IOC','updated IOC note','added to IOC note','replaced IOC')
               AND (a.details=? OR substr(a.details,1,?)=?) ORDER BY a.id DESC LIMIT 50""", (value, len(value) + 1, value + " "))]
        result["activity"] = [
            {k: r[k] for k in ("case_id", "actor", "action", "details", "created_at")}
            for r in acts
            if is_admin or r["case_id"] is None or r["case_id"] in allowed_ids or str(r["visibility"] or "shared") != "private"
        ]
        result["enrichments"] = [row_json(r, fields=("record_json",)) for r in db.execute(
            "SELECT id,provider,feed_version,observed_at,record_json,saved_by,saved_at "
            "FROM ioc_enrichments WHERE ioc_id=? ORDER BY saved_at DESC", (ioc_id,))]
        return result


def save_ioc_enrichment(ioc_id, provider, feed_version, observed_at, record, actor):
    """Preserve a versioned external record without importing its whole feed."""
    if not isinstance(record, dict):
        raise ValueError("Enrichment record must be an object")
    if _licensed_evidence({"source": provider, "record": record}):
        # Other people can open the indicator, and the license belongs to one account.
        raise ValueError("The license of this provider does not allow saving its records in a shared case.")
    payload = json.dumps(record, sort_keys=True, ensure_ascii=False)
    if len(payload) > 1_000_000:
        raise ValueError("Enrichment record is too large")
    with connect() as db:
        if not db.execute("SELECT 1 FROM iocs WHERE id=?", (ioc_id,)).fetchone():
            raise KeyError("IOC not found")
        db.execute("INSERT OR IGNORE INTO ioc_enrichments "
                   "(ioc_id,provider,feed_version,observed_at,record_json,saved_by,saved_at) "
                   "VALUES (?,?,?,?,?,?,?)",
                   (ioc_id, str(provider)[:120], str(feed_version)[:80], str(observed_at)[:80], payload, actor, now()))
        for linked in db.execute("SELECT case_id FROM case_iocs WHERE ioc_id=?", (ioc_id,)):
            activity(db, linked["case_id"], actor, "saved IOC enrichment", f"{provider}:{ioc_id}:{feed_version}")
    return ioc_detail(ioc_id)


def add_ioc_metadata(ioc_id, tags, references, actor):
    """Add tags and references to an indicator. Existing ones are never removed or reordered."""
    with connect(write=True) as db:
        row = db.execute("SELECT tags,references_json FROM iocs WHERE id=?", (ioc_id,)).fetchone()
        if not row:
            raise KeyError("IOC not found")
        old = [json.loads(value) for value in row]
        new = [merged(old[0], sorted(tags)), merged(old[1], sorted(references))]
        if new != old:
            db.execute("UPDATE iocs SET tags=?,references_json=?,updated_by=?,updated_at=? WHERE id=?",
                       (json.dumps(new[0]), json.dumps(new[1]), actor, now(), ioc_id))


_older_keys = {}


def _older_records(db):
    """Records saved under earlier recognition rules, by the key they would get today. They are found, but never changed."""
    if DB not in _older_keys:
        found = {}
        for row in db.execute("SELECT id,value,type,normalized FROM iocs ORDER BY id"):
            key = stored_key(row["value"], row["type"])
            if key and key != (row["type"], row["normalized"]):
                found.setdefault(key, row["id"])
        _older_keys[DB] = found
    return _older_keys[DB]


def _find_ioc(db, kind, normalized, auto=True):
    row = db.execute("SELECT id FROM iocs WHERE type=? AND normalized=?", (kind, normalized)).fetchone()
    if row:
        return row["id"]
    if older := _older_records(db).get((kind, normalized)):
        row = db.execute("SELECT value,type FROM iocs WHERE id=?", (older,)).fetchone()
        if row and stored_key(row["value"], row["type"]) == (kind, normalized):
            return older
    if auto and kind == "other":  # an analyst may already have given this text a precise type
        rows = db.execute("SELECT id,type FROM iocs WHERE type IN ('filename','mutex','registry') AND normalized=?", (normalized,)).fetchall()
        if len(rows) > 1:
            raise AmbiguousError(normalized, tuple(row["type"] for row in rows))
        return rows[0]["id"] if rows else None
    return None


def normalization_conflicts(limit=500):
    """Read-only check: records that the current rules would type or write differently, and what they collide with."""
    with connect() as db:
        rows = db.execute("SELECT id,value,type,normalized FROM iocs ORDER BY id").fetchall()
    keys = {row["id"]: stored_key(row["value"], row["type"]) or (row["type"], row["normalized"]) for row in rows}
    groups = {}
    for ioc_id, key in keys.items():
        groups.setdefault(key, []).append(ioc_id)
    found = [{"id": row["id"], "value": row["value"], "type": row["type"], "recognized_type": keys[row["id"]][0],
              "canonical": keys[row["id"]][1], "same_as": [i for i in groups[keys[row["id"]]] if i != row["id"]]}
             for row in rows if keys[row["id"]] != (row["type"], row["normalized"]) or len(groups[keys[row["id"]]]) > 1]
    return {"checked": len(rows), "total": len(found), "items": found[:limit]}


def save_ioc(data, actor, ioc_id=None, expected=None, *, is_admin=True):
    with connect(write=True) as db:
        ioc_id = _change_ioc(db, ioc_id, data, actor, expected) if ioc_id else _create_ioc(db, data, actor)
    return ioc_detail(ioc_id, actor, is_admin)


def _ioc_fields(data):
    assessment, confidence = data.get("assessment", "Unknown"), data.get("confidence", "Low")
    if assessment not in ("Malicious", "Suspicious", "Benign", "Unknown") or confidence not in ("Low", "Medium", "High"):
        raise ValueError("Invalid assessment or confidence")
    return {"description": text(data.get("description"), 10000, "The description"), "assessment": assessment, "confidence": confidence,
            "first_seen": data.get("first_seen") or None, "last_seen": data.get("last_seen") or None,
            "tags": json.dumps(items(data.get("tags", []))), "references_json": json.dumps(items(data.get("references", [])))}


def _create_ioc(db, data, actor):
    """Return the ID of the indicator. An existing one is reused: only new references are added to it."""
    value, kind, normalized = normalize(data.get("value"), data.get("type"))
    fields = _ioc_fields(data)
    check_dates(fields["first_seen"], fields["last_seen"])
    auto = (data.get("type") or "auto").lower() in ("auto", "hash")
    ioc_id = _find_ioc(db, kind, normalized, auto)
    if ioc_id:
        if data.get("references"):
            old = json.loads(db.execute("SELECT references_json FROM iocs WHERE id=?", (ioc_id,)).fetchone()[0])
            combined = merged(old, items(data["references"]))
            if combined != old:
                db.execute("UPDATE iocs SET references_json=?,updated_by=?,updated_at=? WHERE id=?", (json.dumps(combined), actor, now(), ioc_id))
        return ioc_id
    if not auto and not data.get("allow_other_type"):
        same = db.execute(f"SELECT type FROM iocs WHERE type IN ({','.join('?' * len(TYPES))}) AND type != ? AND normalized IN (?,?)",
                          (*TYPES, kind, normalized, value.casefold())).fetchone()
        if same:
            raise TypeExistsError(f'"{value[:120]}" is already in the registry as {same["type"]}. Nothing was saved. '
                                  f"Use that indicator, or confirm that the {kind} is a different one.")
    fields.update(value=value, normalized=normalized, type=kind, added_by=actor, updated_by=actor, created_at=now(), updated_at=now())
    return db.execute(f"INSERT INTO iocs({','.join(fields)}) VALUES ({','.join('?' * len(fields))})", tuple(fields.values())).lastrowid


def _change_ioc(db, ioc_id, data, actor, expected=None):
    row = db.execute("SELECT * FROM iocs WHERE id=?", (ioc_id,)).fetchone()
    if not row:
        raise KeyError("IOC not found")
    current = row_json(row)
    check_expected(current, expected, "indicator")
    fields = _ioc_fields(data)
    if (fields["first_seen"], fields["last_seen"]) != (current["first_seen"], current["last_seen"]):
        check_dates(fields["first_seen"], fields["last_seen"])
    value, kind, normalized = current["value"], current["type"], current["normalized"]
    # Records from earlier versions keep their value and type unless the analyst changes them.
    if (str(data.get("value") or "").strip(), data.get("type") or "auto") not in ((value, kind), (value, "auto")):
        value, kind, normalized = normalize(data.get("value"), data.get("type"))
    links = db.execute("SELECT case_id FROM case_iocs WHERE ioc_id=?", (ioc_id,)).fetchall()
    if (kind, normalized) != (current["type"], current["normalized"]):
        saved = db.execute("SELECT 1 FROM ioc_enrichments WHERE ioc_id=?", (ioc_id,)).fetchone()
        if len(links) > 1 or saved:
            reason = f"{len(links)} cases use this indicator" if len(links) > 1 else "Saved intelligence records belong to this indicator"
            raise ConflictError(f"{reason}, so its value and type cannot be changed. Nothing was saved. "
                                'To correct it in one case, open that case and choose "Replace indicator".')
        other = _find_ioc(db, kind, normalized)
        if other and other != ioc_id:
            raise ConflictError("Another indicator already has this value and type. Nothing was saved.")
    fields.update(value=value, normalized=normalized, type=kind)
    changes = [f"{key}: {current[key]} to {fields[key]}" for key in ("value", "type", "assessment", "confidence") if current[key] != fields[key]]
    changes += [key.replace("_", " ") for key in ("description", "first_seen", "last_seen") if (current[key] or "") != (fields[key] or "")]
    changes += [key for key, column in (("tags", "tags"), ("references", "references_json")) if current[key] != json.loads(fields[column])]
    if changes:  # every case that shares the indicator can see what changed
        for case_id in [link["case_id"] for link in links] or [None]:
            activity(db, case_id, actor, "changed shared IOC", f"{current['value'][:300]} ({'; '.join(changes)})")
    fields.update(updated_by=actor, updated_at=now())
    db.execute(f"UPDATE iocs SET {','.join(f'{key}=?' for key in fields)} WHERE id=?", (*fields.values(), ioc_id))
    return ioc_id


IOC_SORTS = {"updated": "i.updated_at DESC, i.id DESC", "created": "i.created_at DESC, i.id DESC", "value": "i.normalized, i.id", "cases": "case_count DESC, i.id DESC"}


def list_iocs(q="", kind="", assessment="", tag="", limit=50, offset=0, confidence="", case_id=None, seen_from="", seen_to="", sort="updated",
              *, actor="", is_admin=True):
    """Indicators of the registry, or of one case with the note that the case keeps on each."""
    clauses, params, join, note = [], [], "", ""
    if case_id:
        join, note = "JOIN case_iocs link ON link.ioc_id=i.id AND link.case_id=?", ", link.note, link.case_assessment, link.case_confidence"
        params.append(case_id)
    if q := q.strip():
        ioc = refang(q).casefold()
        clauses.append("(instr(fold(i.value), ?) OR instr(i.normalized, ?) OR instr(fold(i.description), ?)" + (" OR instr(fold(link.note), ?))" if case_id else ")"))
        params += [ioc, ioc, q.casefold()] + ([q.casefold()] if case_id else [])
    for column, value in (("type", kind), ("assessment", assessment), ("confidence", confidence)):
        if value:
            field = f"coalesce(nullif(link.case_{column}, ''), i.{column})" if case_id and column != "type" else f"i.{column}"
            clauses.append(f"{field}=?"); params.append(value)
    tag_clause, values = _tag_filter("i", tag)
    clauses += tag_clause; params += values
    # An indicator matches when the time between its first and last sighting touches the period.
    if seen_from:
        clauses.append("substr(coalesce(i.last_seen, i.first_seen), 1, 10) >= ?"); params.append(seen_from[:10])
    if seen_to:
        clauses.append("substr(coalesce(i.first_seen, i.last_seen), 1, 10) <= ?"); params.append(seen_to[:10])
    if sort not in IOC_SORTS:
        raise ValueError("Unsupported sort order")
    where = "WHERE " + " AND ".join(clauses) if clauses else ""
    with connect() as db:
        if case_id:
            check_case_access(db, case_id, actor, is_admin)
        count = db.execute(f"SELECT count(*) FROM iocs i {join} {where}", params).fetchone()[0]
        vis_sql, vis_args = _visibility_clause("c", actor, is_admin)
        vis_where = f" AND {vis_sql}" if vis_sql else ""
        rows = [row_json(r) for r in db.execute(f"""SELECT i.*, (SELECT count(*) FROM case_iocs ci JOIN cases c ON c.id=ci.case_id WHERE ci.ioc_id=i.id{vis_where}) case_count,
            (SELECT count(*) FROM ioc_enrichments WHERE ioc_id=i.id) enrichment_count {note}
            FROM iocs i {join} {where} ORDER BY {IOC_SORTS[sort]} LIMIT ? OFFSET ?""", [*vis_args, *params, limit, offset])]
        return {"total": count, "items": rows}


def ioc_summary():
    """Counts over the whole registry."""
    with connect() as db:
        assessments = {"Malicious": 0, "Suspicious": 0, "Benign": 0, "Unknown": 0}
        assessments.update(db.execute("SELECT assessment, count(*) FROM iocs GROUP BY assessment").fetchall())
        tags = db.execute("""SELECT min(t.value) tag, count(DISTINCT iocs.id) count FROM iocs, json_each(iocs.tags) t
            GROUP BY fold(t.value) ORDER BY count DESC, fold(t.value)""").fetchall()
    return {"total": sum(assessments.values()), "assessments": assessments, "tags": [dict(row) for row in tags]}


def inspect_ioc(value, kind=None, actor="", is_admin=True):
    """How the registry would store this text, and the record that already exists for it."""
    result = {"value": str(value or "").strip(), "type": "", "canonical": "", "error": "", "candidates": [], "match": None}
    try:
        result["value"], result["type"], result["canonical"] = normalize(value, kind)
        with connect() as db:
            ioc_id = _find_ioc(db, result["type"], result["canonical"], (kind or "auto") in ("auto", "hash"))
        if ioc_id:
            match = ioc_detail(ioc_id, actor, is_admin)
            result["match"] = {key: match[key] for key in ("id", "value", "type", "assessment", "confidence", "description", "related_cases")}
    except AmbiguousError as exc:
        result.update(error=str(exc), candidates=list(exc.candidates))
    except ValueError as exc:
        result["error"] = str(exc)
    return result


def lookup(value, kind=None, actor="", is_admin=True):
    try:
        _, kind, normalized = normalize(value, kind)
    except ValueError:
        return None
    with connect() as db:
        ioc_id = _find_ioc(db, kind, normalized)
    return ioc_detail(ioc_id, actor, is_admin) if ioc_id else None


def link_ioc(case_id, ioc_id, actor, note=""):
    with connect(write=True) as db:
        _link_ioc(db, case_id, ioc_id, actor, note)


def _link_ioc(db, case_id, ioc_id, actor, note="", submitted=""):
    """Link an indicator. A note that the case already has stays; a different one is added below it."""
    note = text(note, 5000, "The note").strip()
    case_exists(db, case_id)
    ioc = db.execute("SELECT value FROM iocs WHERE id=?", (ioc_id,)).fetchone()
    if not ioc:
        raise KeyError("IOC not found")
    linked = db.execute("SELECT note FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id)).fetchone()
    if not linked:
        db.execute("INSERT INTO case_iocs(case_id,ioc_id,note) VALUES (?,?,?)", (case_id, ioc_id, note))
    elif note and f"\n\n{note}\n\n" not in f"\n\n{linked['note']}\n\n":
        combined = text("\n\n".join(filter(None, (linked["note"], note))), 5000, "The note with the existing note")
        db.execute("UPDATE case_iocs SET note=? WHERE case_id=? AND ioc_id=?", (combined, case_id, ioc_id))
    else:
        return False
    db.execute("UPDATE cases SET updated_at=?,updated_by=? WHERE id=?", (now(), actor, case_id))
    spelling = f" (entered as {submitted[:200]})" if submitted and submitted != ioc["value"] else ""
    activity(db, case_id, actor, "added to IOC note" if linked else "linked IOC", ioc["value"] + spelling)
    return not linked


def _add_ioc(db, case_id, data, actor):
    ioc_id = _create_ioc(db, data, actor)
    return ioc_id, _link_ioc(db, case_id, ioc_id, actor, data.get("note", ""), str(data.get("value") or "").strip())


def add_ioc(case_id, data, actor, *, is_admin=True):
    """Save an indicator and link it, both or neither."""
    with connect(write=True) as db:
        check_case_access(db, case_id, actor, is_admin)
        ioc_id, _ = _add_ioc(db, case_id, data, actor)
    return ioc_detail(ioc_id, actor, is_admin)


def replace_ioc(case_id, ioc_id, data, actor, *, is_admin=True):
    """Use another indicator in this case. The old one, its assessment and its other cases stay as they are."""
    with connect(write=True) as db:
        check_case_access(db, case_id, actor, is_admin)
        old = db.execute("SELECT i.value,ci.note FROM case_iocs ci JOIN iocs i ON i.id=ci.ioc_id WHERE ci.case_id=? AND ci.ioc_id=?",
                         (case_id, ioc_id)).fetchone()
        if not old:
            raise KeyError("IOC is not linked to this case")
        new_id = _create_ioc(db, {key: data.get(key) for key in ("value", "type", "allow_other_type")}, actor)
        if new_id == ioc_id:
            raise ValueError("This is the same indicator. Nothing was changed.")
        db.execute("DELETE FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id))
        _link_ioc(db, case_id, new_id, actor, old["note"])
        activity(db, case_id, actor, "replaced IOC", f"{old['value'][:200]} with {str(data.get('value')).strip()[:200]}")
    return ioc_detail(new_id, actor, is_admin)


def import_iocs(values, actor, case_id=None, ambiguous_as="", preview=False):
    """Add indicators in one transaction. Existing ones are reused unchanged, and every entry is reported.

    `preview` reports what would happen and saves nothing.
    """
    rows, seen, counts = [], {}, {"new": 0, "existing": 0, "duplicate": 0, "invalid": 0, "ambiguous": 0}
    linked = 0
    ids = set()

    def report(raw, status, kind="", reason="", **more):
        counts[status] += 1
        rows.append({"value": raw[:500], "type": kind, "status": status, "reason": reason, **more})

    with connect(write=not preview) as db:
        if case_id:
            case_exists(db, case_id)
        stamp = now()
        for raw in values:
            try:
                try:
                    value, kind, normalized = normalize(raw)
                    ioc_id = _find_ioc(db, kind, normalized)
                except AmbiguousError as exc:
                    if ambiguous_as not in exc.candidates:
                        report(raw, "ambiguous", reason=str(exc))
                        continue
                    value, kind, normalized = normalize(raw, ambiguous_as)
                    ioc_id = _find_ioc(db, kind, normalized, False)
            except ValueError as exc:
                report(raw, "invalid", reason=str(exc))
                continue
            if (kind, normalized) in seen:
                report(raw, "duplicate", kind, f"Same indicator as {seen[kind, normalized][:200]}")
                continue
            seen[kind, normalized] = raw
            already = bool(ioc_id and case_id and db.execute("SELECT 1 FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id)).fetchone())
            if ioc_id:
                assessment = db.execute("SELECT assessment FROM iocs WHERE id=?", (ioc_id,)).fetchone()[0]
                report(raw, "existing", kind, linked=already, assessment=assessment)
            else:
                report(raw, "new", kind, linked=False)
            if preview:
                continue
            if not ioc_id:
                ioc_id = db.execute("""INSERT INTO iocs(value,normalized,type,added_by,updated_by,created_at,updated_at)
                    VALUES (?,?,?,?,?,?,?)""", (value, normalized, kind, actor, actor, stamp, stamp)).lastrowid
            ids.add(ioc_id)
            if case_id:
                linked += db.execute("INSERT OR IGNORE INTO case_iocs(case_id,ioc_id) VALUES (?,?)", (case_id, ioc_id)).rowcount
        rejected = [row["value"][:120] for row in rows if row["status"] in ("invalid", "ambiguous")]
        ambiguous = [row["value"][:120] for row in rows if row["status"] == "ambiguous"]
        if linked:
            db.execute("UPDATE cases SET updated_at=?,updated_by=? WHERE id=?", (stamp, actor, case_id))
            activity(db, case_id, actor, "imported IOCs", f"{linked} linked, {len(ids) - linked} already linked, {len(rejected)} rejected")
    return {"imported": len(ids), "created": 0 if preview else counts["new"], "linked": linked, "rejected": rejected[:100],
            "rejected_count": len(rejected), "ambiguous": ambiguous[:100], "ambiguous_count": len(ambiguous), "counts": counts, "rows": rows}


EVIDENCE_KINDS = ("reference", "article", "vulnerability", "ransomware_claim", "ransomware_group", "detection_rule", "intelligence", "observation")


def _licensed_evidence(data):
    """Whether this evidence comes from a commercial provider. The tag of the record decides, and also the name of its source."""
    from ai_provider_normalizers import has_restrictions
    from enterprise_providers import PROVIDERS
    names = {str(data.get(field) or "").strip().lower().replace(" ", "_") for field in ("source", "provider")}
    return has_restrictions(data) or bool(names & set(PROVIDERS))


def _without_limited_rules(kind, snapshot):
    """The author of a YARA or Sigma rule can limit who may see its text. A case has readers, a report and an export, so such text is not copied."""
    if kind != "detection_rule" or not isinstance(snapshot, dict):
        return snapshot
    import yara_repos
    import sigma_repos
    restricted_meta = False
    for key in ("sharing_level", "sharing_tlp", "tlp"):
        val = snapshot.get(key)
        if isinstance(val, str) and val.strip() and yara_repos.rule_rights({"tlp": val})["restricted"]:
            restricted_meta = True
            break
    out = {}
    for k, v in snapshot.items():
        if isinstance(v, str) and (yara_repos.restricted_rules(v) or sigma_repos.is_restricted_sigma_yaml(v) or (restricted_meta and k == "rule")):
            out[k] = "Not copied. The author limits the sharing of this rule."
        else:
            out[k] = v
    return out


def _add_evidence(db, case_id, data, actor, own_note=""):
    """Link a source record. What the source said is kept as it was; linking it again only adds a new note.
    `own_note` is what the analyst wrote about the selection. A record of a commercial provider may not bring a note of its own."""
    title, note = text(data.get("title"), 500, "The title").strip(), text(data.get("note"), 5000, "The note").strip()
    kind, source, url = data.get("kind") or "reference", str(data.get("source") or "").strip()[:200], str(data.get("url") or "").strip()
    if kind not in EVIDENCE_KINDS:
        raise ValueError("Unsupported evidence type")
    if url and (len(url) > 2048 or not re.match(r"https?://[^\s/]", url, re.IGNORECASE)):
        raise ValueError("The reference has to be a web address that starts with http:// or https://")
    title = title or url
    if not title:
        raise ValueError("Evidence needs a title or a web address")
    # A case can have several readers, so of a commercial record only the reference is saved: title, date, source and link.
    # `licensed_context` comes from ti_cases_routes: a short assessment that the analyst may keep, with the account that may read it.
    licensed = _licensed_evidence(data)
    if licensed and (note or data.get("ttps")):
        raise ValueError("The license of this provider does not allow copying its records into a case. Save the reference first, then add your own note.")
    from social_redaction import redact_obj as redact_social_secrets
    note = note or text(own_note, 5000, "The note").strip()
    title = title[:300] if licensed else title
    safe_snap = redact_social_secrets(_without_limited_rules(kind, data.get("snapshot") or {}))
    snapshot = json.dumps(data.get("licensed_context") or {} if licensed else safe_snap, ensure_ascii=False)
    if len(snapshot) > 20000:
        raise ValueError("The saved context is too large")
    record_id = str(data.get("record_id") or url or title).strip()[:500]
    row = db.execute("SELECT id,note FROM case_evidence WHERE case_id=? AND kind=? AND source=? AND record_id=?", (case_id, kind, source, record_id)).fetchone()
    if row:
        if not note or f"\n\n{note}\n\n" in f"\n\n{row['note']}\n\n":
            return False
        db.execute("UPDATE case_evidence SET note=? WHERE id=?", (text("\n\n".join(filter(None, (row["note"], note))), 5000, "The note with the existing note"), row["id"]))
        activity(db, case_id, actor, "updated evidence", title)
        return False
    db.execute("""INSERT INTO case_evidence(case_id,kind,title,source,record_id,url,published_at,collected_at,verified,note,ttps,snapshot,added_by,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (case_id, kind, title, source, record_id, url, str(data.get("published_at") or "")[:40],
        str(data.get("collected_at") or "")[:40], int(bool(data.get("verified"))), note, json.dumps(techniques(data.get("ttps") or [])), snapshot, actor, now()))
    activity(db, case_id, actor, "added evidence", f"{title[:300]}{f' ({source})' if source else ''}")
    return True


def list_evidence(case_id, q="", kind="", source="", verified="all", sort="newest", actor="", is_admin=True):
    """Evidence records (with search, filter, sort), then the plain references of the case that no record covers."""
    clauses = ["case_id=?"]
    params = [case_id]
    if q_clean := (q or "").strip().lower():
        clauses.append("(instr(lower(title), ?) > 0 OR instr(lower(note), ?) > 0 OR instr(lower(source), ?) > 0 OR instr(lower(url), ?) > 0)")
        params.extend([q_clean] * 4)
    if kind:
        clauses.append("kind=?")
        params.append(kind.strip())
    if source:
        clauses.append("instr(lower(source), ?) > 0")
        params.append(source.strip().lower())
    if verified == "yes":
        clauses.append("verified=1")
    elif verified == "no":
        clauses.append("verified=0")
    order_map = {"newest": "id DESC", "published": "published_at DESC, id DESC", "title": "lower(title) ASC, id DESC"}
    order_sql = order_map.get(sort, "id DESC")
    with connect() as db:
        check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        records = [dict(row_json(row), verified=bool(row["verified"])) for row in db.execute(
            f"SELECT * FROM case_evidence WHERE {' AND '.join(clauses)} ORDER BY {order_sql}", params)]
        plain = json.loads(db.execute("SELECT references_json FROM cases WHERE id=?", (case_id,)).fetchone()[0])
    covered = {row["url"] for row in records}
    return {"items": records, "references": [value for value in plain if value not in covered]}


def _touch(db, case_id, actor):
    db.execute("UPDATE cases SET updated_at=?,updated_by=? WHERE id=?", (now(), actor, case_id))


def withdraw_cti_quotes(article_ids):
    """Remove the words of deleted CTI articles from the evidence of cases. Title, reference and analyst notes stay."""
    if not Path(DB).exists():
        return 0
    changed = 0
    with connect(write=True) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='case_evidence'").fetchone():
            return 0
        for article_id in article_ids:
            for row in db.execute("SELECT id,case_id,title,snapshot FROM case_evidence WHERE source='CTI Articles' AND record_id LIKE ?", (f"cte:{int(article_id)}:%",)).fetchall():
                snapshot = json.loads(row["snapshot"] or "{}")
                gone = "Removed: the source article was deleted."
                if snapshot.get("evidence_quote") in (None, gone):
                    continue
                db.execute("UPDATE case_evidence SET snapshot=? WHERE id=?", (json.dumps({**snapshot, "evidence_quote": gone}, ensure_ascii=False), row["id"]))
                activity(db, row["case_id"], "MANTIS", "updated evidence", f"{row['title'][:200]}: quote removed, because the source article was deleted")
                changed += 1
    return changed


def change_evidence(case_id, evidence_id, actor, data=None):
    """Change the analyst's part of a record (title, note, techniques, verification), or remove the record from the case."""
    with connect(write=True) as db:
        row = db.execute("SELECT * FROM case_evidence WHERE id=? AND case_id=?", (evidence_id, case_id)).fetchone()
        if not row:
            raise KeyError("Evidence not found in this case")
        if data is None:
            db.execute("DELETE FROM case_evidence WHERE id=?", (evidence_id,))
            activity(db, case_id, actor, "removed evidence", _with_note(f"{row['title'][:200]} {row['url'][:200]}".strip(), row["note"]))
        else:
            current = {**row_json(row), "verified": bool(row["verified"]), "updated_by": "Someone else"}
            check_expected(current, data.pop("expected", None), "evidence")
            new = {**current, **data}
            title = text(new["title"], 500, "The title").strip()
            if not title:
                raise ValueError("Evidence needs a title")
            db.execute("UPDATE case_evidence SET title=?,note=?,ttps=?,verified=? WHERE id=?", (title, text(new["note"], 5000, "The note"),
                       json.dumps(techniques(new["ttps"], current["ttps"])), int(bool(new["verified"])), evidence_id))
            activity(db, case_id, actor, "updated evidence", title)
        _touch(db, case_id, actor)


def add_to_case(target, actor, note="", iocs=(), evidence=(), samples=(), analysis=None, *, is_admin=True):
    """Add selected records to a case (`{"case_id": 1}`) or to a new one (`{"name": "..."}`): all of them or, on any error, none.

    A Binary Lab `analysis` is stored as a reference only: the file, the reports and the AI session stay in Binary Lab.
    """
    if not (iocs or evidence or samples or analysis or target.get("empty")):
        raise ValueError("Select at least one record")
    added = {"iocs": 0, "evidence": 0, "samples": 0}
    already = 0
    with connect(write=True) as db:
        case_id = target.get("case_id")
        if case_id:
            check_case_access(db, case_id, actor, is_admin)
        else:
            case_id = _save_case(db, {"name": target.get("name"), "description": target.get("description", "")}, actor)
        for ioc in iocs:
            try:
                new = _add_ioc(db, case_id, {**ioc, "note": ioc.get("note") or note}, actor)[1]
            except TypeExistsError:
                raise
            except ValueError as exc:
                raise ValueError(f"{str(ioc.get('value'))[:120]}: {exc}") from exc
            added["iocs"] += bool(new); already += not new
        for record in evidence:
            new = _add_evidence(db, case_id, record, actor, note)
            added["evidence"] += new; already += not new
            if iocs and record.get("source") == "IOC Search":
                _save_lookup_outcomes(db, case_id, record, actor)
        for sample in samples:
            new = _link_sample(db, case_id, sample, actor)
            added["samples"] += new; already += not new
        if analysis:
            new = _link_analysis(db, case_id, analysis, note, actor)
            added["samples"] += new; already += not new
        if any(added.values()):
            _touch(db, case_id, actor)
        name = db.execute("SELECT name FROM cases WHERE id=?", (case_id,)).fetchone()[0]
    return {"id": case_id, "case_id": f"TI-{case_id:06d}", "name": name, "added": added, "already": already}


def _save_lookup_outcomes(db, case_id, evidence, actor):
    from ai_provider_normalizers import may_export
    _, separator, value = str(evidence.get("record_id") or "").partition(":")
    snapshot = evidence.get("snapshot") or {}
    if not separator or not isinstance(snapshot, dict):
        return
    outcomes = snapshot.get("lookup_outcomes")
    if not isinstance(outcomes, list):
        return
    try:
        _, kind, canonical = normalize(value)
        ioc_id = _find_ioc(db, kind, canonical)
    except (AmbiguousError, ValueError):
        return
    if not ioc_id or not db.execute("SELECT 1 FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id)).fetchone():
        return
    observed = str(evidence.get("collected_at") or "")[:40]
    for item in outcomes[:100]:
        if not isinstance(item, dict):
            continue
        source, outcome = item.get("source"), item.get("outcome")
        if not isinstance(source, str) or not may_export(source) or outcome not in ("results", "empty"):
            continue
        payload = json.dumps({"source": source, "lookup_outcome": outcome, "provenance": "IOC Search"}, sort_keys=True)
        db.execute("""INSERT OR IGNORE INTO ioc_enrichments
            (ioc_id,provider,feed_version,observed_at,record_json,saved_by,saved_at)
            VALUES (?,?,?,?,?,?,?)""", (ioc_id, f"IOC Search: {source}", "", observed, payload, actor, now()))


def _link_analysis(db, case_id, analysis, note, actor):
    source = {**{key: analysis.get(key) for key in ("job_id", "sample_index", "analyzed_at", "engine")}, "note": note, "linked_by": actor, "linked_at": now()}
    key = (case_id, analysis["sha256"], "binary_lab")
    row = db.execute("SELECT metadata FROM case_samples WHERE case_id=? AND sha256=? AND source=?", key).fetchone()
    analyses = json.loads(row["metadata"]).get("analyses", []) if row else []
    if any((a["job_id"], a["sample_index"]) == (source["job_id"], source["sample_index"]) for a in analyses):
        return False
    db.execute("""INSERT INTO case_samples(case_id,sha256,source,filename,size,metadata,added_by,created_at) VALUES (?,?,?,?,?,?,?,?)
        ON CONFLICT(case_id,sha256,source) DO UPDATE SET metadata=excluded.metadata""",
        (*key, str(analysis.get("name") or "")[:255], analysis.get("size") or 0, json.dumps({"analyses": [*analyses, source]}), actor, now()))
    activity(db, case_id, actor, "linked Binary Lab analysis", f"{analysis['sha256']} from job {source['job_id']}")
    return True


def delete_ioc(ioc_id, actor):
    """Remove an indicator from the registry. Every case that used it keeps a record of the value and its note."""
    with connect(write=True) as db:
        ioc = db.execute("SELECT value,type FROM iocs WHERE id=?", (ioc_id,)).fetchone()
        if not ioc:
            raise KeyError("IOC not found")
        links = db.execute("SELECT case_id,note FROM case_iocs WHERE ioc_id=?", (ioc_id,)).fetchall()
        for link in links:
            activity(db, link["case_id"], actor, "IOC deleted from registry", _with_note(ioc["value"], link["note"]))
        if not links:
            activity(db, None, actor, "IOC deleted from registry", ioc["value"])
        db.execute("DELETE FROM iocs WHERE id=?", (ioc_id,))


def _with_note(value, note):
    return f"{value[:200]} (note: {note})" if note else value


def unlink_ioc(case_id, ioc_id, actor):
    with connect(write=True) as db:
        case_exists(db, case_id)
        link = db.execute("SELECT i.value,ci.note FROM case_iocs ci JOIN iocs i ON i.id=ci.ioc_id WHERE ci.case_id=? AND ci.ioc_id=?",
                          (case_id, ioc_id)).fetchone()
        if link:
            db.execute("DELETE FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id))
            db.execute("UPDATE cases SET updated_at=?,updated_by=? WHERE id=?", (now(), actor, case_id))
            activity(db, case_id, actor, "unlinked IOC", _with_note(link["value"], link["note"]))


def update_case_ioc_note(case_id, ioc_id, note, actor, expected=None, case_assessment=None, case_confidence=None, is_admin=True):
    with connect(write=True) as db:
        check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        row = db.execute("SELECT note, case_assessment, case_confidence FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id)).fetchone()
        if not row:
            raise KeyError("IOC is not linked to this case")
        if expected is not None and row["note"] != expected:
            raise ConflictError("Someone changed this note after you opened it. Nothing was saved. Copy your text, then reload to see the new version.")
        new_note = row["note"] if note is None else text(note, 5000, "The note")
        new_assess = row["case_assessment"] if case_assessment is None else str(case_assessment).strip()
        if new_assess and new_assess not in ("Unknown", "Benign", "Suspicious", "Malicious"):
            raise ValueError("Invalid case assessment")
        new_conf = row["case_confidence"] if case_confidence is None else str(case_confidence).strip()
        if new_conf and new_conf not in ("Low", "Medium", "High"):
            raise ValueError("Invalid case confidence")
        db.execute("UPDATE case_iocs SET note=?, case_assessment=?, case_confidence=? WHERE case_id=? AND ioc_id=?",
                   (new_note, new_assess, new_conf, case_id, ioc_id))
        db.execute("UPDATE cases SET updated_at=?, updated_by=? WHERE id=?", (now(), actor, case_id))
        ioc_val = db.execute("SELECT value FROM iocs WHERE id=?", (ioc_id,)).fetchone()[0]
        detail = f"{ioc_val} (case assessment: {new_assess})" if (case_assessment is not None and new_assess != row["case_assessment"]) else ioc_val
        activity(db, case_id, actor, "updated IOC note", detail)


def bulk_update_iocs(ioc_ids, actor, *, case_id=None, action, tags=(), assessment="", confidence="", target_case_id=None, is_admin=True, expected=None):
    """Transactional bulk operations for Case Indicators (case_id set) or IOC Registry (case_id None)."""
    clean_ids = list(dict.fromkeys(int(i) for i in (ioc_ids or []) if int(i) > 0))
    if not clean_ids or len(clean_ids) > 500:
        raise ValueError("Select between 1 and 500 indicators.")
    if action not in ("add_tags", "remove_tags", "set_assessment", "link_case", "unlink_case"):
        raise ValueError("Unsupported bulk action")
    if action == "set_assessment":
        if assessment and assessment not in ("Unknown", "Benign", "Suspicious", "Malicious"):
            raise ValueError("Invalid assessment")
        if confidence and confidence not in ("Low", "Medium", "High"):
            raise ValueError("Invalid confidence")
    tag_list = items(list(tags), maximum=50) if action in ("add_tags", "remove_tags") else []
    updated = 0
    with connect(write=True) as db:
        if case_id:
            check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        if target_case_id:
            check_case_access(db, target_case_id, actor=actor, is_admin=is_admin)
        for ioc_id in clean_ids:
            row = db.execute("SELECT * FROM iocs WHERE id=?", (ioc_id,)).fetchone()
            if not row:
                raise KeyError("Selected indicator no longer exists")
            link = db.execute("SELECT note,case_assessment,case_confidence FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id)).fetchone() if case_id else None
            if case_id and not link:
                raise ConflictError("A selected indicator is no longer linked to this case.")
            check_expected({**row_json(row), **(dict(link) if link else {})}, (expected or {}).get(ioc_id), "A selected indicator")
            if action == "add_tags":
                cur_tags = json.loads(row["tags"] or "[]")
                nxt = merged(cur_tags, tag_list)
                if nxt != cur_tags:
                    db.execute("UPDATE iocs SET tags=?, updated_by=?, updated_at=? WHERE id=?", (json.dumps(nxt), actor, now(), ioc_id))
                    updated += 1
            elif action == "remove_tags":
                rm = {t.casefold() for t in tag_list}
                cur_tags = json.loads(row["tags"] or "[]")
                nxt = [t for t in cur_tags if t.casefold() not in rm]
                if nxt != cur_tags:
                    db.execute("UPDATE iocs SET tags=?, updated_by=?, updated_at=? WHERE id=?", (json.dumps(nxt), actor, now(), ioc_id))
                    updated += 1
            elif action == "set_assessment":
                if case_id:
                    cur = db.execute("UPDATE case_iocs SET case_assessment=?, case_confidence=? WHERE case_id=? AND ioc_id=?",
                                     (assessment, confidence, case_id, ioc_id))
                    updated += int(cur.rowcount or 0)
                else:
                    new_a = assessment or row["assessment"]
                    new_c = confidence or row["confidence"]
                    db.execute("UPDATE iocs SET assessment=?, confidence=?, updated_by=?, updated_at=? WHERE id=?",
                               (new_a, new_c, actor, now(), ioc_id))
                    updated += 1
            elif action == "link_case":
                if not target_case_id:
                    raise ValueError("Target case_id is required")
                cur = db.execute("INSERT OR IGNORE INTO case_iocs (case_id, ioc_id, note) VALUES (?, ?, '')", (target_case_id, ioc_id))
                updated += int(cur.rowcount or 0)
            elif action == "unlink_case":
                if not case_id:
                    raise ValueError("case_id is required to unlink indicators")
                cur = db.execute("DELETE FROM case_iocs WHERE case_id=? AND ioc_id=?", (case_id, ioc_id))
                updated += int(cur.rowcount or 0)
        if case_id and updated:
            _touch(db, case_id, actor)
            activity(db, case_id, actor, "updated", f"bulk {action} ({updated} indicators)")
        if target_case_id and action == "link_case" and updated:
            _touch(db, target_case_id, actor)
            activity(db, target_case_id, actor, "linked IOC", f"bulk linked {updated} indicators")
    return {"ok": True, "action": action, "updated": updated}


def suggested_related_cases(case_id, actor="", is_admin=True, limit=10):
    """Surface authorized unlinked cases sharing canonical IOCs, sample SHA-256s, or contextual TTPs (never auto-linking)."""
    with connect() as db:
        row = check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        my_ttps = set(json.loads(row["ttps"] or "[]"))
        linked = {r[0] for r in db.execute(
            "SELECT CASE WHEN left_id=? THEN right_id ELSE left_id END FROM case_relations WHERE left_id=? OR right_id=?",
            (case_id, case_id, case_id)).fetchall()}
        linked.add(case_id)
        vis_sql, vis_args = _visibility_clause("c", actor=actor, is_admin=is_admin)
        vis_and = f" AND {vis_sql}" if vis_sql else ""
        candidates = {}

        # Shared canonical IOCs (strong overlap)
        for r in db.execute(
            f"""SELECT c.id, c.name, c.status, COUNT(DISTINCT ci2.ioc_id) AS n
                FROM case_iocs ci1
                JOIN case_iocs ci2 ON ci2.ioc_id = ci1.ioc_id AND ci2.case_id != ci1.case_id
                JOIN cases c ON c.id = ci2.case_id
                WHERE ci1.case_id = ?{vis_and}
                GROUP BY c.id""",
            (case_id, *vis_args),
        ).fetchall():
            if r["id"] in linked:
                continue
            candidates.setdefault(r["id"], {"id": r["id"], "case_id": f"TI-{r['id']:06d}", "name": r["name"], "status": r["status"], "shared_iocs": 0, "shared_samples": 0, "shared_ttps": 0})["shared_iocs"] = int(r["n"])

        # Shared sample SHA-256s (strong overlap)
        for r in db.execute(
            f"""SELECT c.id, c.name, c.status, COUNT(DISTINCT cs2.sha256) AS n
                FROM case_samples cs1
                JOIN case_samples cs2 ON cs2.sha256 = cs1.sha256 AND cs2.case_id != cs1.case_id
                JOIN cases c ON c.id = cs2.case_id
                WHERE cs1.case_id = ?{vis_and}
                GROUP BY c.id""",
            (case_id, *vis_args),
        ).fetchall():
            if r["id"] in linked:
                continue
            candidates.setdefault(r["id"], {"id": r["id"], "case_id": f"TI-{r['id']:06d}", "name": r["name"], "status": r["status"], "shared_iocs": 0, "shared_samples": 0, "shared_ttps": 0})["shared_samples"] = int(r["n"])

        # Shared TTPs (contextual signal only)
        if my_ttps:
            for r in db.execute(f"SELECT c.id, c.name, c.status, c.ttps FROM cases c WHERE c.id != ?{vis_and}", (case_id, *vis_args)).fetchall():
                if r["id"] in linked:
                    continue
                overlap = my_ttps & set(json.loads(r["ttps"] or "[]"))
                if overlap:
                    candidates.setdefault(r["id"], {"id": r["id"], "case_id": f"TI-{r['id']:06d}", "name": r["name"], "status": r["status"], "shared_iocs": 0, "shared_samples": 0, "shared_ttps": 0})["shared_ttps"] = len(overlap)

    out = []
    for item in candidates.values():
        reasons = []
        if item["shared_iocs"]:
            reasons.append(f"{item['shared_iocs']} shared IOC(s)")
        if item["shared_samples"]:
            reasons.append(f"{item['shared_samples']} shared sample hash(es)")
        if item["shared_ttps"]:
            reasons.append(f"{item['shared_ttps']} shared TTP(s) (contextual signal)")
        item["reason"] = ", ".join(reasons)
        item["strength"] = "strong" if (item["shared_iocs"] or item["shared_samples"]) else "contextual"
        out.append(item)
    out.sort(key=lambda x: (x["shared_iocs"] * 3 + x["shared_samples"] * 3 + x["shared_ttps"]), reverse=True)
    return out[:max(1, min(int(limit), 25))]


def add_case_entity(case_id, data, actor, is_admin=True):
    kind = str(data.get("entity_kind") or "").strip().lower()
    if kind not in ("threat_actor", "malware_tool"):
        raise ValueError("entity_kind must be 'threat_actor' or 'malware_tool'")
    entity_id = text(data.get("entity_id"), 200, "Entity ID").strip()
    entity_name = text(data.get("entity_name"), 200, "Entity name").strip()
    if not entity_id or not entity_name:
        raise ValueError("entity_id and entity_name are required")
    conf = str(data.get("confidence") or "").strip()
    if conf and conf not in ("Low", "Medium", "High"):
        raise ValueError("Invalid confidence")
    note = text(data.get("note"), 2000, "Entity note").strip()
    with connect(write=True) as db:
        check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        db.execute(
            """INSERT INTO case_entities (case_id, entity_kind, entity_id, entity_name, confidence, note, added_by, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(case_id, entity_kind, entity_id) DO UPDATE SET entity_name=excluded.entity_name, confidence=excluded.confidence, note=excluded.note""",
            (case_id, kind, entity_id, entity_name, conf, note, actor, now()),
        )
        _touch(db, case_id, actor)
        activity(db, case_id, actor, "updated", f"linked {kind}: {entity_name}")
        row = db.execute("SELECT * FROM case_entities WHERE case_id=? AND entity_kind=? AND entity_id=?", (case_id, kind, entity_id)).fetchone()
        return dict(row)


def remove_case_entity(case_id, entity_row_id, actor, is_admin=True):
    with connect(write=True) as db:
        check_case_access(db, case_id, actor=actor, is_admin=is_admin)
        row = db.execute("SELECT entity_kind, entity_name FROM case_entities WHERE id=? AND case_id=?", (entity_row_id, case_id)).fetchone()
        if not row:
            raise KeyError("Linked entity not found in this case")
        db.execute("DELETE FROM case_entities WHERE id=? AND case_id=?", (entity_row_id, case_id))
        _touch(db, case_id, actor)
        activity(db, case_id, actor, "updated", f"unlinked {row['entity_kind']}: {row['entity_name']}")
        return {"ok": True}


def relation(case_id, related_id, reason, actor, remove=False, *, is_admin=True):
    a, b = sorted((case_id, related_id))
    if a == b:
        raise ValueError("Cannot link a case to itself")
    reason = text(reason, 500, "The reason").strip()
    with connect(write=True) as db:
        check_case_access(db, a, actor, is_admin)
        check_case_access(db, b, actor, is_admin)
        row = db.execute("SELECT reason FROM case_relations WHERE left_id=? AND right_id=?", (a, b)).fetchone()
        if remove:
            if not row:
                return
            db.execute("DELETE FROM case_relations WHERE left_id=? AND right_id=?", (a, b))
        elif not row:
            db.execute("INSERT INTO case_relations VALUES (?,?,?)", (a, b, reason))
        elif reason and reason != row["reason"]:
            db.execute("UPDATE case_relations SET reason=? WHERE left_id=? AND right_id=?", (reason, a, b))
        else:
            return
        kept = row["reason"] if remove else reason
        for case, other in ((case_id, related_id), (related_id, case_id)):  # both cases show the relationship
            activity(db, case, actor, "unlinked case" if remove else "linked case", f"TI-{other:06d}{f' ({kept})' if kept else ''}")


def link_sample(case_id, sample, actor, source="local"):
    with connect(write=True) as db:
        case_exists(db, case_id)
        if _link_sample(db, case_id, sample, actor, source):
            _touch(db, case_id, actor)


def _link_sample(db, case_id, sample, actor, source="local"):
    metadata = sample.get("metadata") or {key: sample[key] for key in ("file_type", "malware_family") if sample.get(key)}
    added = db.execute("""INSERT OR IGNORE INTO case_samples
        (case_id,sha256,source,filename,md5,sha1,size,metadata,added_by,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?)""",
        (case_id, sample["sha256"], source, str(sample.get("original_filename") or sample.get("filename") or "")[:255],
         sample.get("md5", ""), sample.get("sha1", ""), sample.get("file_size", sample.get("size", 0)),
         json.dumps(metadata), actor, now()))
    if added.rowcount:
        activity(db, case_id, actor, "linked sample", sample["sha256"])
    return bool(added.rowcount)


def unlink_sample(case_id, sha256, source, actor):
    with connect() as db:
        case_exists(db, case_id)
        if db.execute("DELETE FROM case_samples WHERE case_id=? AND sha256=? AND source=?", (case_id, sha256, source)).rowcount:
            activity(db, case_id, actor, "unlinked sample", f"{sha256} ({source})")
            _touch(db, case_id, actor)


init()
