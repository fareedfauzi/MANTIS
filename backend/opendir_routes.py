"""REST API for Open Directory Hunting: /api/opendir/*"""

from __future__ import annotations

import json
from collections import Counter
from contextlib import closing
from typing import Any, Dict, List, NamedTuple, Optional, Tuple

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Query, Request
from pydantic import BaseModel, Field

import auth_service
import opendir_hunt as od
import opendir_intel as intel

router = APIRouter(prefix="/api/opendir", tags=["opendir"])

SCAN_LIMIT = 2000   # newest directories that a filter for the role looks at
FILE_LIMIT = 50_000


def get_current_user(
    request: Request,
    authorization: Optional[str] = Header(None),
    mantis_session: Optional[str] = Cookie(None),
) -> Dict[str, Any]:
    """Delegates to main.get_current_user (resolved at request time to avoid a circular import)."""
    import main as _main
    return _main.get_current_user(request, authorization, mantis_session)


def _keys(user: Dict[str, Any], given: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """The key of the request, else the key that this analyst saved, as in IOC Search. The shared key of the server comes last, in intel_query.

    A Team Server uses saved keys only: the storage of a browser is not separate for each analyst, so its key can belong to somebody else."""
    try:
        stored = auth_service.get_all_user_api_keys(_user_id(user), mask=False) or {}
    except Exception:
        stored = {}
    sent = {p: str((given or {}).get(p) or "").strip() for p in od.PROVIDERS}
    sent = {p: v for p, v in sent.items() if v and len(v) <= 16384}
    use = {} if od.is_shared_server() else sent
    return {"user_keys": {p: v for p in od.PROVIDERS if (v := use.get(p) or (stored.get(p) or "").strip())}, "browser": set(use), "unusable": set(sent) - set(use),
            "unreadable": {p for p in od.PROVIDERS if p in stored and not stored[p]}}


def _user_id(user: Dict[str, Any]) -> str:
    return str(user.get("id") or user.get("user_id") or user.get("username") or "unknown")


def _rows(cur) -> List[Dict[str, Any]]:
    return [dict(r) for r in cur.fetchall()]


def _access(user: Dict[str, Any], column: str) -> Tuple[str, List[Any]]:
    """SQL condition for the rows that a person may use, as in Infra Search. A workstation has one analyst.

    On a Team Server everybody gets only own rows, also administrators. Rows without an owner come from older versions,
    and rows of `workstation_user` from the time before the installation became a Team Server. Both are for administrators."""
    if not od.is_shared_server():
        return "1=1", []
    if user.get("role") == "admin":
        return f"COALESCE({column}, '') IN (?, '', 'workstation_user')", [_user_id(user)]
    return f"{column}=?", [_user_id(user)]


def _own(user: Dict[str, Any]) -> Tuple[str, List[Any]]:
    return _access(user, "d.owner_id")


def _own_jobs(user: Dict[str, Any]) -> Tuple[str, List[Any]]:
    return _access(user, "created_by")


def _directory(conn, dir_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    rule, args = _own(user)
    row = conn.execute(f"SELECT d.* FROM opendir_directories d WHERE d.id=? AND {rule}", [dir_id, *args]).fetchone()
    if not row:
        raise HTTPException(404, "directory not found")
    return dict(row)


def _open_directory(conn, dir_id: int, user: Dict[str, Any]) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """A directory whose record may be shown. The other routes of a directory must not tell more than its view."""
    row = _directory(conn, dir_id, user)
    sources = _sources(conn, [dir_id]).get(dir_id, [])
    if not intel.readable(row, sources, od.is_shared_server()):
        raise HTTPException(403, intel.restricted(row)["reason"])
    return row, sources


def _to_change(conn, dir_id: int, user: Dict[str, Any]) -> None:
    """Reviews, notes and bookmarks belong to one analyst. A record without an owner is shared by the administrators, so there it can only be read."""
    row, _ = _open_directory(conn, dir_id, user)
    if od.is_shared_server() and row["owner_id"] != _user_id(user):
        raise HTTPException(403, "This record comes from an older version and has no owner, so it can only be read. Find the address in an own hunt to review or bookmark it.")


def _grouped(rows: List[Dict[str, Any]], key: str = "directory_id") -> Dict[int, List[Dict[str, Any]]]:
    out: Dict[int, List[Dict[str, Any]]] = {}
    for r in rows:
        out.setdefault(r[key], []).append(r)
    return out


def _batched(conn, sql: str, ids: List[int], more: Tuple[Any, ...] = (), limit: int = 0) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for at in range(0, len(ids), 500):
        part = ids[at:at + 500]
        out += _rows(conn.execute(sql.format(ids=",".join("?" * len(part))) + (f" LIMIT {limit - len(out)}" if limit else ""), [*part, *more]))
        if limit and len(out) >= limit:
            break
    return out


def _sources(conn, ids: List[int]) -> Dict[int, List[Dict[str, Any]]]:
    return _grouped(_batched(conn, "SELECT directory_id, provider, query, source_kind, job_id, discovered_at, observed_at, labels FROM opendir_discovery_sources WHERE directory_id IN ({ids}) ORDER BY discovered_at", ids))


class Loaded(NamedTuple):
    view: Dict[str, Any]
    row: Dict[str, Any]
    files: List[Dict[str, Any]]


def _views(conn, rows: List[Dict[str, Any]]) -> List[Loaded]:
    """Short views for a list. Each local dataset is read once for all of them."""
    ids = [r["id"] for r in rows]
    sources = _sources(conn, ids)
    marks = {m["directory_id"]: m for m in _batched(conn, "SELECT directory_id, notes, created_at FROM opendir_watchlist WHERE enabled=1 AND directory_id IN ({ids})", ids)}
    found = _batched(conn, "SELECT * FROM opendir_files WHERE directory_id IN ({ids}) ORDER BY removed_at IS NOT NULL, name", ids, limit=FILE_LIMIT)
    files, cut, known = _grouped(found), len(found) >= FILE_LIMIT, intel.scan(rows, [f["name"] for f in found])
    return [Loaded(intel.view(r, sources.get(r["id"], []), files.get(r["id"], []), shared=od.is_shared_server(), known=known, incomplete=_incomplete(r) or cut, bookmark=marks.get(r["id"])), r, files.get(r["id"], [])) for r in rows]


REFERENCE_LIMIT = 25


def references_for_host(host: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """What OpenDir Hunt already saved about one address or name, for the owner of the records. It reads the local database and contacts nobody.

    Records that may not be shown count only as a number. File names and links stay in OpenDir Hunt."""
    wanted = str(host or "").strip().lower().rstrip(".")
    if not wanted:
        return {"items": [], "total": 0, "restricted": 0}
    rule, args = _own(user)
    where = f"(lower(d.host)=? OR lower(d.ip)=?) AND {rule}"
    with closing(od.db()) as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM opendir_directories d WHERE {where}", [wanted, wanted, *args]).fetchone()[0]
        views = [item.view for item in _views(conn, _rows(conn.execute(f"SELECT d.* FROM opendir_directories d WHERE {where} ORDER BY d.last_seen DESC, d.id DESC LIMIT ?", [wanted, wanted, *args, REFERENCE_LIMIT])))]
    shown = [view for view in views if not view["restricted"]]
    return {"total": total, "restricted": len(views) - len(shown), "items": [{
        "id": view["id"], "address": view["identity"]["defanged"], "host": view["identity"]["host"], "port": view["identity"]["port"], "relevance": view["relevance"]["value"], "relevance_label": view["relevance"]["label"], "statement": view["relevance"]["statement"],
        "verification": view["verification"]["label"], "checked_at": view["verification"]["checked_at"], "first_observed": view["history"]["first_observed"], "last_observed": view["history"]["last_observed"],
        "recorded_at": view["history"]["first_recorded"], "files": view["artifacts"]["files"], "providers": list(dict.fromkeys(row["label"] for row in view["provenance"]))} for view in shown]}


def _load(conn, user: Dict[str, Any]) -> Tuple[List[Loaded], bool]:
    """The newest directories of the analyst with their place in the workspace, and whether there are more."""
    rule, args = _own(user)
    rows = _rows(conn.execute(f"SELECT d.* FROM opendir_directories d WHERE {rule} ORDER BY d.last_seen DESC, d.id DESC LIMIT ?", [*args, SCAN_LIMIT + 1]))
    return _views(conn, rows[:SCAN_LIMIT]), len(rows) > SCAN_LIMIT


def _scope(view: Dict[str, Any]) -> str:
    """The one rule for numbers, lists, artifacts and hunts. A record that may not be shown has no place in any of them."""
    return "restricted" if view["restricted"] else view["relevance"]["value"]


def _count(names) -> Dict[str, int]:
    found = Counter(names)
    return {**{name: found.get(name, 0) for name in intel.SCOPES}, "restricted": found.get("restricted", 0)}


def _incomplete(row: Dict[str, Any]) -> bool:
    return row["status"] == od.STATUS_VERIFIED and row.get("error") == od.INCOMPLETE


class JobCreate(BaseModel):
    mode: str = Field(..., pattern="^(global|targeted|keyword)$")
    query: str = Field("", max_length=2000)
    providers: List[str] = Field(default_factory=list, max_length=10)
    confirm_contact: bool = False
    max_depth: Optional[int] = Field(None, ge=0, le=6)
    max_files_per_dir: Optional[int] = Field(None, ge=1, le=5000)
    max_dirs: Optional[int] = Field(None, ge=1, le=500)
    country: Optional[str] = Field(None, max_length=2)
    keys: Dict[str, str] = Field(default_factory=dict, max_length=10, repr=False)  # never saved with the hunt


class KeyBody(BaseModel):
    keys: Dict[str, str] = Field(default_factory=dict, max_length=10, repr=False)


class OverrideBody(BaseModel):
    override: Optional[str] = Field(None, pattern="^(confirmed_interest|false_positive)$")
    note: str = Field("", max_length=500)


class WatchBody(BaseModel):
    interval_minutes: int = Field(1440, ge=60, le=10080)  # for older clients, without effect
    enabled: bool = True
    notes: str = Field("", max_length=2000)


class CaseItem(BaseModel):
    kind: str = Field(..., pattern="^(directory|artifact|reference)$")
    id: str = Field("", max_length=64)


class CaseBody(BaseModel):
    case_id: Optional[int] = None
    name: str = Field("", max_length=200)
    description: str = Field("", max_length=5000)
    note: str = Field("", max_length=5000)
    items: List[CaseItem] = Field(min_length=1, max_length=50)


SCOPE = "^(threat|association|review|excluded|all)$"


def _may_check(user: Dict[str, Any]) -> bool:
    """A direct check shows the address of the server to a stranger, so on a Team Server an administrator decides about it."""
    return not od.is_shared_server() or user.get("role") == "admin"


@router.get("/status")
def status(user: Dict[str, Any] = Depends(get_current_user)):
    return _status(user, {})


@router.post("/status")
def status_with_keys(body: KeyBody, user: Dict[str, Any] = Depends(get_current_user)):
    """The same for keys that are only in this browser. They are compared, not saved, and no provider is asked."""
    return _status(user, body.keys)


def _status(user: Dict[str, Any], given: Dict[str, str]) -> Dict[str, Any]:
    return {"providers": od.provider_status(**_keys(user, given)), "contract": intel.CONTRACT, "monitoring": "off", "automatic_checks": False,
            "direct_checks": _may_check(user), "scopes": {k: {"label": v[0], "statement": v[1]} for k, v in intel.SCOPES.items()}, "roles": intel.ROLES, "evidence_classes": intel.EVIDENCE_CLASSES, "artifact_categories": {k: v[0] for k, v in intel.CATEGORIES.items()}}


@router.get("/overview")
def overview(user: Dict[str, Any] = Depends(get_current_user)):
    """Numbers of the workspace. They count threat-related records, and name the size of the other groups apart."""
    rule, args = _own_jobs(user)
    conn = od.db()
    try:
        loaded, limited = _load(conn, user)
        jobs = {r["status"]: r["n"] for r in conn.execute(f"SELECT status, COUNT(*) n FROM opendir_hunting_jobs WHERE {rule} GROUP BY status", args)}
    finally:
        conn.close()
    return {**_summary(loaded), "jobs": jobs, "scan_limited": limited, "scan_limit": SCAN_LIMIT}


def _summary(loaded: List[Loaded]) -> Dict[str, Any]:
    views = [entry.view for entry in loaded]
    shown = [v for v in views if _scope(v) == "threat"]
    return {"scopes": _count(_scope(v) for v in views), "roles": dict(Counter(v["role"]["value"] for v in shown)), "confirmed": sum(v["verification"]["status"] == "confirmed" for v in shown),
            "artifacts": sum(v["artifacts"]["files"] for v in shown), "artifact_states": dict(Counter(v["artifacts"]["state"] for v in shown)), "reviewed": sum(bool(v["review"]["value"]) for v in shown),
            "bookmarks": sum(bool(v.get("bookmark")) for v in views), "last_recorded": max((str(e.row["last_seen"] or "") for e in loaded if not e.view["restricted"]), default="") or None}


@router.get("/directories")
def list_directories(
    scope: str = Query("threat", pattern=SCOPE),
    status: Optional[str] = Query(None, pattern="^(discovered|verified|rejected|inaccessible|error)$"),
    role: Optional[str] = Query(None, pattern="^[a-z_]{1,40}$"),
    review: Optional[str] = Query(None, pattern="^(confirmed_interest|false_positive|none)$"),
    host: Optional[str] = Query(None, max_length=255),
    limit: int = Query(25, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Threat-related directories. The other groups are only returned when a request names them."""
    conn = od.db()
    try:
        loaded, limited = _load(conn, user)
    finally:
        conn.close()
    keep = [e.view for e in loaded if (scope == "all" or _scope(e.view) == scope) and (not status or e.row["status"] == status) and (not review or (e.row["override"] or "none") == review) and (not host or host.lower() in e.row["host"])
            and (not role or not e.view["restricted"] and role in {e.view["role"]["value"], *(o["value"] for o in e.view["role"]["other"])})]
    return {"scope": scope, "total": len(keep), "items": keep[offset:offset + limit], "summary": _summary(loaded), "scan_limited": limited, "scan_limit": SCAN_LIMIT}


def _detail(conn, dir_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    row = _directory(conn, dir_id, user)
    sources = _sources(conn, [dir_id]).get(dir_id, [])
    files = _rows(conn.execute("SELECT * FROM opendir_files WHERE directory_id=? ORDER BY removed_at IS NOT NULL, name LIMIT 5001", (dir_id,)))
    snaps = _rows(conn.execute("SELECT id, taken_at, status, file_count, subdir_count FROM opendir_directory_snapshots WHERE directory_id=? ORDER BY id DESC LIMIT 100", (dir_id,)))
    changes = _rows(conn.execute("SELECT * FROM opendir_change_events WHERE directory_id=? ORDER BY id DESC LIMIT 200", (dir_id,)))
    mark = conn.execute("SELECT notes, created_at FROM opendir_watchlist WHERE directory_id=? AND enabled=1", (dir_id,)).fetchone()
    view = intel.view(row, sources, files[:5000], shared=od.is_shared_server(), detail=True, snapshots=snaps, changes=changes, incomplete=_incomplete(row) or len(files) > 5000, bookmark=dict(mark) if mark else None)
    return {**view, "editable": not od.is_shared_server() or row["owner_id"] == _user_id(user)}


@router.get("/directories/{dir_id}")
def get_directory(dir_id: int, user: Dict[str, Any] = Depends(get_current_user)):
    conn = od.db()
    try:
        return {"directory": _detail(conn, dir_id, user)}
    finally:
        conn.close()


_SORTS = {"recorded": (lambda f: str(f["last_recorded"] or ""), True), "name": (lambda f: f["name"].lower(), False), "size": (lambda f: f["size"] if f["size"] is not None else -1, True), "listed": (lambda f: str(f["listed_modified"] or ""), True)}


@router.get("/files")
def list_files(
    scope: str = Query("threat", pattern=SCOPE),
    name: Optional[str] = Query(None, max_length=200),
    extension: Optional[str] = Query(None, max_length=16),
    category: Optional[str] = Query(None, pattern="^[a-z_]{1,40}$"),
    source: Optional[str] = Query(None, pattern="^[a-z_]{1,40}$"),
    verification: Optional[str] = Query(None, pattern="^(listed|no_longer_listed|unknown)$"),
    since: Optional[str] = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    until: Optional[str] = Query(None, pattern=r"^\d{4}-\d{2}-\d{2}$"),
    directory: Optional[int] = Query(None, ge=1),
    sort: str = Query("recorded", pattern="^(recorded|name|size|listed)$"),
    limit: int = Query(25, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    user: Dict[str, Any] = Depends(get_current_user),
):
    """Metadata of listed files. `availability` tells an empty listing from one that nobody read, so that no list looks complete when it is not."""
    conn = od.db()
    try:
        if directory:
            _open_directory(conn, directory, user)
        loaded, limited = _load(conn, user)
    finally:
        conn.close()
    chosen = [e for e in loaded if not e.view["restricted"] and (scope == "all" or _scope(e.view) == scope) and (not directory or e.view["id"] == directory)]
    ext, items, facets = "." + extension.lower().lstrip(".") if extension else "", [], {"categories": Counter(), "sources": Counter()}
    for e in chosen:
        about = {"id": e.view["id"], "defanged": e.view["identity"]["defanged"], "scope": _scope(e.view), "scope_label": e.view["relevance"]["label"], "status": e.view["verification"]["label"], "artifact_state": e.view["artifacts"]["state"]}
        origins = [{"source": "direct", "label": "Direct check by MANTIS", "about": "listed the file"}, *({"source": p["provider"], "label": p["label"], "about": "reported the directory"} for p in {p["provider"]: p for p in e.view["provenance"] if p["provider"] not in intel.DIRECT}.values())]
        for item in intel.artifacts(e.row, e.files):
            facets["categories"][item["category"]] += 1
            facets["sources"].update(o["source"] for o in origins)
            day = str(item["last_recorded"] or "")[:10]
            if ((not name or name.lower() in item["name"].lower()) and (not ext or item["extension"] == ext) and (not category or item["category"] == category) and (not verification or item["verification"] == verification)
                    and (not source or any(o["source"] == source for o in origins)) and (not since or day >= since) and (not until or day and day <= until)):
                items.append({**item, "directory": about, "sources": origins})
    key, down = _SORTS[sort]
    items.sort(key=lambda f: f["name"].lower())
    items.sort(key=key, reverse=down)
    states = Counter(e.view["artifacts"]["state"] for e in chosen)
    return {"scope": scope, "total": len(items), "items": items[offset:offset + limit], "facets": {k: dict(v) for k, v in facets.items()}, "scan_limited": limited,
            "availability": {"directories": len(chosen), **{state: states.get(state, 0) for state in intel.ARTIFACT_STATES}, "note": "Search indexes report addresses and no file lists. Files are known only after a direct check."}}


@router.post("/directories/{dir_id}/override")
def set_override(dir_id: int, body: OverrideBody, user: Dict[str, Any] = Depends(get_current_user)):
    conn = od.db()
    try:
        _to_change(conn, dir_id, user)
        conn.execute("UPDATE opendir_directories SET override=?, override_note=?, reviewed_at=? WHERE id=?", (body.override, body.note.strip() or None, od.utcnow(), dir_id))
        conn.commit()
        return _detail(conn, dir_id, user)
    finally:
        conn.close()


@router.get("/directories/{dir_id}/snapshots")
def snapshots(dir_id: int, limit: int = Query(20, ge=1, le=100), user: Dict[str, Any] = Depends(get_current_user)):
    conn = od.db()
    try:
        _open_directory(conn, dir_id, user)
        return {"items": _rows(conn.execute(
            "SELECT id, job_id, taken_at, status, file_count, subdir_count FROM opendir_directory_snapshots WHERE directory_id=? ORDER BY id DESC LIMIT ?", (dir_id, limit)))}
    finally:
        conn.close()


@router.get("/directories/{dir_id}/compare")
def compare(dir_id: int, before: int = Query(..., ge=1), after: int = Query(..., ge=1), user: Dict[str, Any] = Depends(get_current_user)):
    """Two saved listings of one directory. Nothing is requested again."""
    if before == after:
        raise HTTPException(400, "Select two different snapshots.")
    conn = od.db()
    try:
        _open_directory(conn, dir_id, user)
        found = {r["id"]: r for r in _rows(conn.execute("SELECT * FROM opendir_directory_snapshots WHERE directory_id=? AND id IN (?,?)", (dir_id, before, after)))}
    finally:
        conn.close()
    if len(found) != 2:
        raise HTTPException(404, "snapshot not found")
    return intel.compare_snapshots(found[before], found[after])


@router.post("/directories/{dir_id}/case")
def add_to_case(dir_id: int, body: CaseBody, user: Dict[str, Any] = Depends(get_current_user)):
    import ti_cases
    conn = od.db()
    try:
        record = _detail(conn, dir_id, user)
    finally:
        conn.close()
    try:
        evidence = intel.case_evidence(record, [item.model_dump() for item in body.items], od.is_shared_server())
        return ti_cases.add_to_case({"case_id": body.case_id, "name": body.name, "description": body.description}, user["username"], body.note, evidence=evidence)
    except intel.NotAllowed as exc:
        raise HTTPException(409, str(exc))
    except KeyError as exc:
        raise HTTPException(404, str(exc).strip("'"))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


@router.post("/jobs", status_code=202)
def create_job(body: JobCreate, user: Dict[str, Any] = Depends(get_current_user)):
    if body.mode == "targeted" and not _may_check(user):
        raise HTTPException(403, "On a Team Server, only administrators can start a direct check, because the other server sees the address of this MANTIS.")
    options = body.model_dump(include={"confirm_contact", "max_depth", "max_files_per_dir", "max_dirs", "country"}, exclude_none=True)
    try:
        return od.create_job(body.mode, body.query, body.providers, options, _user_id(user), api_keys=_keys(user, body.keys)["user_keys"])
    except od.UnsafeTarget as exc:
        raise HTTPException(400, f"Target rejected: {exc}")
    except od.TooManyJobs as exc:
        raise HTTPException(429, str(exc))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


def _job(conn, job_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    rule, args = _own_jobs(user)
    row = conn.execute(f"SELECT * FROM opendir_hunting_jobs WHERE id=? AND {rule}", [job_id, *args]).fetchone()
    if not row:
        raise HTTPException(404, "job not found")
    return dict(row)


def _found_by(conn, jobs: List[Dict[str, Any]]) -> Dict[str, List[int]]:
    """Saved directories of each hunt. Hunts of older versions have no list, so the origin of a directory names its hunt."""
    out = {j["id"]: json.loads(j["result_ids"]) for j in jobs if j["result_ids"] is not None}
    old = [j["id"] for j in jobs if j["result_ids"] is None]
    for row in _batched(conn, "SELECT DISTINCT job_id, directory_id FROM opendir_discovery_sources WHERE job_id IN ({ids})", old):
        out.setdefault(row["job_id"], []).append(row["directory_id"])
    return out


@router.get("/jobs")
def list_jobs(scope: str = Query("all", pattern="^(all|threat)$"), limit: int = Query(25, ge=1, le=500), offset: int = Query(0, ge=0), user: Dict[str, Any] = Depends(get_current_user)):
    """Hunts, each with the number of saved directories in every group. `threat` leaves only hunts with threat-related records."""
    rule, args = _own_jobs(user)
    conn = od.db()
    try:
        rows = _rows(conn.execute(f"SELECT * FROM opendir_hunting_jobs WHERE {rule} ORDER BY created_at DESC, rowid DESC LIMIT ?", [*args, SCAN_LIMIT]))
        found = _found_by(conn, rows)
        scopes = {e.view["id"]: _scope(e.view) for e in _load(conn, user)[0]}
    finally:
        conn.close()
    items = []
    for r in rows:
        groups = _count(scopes[i] for i in found.get(r["id"], []) if i in scopes)
        if scope == "all" or groups["threat"]:
            items.append({**{k: r[k] for k in ("id", "mode", "query", "status", "stage", "created_at", "started_at", "completed_at", "error")}, "providers": json.loads(r["providers"]), "counters": json.loads(r["counters"] or "{}"),
                          "scopes": groups, "saved": sum(groups.values()), "results_available": bool(od.job_results(r["id"]))})
    return {"scope": scope, "total": len(items), "items": items[offset:offset + limit]}


@router.get("/jobs/{job_id}")
def get_job(job_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    conn = od.db()
    try:
        job = _job(conn, job_id, user)
        events = _rows(conn.execute(
            "SELECT ts, level, stage, message FROM opendir_job_events WHERE job_id=? ORDER BY id DESC LIMIT 200", (job_id,)))
    finally:
        conn.close()
    for field in ("providers", "options", "counters"):
        job[field] = json.loads(job[field] or "{}")
    coverage = json.loads(job.pop("coverage") or "[]")
    for field in ("dedupe_key", "created_by", "result_ids"):
        job.pop(field)
    return {**job, "events": list(reversed(events)), "coverage": coverage, "results_available": bool(od.job_results(job_id))}


@router.get("/jobs/{job_id}/results")
def job_results(job_id: str, scope: str = Query("threat", pattern=SCOPE), limit: int = Query(25, ge=1, le=500), offset: int = Query(0, ge=0), user: Dict[str, Any] = Depends(get_current_user)):
    """What a hunt found. For an hour that is the answer of the providers, also when it may not be saved. Later it is what MANTIS saved. Neither sends a request."""
    conn = od.db()
    try:
        job = _job(conn, job_id, user)
        kept = od.job_results(job_id)
        if kept:
            own, args = _own(user)
            saved = {r["url"]: r for r in _batched(conn, "SELECT id, url, override, override_note FROM opendir_directories d WHERE url IN ({ids}) AND " + own + " ORDER BY id DESC", [e["url"] for e in kept["records"]], tuple(args))}
        else:
            ids = _found_by(conn, [job]).get(job_id, [])
            own, args = _own(user)
            views = [e.view for e in _views(conn, _batched(conn, "SELECT d.* FROM opendir_directories d WHERE d.id IN ({ids}) AND " + own, ids, tuple(args)))]
    finally:
        conn.close()
    if kept:
        rows = []
        for entry in kept["records"]:
            first = lambda field: next((r[field] for r in entry["reports"] if r[field]), None)
            info, known = od.normalize_url(entry["url"]), saved.get(entry["url"], {})
            rows.append(({**{k: info[k] for k in ("url", "host", "port", "scheme", "path")}, **{k: first(k) for k in ("ip", "title", "country", "server")}, "id": known.get("id"), "status": od.STATUS_DISCOVERED,
                          "override": known.get("override"), "override_note": known.get("override_note")},
                         [{"provider": r["provider"], "query": r["query"], "source_kind": "search_index", "job_id": job_id, "observed_at": r["observed_at"], "labels": r["labels"]} for r in entry["reports"]]))
        known = intel.scan([row for row, _ in rows])
        views = [intel.view(row, sources, [], shared=od.is_shared_server(), known=known, transient=True) for row, sources in rows]
    reported = json.loads(job["counters"] or "{}").get("reported")
    missing = max(0, reported - len(views)) if isinstance(reported, int) else 0
    chosen = [v for v in views if scope == "all" or _scope(v) == scope]
    return {"state": "available" if kept else "restored", "scope": scope, "total": len(chosen), "items": chosen[offset:offset + limit], "scopes": _count(_scope(v) for v in views), "coverage": json.loads(job["coverage"] or "[]"), "not_saved": missing,
            "note": "Reported by search indexes. MANTIS did not contact any of these hosts." if kept else "These are the saved records in their current state. No provider was asked again."
                    + (f" {missing} reported address(es) were not saved, because the terms of their source do not clearly allow it or the hunt ended early." if missing else "")}


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    conn = od.db()
    try:
        _job(conn, job_id, user)
    finally:
        conn.close()
    try:
        return od.request_cancel(job_id)
    except LookupError:
        raise HTTPException(404, "job not found")


@router.get("/watchlist")
def list_watch(user: Dict[str, Any] = Depends(get_current_user)):
    """Bookmarked directories in every group, because the analyst chose them. Nothing checks them on a timer."""
    rule, args = _own(user)
    conn = od.db()
    try:
        rows = _rows(conn.execute(f"SELECT d.* FROM opendir_watchlist w JOIN opendir_directories d ON d.id=w.directory_id WHERE w.enabled=1 AND {rule} ORDER BY w.created_at DESC, w.id DESC LIMIT ?", [*args, SCAN_LIMIT]))
        items = [e.view for e in _views(conn, rows)]
    finally:
        conn.close()
    return {"total": len(items), "items": items, "monitoring": "off"}


@router.post("/directories/{dir_id}/watch")
def add_watch(dir_id: int, body: WatchBody, user: Dict[str, Any] = Depends(get_current_user)):
    """Saves a bookmark. The interval is kept for older clients and has no effect."""
    conn = od.db()
    try:
        _to_change(conn, dir_id, user)
        conn.execute(
            """INSERT INTO opendir_watchlist(directory_id, enabled, interval_minutes, next_scan_at, notes, created_by, created_at)
               VALUES (?,?,?,NULL,?,?,?)
               ON CONFLICT(directory_id) DO UPDATE SET enabled=excluded.enabled, interval_minutes=excluded.interval_minutes,
               notes=excluded.notes""",
            (dir_id, int(body.enabled), body.interval_minutes, body.notes.strip(), _user_id(user), od.utcnow()))
        conn.commit()
        return {"directory_id": dir_id, "enabled": body.enabled, "monitoring": "off"}
    finally:
        conn.close()


@router.delete("/directories/{dir_id}/watch")
def remove_watch(dir_id: int, user: Dict[str, Any] = Depends(get_current_user)):
    conn = od.db()
    try:
        _to_change(conn, dir_id, user)
        conn.execute("DELETE FROM opendir_watchlist WHERE directory_id=?", (dir_id,))
        conn.commit()
        return {"directory_id": dir_id, "removed": True}
    finally:
        conn.close()
