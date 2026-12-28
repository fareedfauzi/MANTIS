"""REST API for Evidence Collection in OpenDir Hunt: /api/opendir/evidence/*

Every route checks the owner here. On a Team Server an analyst sees only own collections, and only an administrator approves folders.
"""
from __future__ import annotations

import json
from contextlib import closing
from typing import Any, Dict, Iterator, List, Optional
from urllib.parse import quote

import anyio.from_thread
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field
from starlette.requests import ClientDisconnect

import evidence_collections as ec
import ti_cases
import opendir_hunt as od
import opendir_routes
from ai_provider_normalizers import may_export
from opendir_routes import _access, _user_id, get_current_user

router = APIRouter(prefix="/api/opendir/evidence", tags=["opendir"])


def _answer(work, *args, **more):
    try:
        return work(*args, **more)
    except ec.Refused as exc:
        raise HTTPException(409, str(exc))
    except ti_cases.AccessDeniedError as exc:
        raise HTTPException(403, str(exc))
    except (ec.NotFound, KeyError) as exc:
        raise HTTPException(404, str(exc).strip("'"))
    except ValueError as exc:
        raise HTTPException(400, str(exc))


def _mine(user: Dict[str, Any]):
    return _access(user, "owner_id")


def _may_approve(user: Dict[str, Any]) -> bool:
    """A folder of a Team Server belongs to all, so an administrator decides about it."""
    return not od.is_shared_server() or user.get("role") == "admin"


class SourceBody(BaseModel):
    name: str = Field("", max_length=120)
    path: str = Field(..., min_length=1, max_length=2048)
    kind: str = Field("local", pattern="^(local|share|repository)$")
    team: bool = False
    restricted: bool = False
    note: str = Field("", max_length=1000)
    approve: bool = False


class UploadEntry(BaseModel):
    path: str = Field(..., max_length=8192)
    size: int = Field(..., ge=0, le=2 ** 50)
    modified: str = Field("", max_length=40)


class Scope(BaseModel):
    folder: str = Field("", max_length=8192)
    paths: List[str] = Field(default_factory=list, max_length=10_000)
    files: List[UploadEntry] = Field(default_factory=list, max_length=50_000)
    directory_id: Optional[int] = None


class Settings(BaseModel):
    max_total: Optional[int] = None
    max_file: Optional[int] = None
    max_files: Optional[int] = None
    skip_duplicates: bool = True
    keep_structure: bool = True
    sha256: bool = True
    triage: bool = False


class CollectionBody(BaseModel):
    name: str = Field("", max_length=200)
    source_id: str = Field(..., max_length=40)
    mode: str = Field(..., pattern="^(selected|folder|metadata|automatic)$")
    scope: Scope = Field(default_factory=Scope)
    settings: Settings = Field(default_factory=Settings)
    case_id: Optional[int] = None
    approve: bool = False


class CaseBody(BaseModel):
    case_id: Optional[int] = None
    name: str = Field("", max_length=200)
    description: str = Field("", max_length=5000)
    note: str = Field("", max_length=5000)
    file_ids: Optional[List[int]] = Field(None, min_length=1, max_length=200)


class FileBody(BaseModel):
    classification: str = Field(..., pattern="^(unknown|evidence|malware)$")


@router.get("/sources")
def sources(user: Dict[str, Any] = Depends(get_current_user)):
    shared, admin = od.is_shared_server(), user.get("role") == "admin"
    return {"items": ec.list_sources(_user_id(user), admin=admin, shared=shared), "may_approve": _may_approve(user), "shared": shared,
            "modes": ec.MODES, "kinds": ec.KINDS, "defaults": ec.DEFAULTS, "maximum": ec.MAXIMUM, "quota": ec.QUOTA}


@router.post("/sources", status_code=201)
def approve_source(body: SourceBody, user: Dict[str, Any] = Depends(get_current_user)):
    if not _may_approve(user):
        raise HTTPException(403, "On a Team Server, only administrators can approve folders. You can upload files instead.")
    if not body.approve:
        raise HTTPException(400, "Confirm that you may collect evidence from this folder.")
    return _answer(ec.add_source, _user_id(user), user.get("username") or "analyst", **body.model_dump(exclude={"approve", "team"}), team=body.team and od.is_shared_server())


@router.delete("/sources/{source_id}")
def revoke_source(source_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    _answer(ec.revoke_source, source_id, _user_id(user), admin=user.get("role") == "admin", shared=od.is_shared_server())
    return {"revoked": source_id}


@router.get("/sources/{source_id}/entries")
def entries(source_id: str, path: str = "", user: Dict[str, Any] = Depends(get_current_user)):
    return _answer(ec.browse, source_id, _user_id(user), path)


def _listing(dir_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """The saved names of a directory. It is restricted when the terms of a provider do not clearly allow to pass it on."""
    with closing(od.db()) as conn:
        opendir_routes._open_directory(conn, dir_id, user)
        record = opendir_routes._detail(conn, dir_id, user)
    providers = {p["provider"] for p in record["provenance"]} - {"user", "direct"}
    closed = record["verification"]["status"] == "reported" and any(not may_export(p) for p in providers)
    return {"id": dir_id, "name": f"Listing of {record['identity']['defanged']}"[:120], "restricted": closed, "note": "The terms of a provider limit who may see this listing." if closed else "",
            "files": [{"name": f["name"], "size": f["size"], "modified": f["listed_modified"], "type": f["category_label"], "reported_hash": f"{f['reported_hash']['type']} {f['reported_hash']['value']}" if f["reported_hash"] else ""} for f in record["artifacts"]["items"]]}


@router.get("/collections")
def collections(user: Dict[str, Any] = Depends(get_current_user)):
    return {"items": ec.history(_mine(user), actor=user.get("username", ""), is_admin=_may_approve(user))}


@router.post("/collections", status_code=202)
def start(body: CollectionBody, user: Dict[str, Any] = Depends(get_current_user)):
    if not body.approve:
        raise HTTPException(400, "Confirm the source and the scope of this collection.")
    if body.case_id is not None:
        _answer(ti_cases.require_case_access, body.case_id, user.get("username", ""), _may_approve(user))
    listing = None
    if body.source_id == ec.LISTING:
        listing = _listing(body.scope.directory_id or 0, user)
    return _answer(ec.create, _user_id(user), user.get("username") or "analyst", name=body.name, source_id=body.source_id, mode=body.mode, scope=body.scope.model_dump(),
                   settings=body.settings.model_dump(), case_id=body.case_id, listing=listing)


@router.get("/collections/{collection_id}")
def collection(collection_id: str, files: bool = True, user: Dict[str, Any] = Depends(get_current_user)):
    return _answer(ec.detail, collection_id, _mine(user), files, actor=user.get("username", ""), is_admin=_may_approve(user))


@router.get("/files/search")
def search_files(
    q: str = "",
    file_type: str = "",
    classification: str = "",
    min_bytes: Optional[int] = None,
    max_bytes: Optional[int] = None,
    date_from: str = "",
    date_to: str = "",
    limit: int = 50,
    offset: int = 0,
    user: Dict[str, Any] = Depends(get_current_user),
):
    return _answer(
        ec.search_files,
        _mine(user),
        q=q[:200],
        file_type=file_type[:60],
        classification=classification[:30],
        min_bytes=min_bytes,
        max_bytes=max_bytes,
        date_from=date_from[:30],
        date_to=date_to[:30],
        limit=limit,
        offset=offset,
    )


@router.post("/collections/{collection_id}/verify")
async def verify_integrity(collection_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    return await run_in_threadpool(_answer, ec.verify_collection_integrity, collection_id, _mine(user))


@router.put("/collections/{collection_id}/files/{file_id}")
async def upload(collection_id: str, file_id: int, request: Request, user: Dict[str, Any] = Depends(get_current_user)):
    """The bytes of one planned file. They are checked against the limits while they arrive."""
    stream = request.stream().__aiter__()

    async def following() -> Optional[bytes]:
        return await anext(stream, None)

    def chunks() -> Iterator[bytes]:
        while (data := anyio.from_thread.run(following)) is not None:
            if data:
                yield data

    try:
        return await run_in_threadpool(_answer, ec.receive, collection_id, file_id, _mine(user), chunks())
    except ClientDisconnect:  # the file stays pending
        return Response(status_code=499)


@router.post("/collections/{collection_id}/{action}")
def control(collection_id: str, action: str, user: Dict[str, Any] = Depends(get_current_user)):
    if action not in ("pause", "resume", "cancel", "finish"):
        raise HTTPException(404, "Unknown action.")
    return _answer(ec.control, collection_id, _mine(user), action)


@router.put("/collections/{collection_id}/case")
def add_to_case(collection_id: str, body: CaseBody, user: Dict[str, Any] = Depends(get_current_user)):
    return _answer(ec.add_to_case, collection_id, _mine(user), user.get("username") or "analyst", {"case_id": body.case_id, "name": body.name, "description": body.description}, body.note, body.file_ids, is_admin=_may_approve(user))


@router.get("/collections/{collection_id}/manifest")
def manifest(collection_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    data = _answer(ec.manifest, collection_id, _mine(user), actor=user.get("username", ""), is_admin=_may_approve(user))
    return Response(json.dumps(data, ensure_ascii=False, indent=2), media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{collection_id}-manifest.json"', "X-Content-Type-Options": "nosniff"})


@router.delete("/collections/{collection_id}")
def delete(collection_id: str, user: Dict[str, Any] = Depends(get_current_user)):
    return _answer(ec.delete, collection_id, _mine(user), actor=user.get("username", ""), is_admin=_may_approve(user))


@router.patch("/files/{file_id}")
def classify(file_id: int, body: FileBody, user: Dict[str, Any] = Depends(get_current_user)):
    return _answer(ec.classify, file_id, _mine(user), body.classification)


@router.get("/files/{file_id}/triage")
def triage(file_id: int, user: Dict[str, Any] = Depends(get_current_user)):
    """Static facts. The file is parsed on this computer and never run."""
    return _answer(ec.triage, file_id, _mine(user))


@router.get("/files/{file_id}/download")
def download(file_id: int, user: Dict[str, Any] = Depends(get_current_user)):
    """Only as an encrypted ZIP (password: infected). The content itself is never served."""
    data, name = _answer(ec.protected_zip, file_id, _mine(user))
    plain = name.encode("ascii", "replace").decode().replace("?", "_")
    return Response(data, media_type="application/zip", headers={"Content-Disposition": f"attachment; filename=\"{plain}\"; filename*=UTF-8''{quote(name)}", "X-Content-Type-Options": "nosniff", "X-Archive-Password": "infected"})


@router.post("/files/{file_id}/repository")
def to_repository(file_id: int, user: Dict[str, Any] = Depends(get_current_user)):
    return _answer(ec.to_repository, file_id, _mine(user), user.get("username") or "analyst")
