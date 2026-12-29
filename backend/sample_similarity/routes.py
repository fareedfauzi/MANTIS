"""HTTP routes for sample similarity. Mounted under /api/similarity."""
from __future__ import annotations

import os
import tempfile
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from pydantic import BaseModel

import auth_service
import deployment_config
from sample_similarity import service, vt

router = APIRouter(prefix="/api/similarity")

MAX_UPLOAD_BYTES = 256 * 1024 * 1024
MAX_FILES = 50


def _current_similarity_user(request: Request) -> Dict[str, Any]:
    """Authenticate caller in Team Server mode; allow local workstation user."""
    if not deployment_config.is_server_mode():
        return {"id": "", "username": "local", "role": "admin", "mode": "workstation"}
    token = (request.cookies.get("mantis_session") or "").strip()
    if not token:
        auth = request.headers.get("authorization") or ""
        if auth.lower().startswith("bearer "):
            token = auth[7:].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required.")
    user = auth_service.verify_session_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session.")
    return user


class FamilyIn(BaseModel):
    name: str
    description: Optional[str] = ""
    visibility: Optional[str] = "private"


class FamilyPatch(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None


def _call(fn, *args, **kwargs):
    try:
        return fn(*args, **kwargs)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


async def _stage(files: List[UploadFile], tmpdir: str) -> list:
    """Write uploads to temp files. Caller deletes them once analysed."""
    staged = []
    total = 0
    for idx, f in enumerate((files or [])[:MAX_FILES]):
        name = os.path.basename(f.filename or "") or f"sample-{idx + 1}.bin"
        path = os.path.join(tmpdir, f"{idx + 1:04d}.bin")
        size = 0
        with open(path, "wb") as out:
            while True:
                chunk = await f.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                total += len(chunk)
                if size > MAX_UPLOAD_BYTES or total > MAX_UPLOAD_BYTES * MAX_FILES:
                    raise HTTPException(status_code=413, detail=f"{name} exceeds the upload limit")
                out.write(chunk)
        if size == 0:
            os.remove(path)
            continue
        staged.append((name, path))
    return staged


@router.get("/dashboard")
def dashboard(user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.dashboard, actor=user)


@router.get("/families")
def list_families(user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.list_families, actor=user)


@router.post("/families")
def create_family(body: FamilyIn, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.create_family, body.name, body.description or "", actor=user, visibility=body.visibility or "private")


@router.get("/families/{family_id}")
def get_family(family_id: int, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.get_family, family_id, actor=user)


@router.put("/families/{family_id}")
def update_family(family_id: int, body: FamilyPatch, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.update_family, family_id, body.name, body.description, actor=user)


@router.delete("/families/{family_id}")
def delete_family(family_id: int, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.delete_family, family_id, actor=user)


@router.delete("/families/{family_id}/samples/{sample_id}")
def delete_sample(family_id: int, sample_id: int, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.delete_sample, family_id, sample_id, actor=user)


@router.post("/families/{family_id}/samples")
async def add_samples(
    family_id: int,
    files: List[UploadFile] = File(...),
    use_vt: bool = Form(False),
    user: Dict[str, Any] = Depends(_current_similarity_user),
):
    tmpdir = tempfile.mkdtemp(prefix="mantis-sim-")
    try:
        staged = await _stage(files, tmpdir)
    except Exception:
        _rm_tree(tmpdir)
        raise
    if not staged:
        _rm_tree(tmpdir)
        raise HTTPException(status_code=400, detail="No non-empty files were uploaded")
    try:
        return _call(service.start_ingest, family_id, staged, use_vt, actor=user)
    except Exception:
        _rm_tree(tmpdir)
        raise


@router.post("/compare")
async def compare(
    file: UploadFile = File(...),
    use_vt: bool = Form(False),
    user: Dict[str, Any] = Depends(_current_similarity_user),
):
    tmpdir = tempfile.mkdtemp(prefix="mantis-sim-")
    try:
        staged = await _stage([file], tmpdir)
    except Exception:
        _rm_tree(tmpdir)
        raise
    if not staged:
        _rm_tree(tmpdir)
        raise HTTPException(status_code=400, detail="The uploaded file is empty")
    name, path = staged[0]
    try:
        return _call(service.start_compare, name, path, use_vt, actor=user)
    except Exception:
        _rm_tree(tmpdir)
        raise


@router.get("/vt/status")
def vt_status(user: Dict[str, Any] = Depends(_current_similarity_user)):
    """Whether a VirusTotal key is configured for the caller. The key itself is never returned."""
    uid = str(user.get("id") or user.get("username") or "") if deployment_config.is_server_mode() else None
    return {
        "configured": vt.key_configured(user_id=uid),
        "min_interval_seconds": vt.MIN_INTERVAL,
        "cache_days": vt.CACHE_TTL.days,
    }


@router.get("/jobs/{job_id}")
def job(job_id: str, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.get_job, job_id, actor=user)


@router.get("/comparisons")
def comparisons(limit: int = 50, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.list_comparisons, limit, actor=user)


@router.get("/comparisons/{comparison_id}")
def comparison(comparison_id: int, user: Dict[str, Any] = Depends(_current_similarity_user)):
    return _call(service.get_comparison, comparison_id, actor=user)


def _rm_tree(path: str) -> None:
    import shutil

    shutil.rmtree(path, ignore_errors=True)
