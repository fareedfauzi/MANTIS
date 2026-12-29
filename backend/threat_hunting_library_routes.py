from typing import Any, Dict, Optional

from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Request
from pydantic import BaseModel, Field

import threat_hunting_library as library
import native_query_converter as engine

router = APIRouter(prefix="/api/hunting-library", tags=["hunting-library"])


def _current_user(
    request: Request,
    authorization: Optional[str] = Header(None),
    mantis_session: Optional[str] = Cookie(None),
) -> Dict[str, Any]:
    """Delegates to main.get_current_user (resolved at request time to avoid a circular import)."""
    import main as _main
    return _main.get_current_user(request, authorization, mantis_session)


def _admin(user: Dict[str, Any] = Depends(_current_user)) -> Dict[str, Any]:
    """Everyone uses the same repositories, so only an administrator changes them."""
    import main as _main
    return _main.require_admin_user(user)


class RepoRequest(BaseModel):
    repo: str = Field(max_length=240)


class ConvertRequest(BaseModel):
    query: str = Field(min_length=1, max_length=100000)
    source: str
    target: str


def _call(fn, *args):
    try:
        return fn(*args)
    except library.LibraryError as exc:
        raise HTTPException(400, str(exc)) from None


@router.get("/repos")
def repos():
    return library.repos()


@router.post("/repos", dependencies=[Depends(_admin)])
def add_repo(req: RepoRequest):
    return {"repo": _call(library.add_repo, req.repo)}


@router.delete("/repos/{owner}/{name}", dependencies=[Depends(_admin)])
def remove_repo(owner: str, name: str):
    _call(library.remove_repo, owner + "/" + name)
    return {"removed": True}


@router.post("/repos/{owner}/{name}/sync", dependencies=[Depends(_admin)])
def sync_repo(owner: str, name: str):
    return _call(library.sync, owner + "/" + name)


@router.post("/sync", dependencies=[Depends(_admin)])
def sync_all():
    return _call(library.sync_all)


@router.get("/repos/{owner}/{name}/history")
def history(owner: str, name: str):
    return _call(library.history, owner + "/" + name)


@router.get("/queries")
def queries(q: str = "", language: str = "", platform: str = "", category: str = "",
            repo: str = "", framework: str = "", entry_type: str = "", limit: int = 40, offset: int = 0):
    return library.search(q, language, platform, category, repo, framework, entry_type, limit, offset)


@router.get("/platforms")
def platforms():
    return [{"id": key, "name": spec["name"], "language": spec["language"]}
            for key, spec in engine.HUNTING_PLATFORMS.items()]


@router.post("/convert")
def convert(req: ConvertRequest, user: Dict[str, Any] = Depends(_current_user)):
    if req.source not in engine.HUNTING_PLATFORMS or req.target not in engine.HUNTING_PLATFORMS:
        raise HTTPException(400, "Select a supported source and target platform")
    import main as _main
    scope_id, is_admin = _main._ai_user_ctx(user)
    try:
        return engine.improve_query(req.query, "convert_language", req.source,
                                    target_platform=req.target,
                                    scope_id=scope_id, is_admin=is_admin)
    except Exception as exc:
        _main._raise_ai_http_error(exc, "Query conversion failed")
