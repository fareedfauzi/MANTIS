"""REST API router for MANTIS Visualization Tools persistence & Case Manager links."""
import logging
from typing import Any, Callable, Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field

import ti_cases
import visualizations_store as store


logger = logging.getLogger(__name__)


class VisualizationCreate(BaseModel):
    tool_type: str = Field(..., min_length=1, max_length=40)
    title: str = Field("Untitled", max_length=200)
    payload: Any = Field(default_factory=dict)
    case_id: Optional[int] = None


class VisualizationUpdate(BaseModel):
    title: Optional[str] = Field(None, max_length=200)
    payload: Optional[Any] = None
    case_id: Optional[int] = None
    clear_case: bool = False
    expected_updated_at: Optional[str] = Field(None, max_length=64)


def _actor_identity(user: dict) -> tuple[str, bool]:
    username = str((user or {}).get("username") or "workstation_user")
    is_admin = str((user or {}).get("role") or "").lower() == "admin"
    return username, is_admin


def _existing_case(case_id: Optional[int], user: dict, allow_missing: bool = False) -> Optional[int]:
    from deployment_config import is_server_mode

    if case_id is None:
        return None
    ti_cases.init()
    actor, is_admin = _actor_identity(user)
    try:
        ti_cases.require_case_access(case_id, actor, is_admin or not is_server_mode())
    except ti_cases.AccessDeniedError as exc:
        raise HTTPException(status_code=404, detail="Linked case not found") from exc
    except KeyError:
        if allow_missing:
            return None
        raise HTTPException(status_code=404, detail="Linked case not found")
    return int(case_id)


def _log_link(before: Optional[int], after: Optional[int], title: str, actor: str) -> None:
    """Record in the history of the cases that a document was linked, moved or unlinked."""
    if before != after:
        for case_id, linked in ((before, False), (after, True)):
            if case_id is not None:
                try:
                    ti_cases.log_visualization(case_id, actor, title, linked)
                except Exception:
                    logger.exception("The link of a visualization to case %s was saved, but not its history entry", case_id)


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(prefix="/api/visualizations", tags=["Visualization Tools"])

    @router.get("")
    def list_visualizations(
        tool_type: Optional[str] = Query(None),
        case_id: Optional[int] = Query(None),
        user: dict = Depends(get_current_user),
    ):
        owner_id, is_admin = _actor_identity(user)
        _existing_case(case_id, user)
        try:
            items = store.list_docs(owner_id=owner_id, is_admin=is_admin, tool_type=tool_type, case_id=case_id)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        permitted = []
        for item in items:
            try:
                _existing_case(item["case_id"], user)
            except HTTPException:
                continue
            item["can_edit"] = is_admin or item["owner_id"] == owner_id
            permitted.append(item)
        return {"items": permitted, "total": len(permitted)}

    @router.get("/{doc_id}")
    def get_visualization(doc_id: int, user: dict = Depends(get_current_user)):
        owner_id, is_admin = _actor_identity(user)
        try:
            doc = store.get_doc(doc_id, owner_id=owner_id, is_admin=is_admin, shared=True)
        except PermissionError:
            raise HTTPException(status_code=403, detail="Access denied")
        if not doc:
            raise HTTPException(status_code=404, detail="Visualization not found")
        _existing_case(doc["case_id"], user)
        doc["can_edit"] = is_admin or doc["owner_id"] == owner_id
        return doc

    @router.post("")
    def create_visualization(body: VisualizationCreate, user: dict = Depends(get_current_user)):
        owner_id, _ = _actor_identity(user)
        verified_case_id = _existing_case(body.case_id, user)
        try:
            doc = store.create_doc(
                owner_id=owner_id,
                tool_type=body.tool_type,
                title=body.title,
                payload=body.payload,
                case_id=verified_case_id,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        _log_link(None, doc["case_id"], doc["title"], owner_id)
        return doc

    @router.put("/{doc_id}")
    def update_visualization(doc_id: int, body: VisualizationUpdate, user: dict = Depends(get_current_user)):
        owner_id, is_admin = _actor_identity(user)
        if body.clear_case:
            case_arg: Any = None
        elif body.case_id is not None:
            case_arg = _existing_case(body.case_id, user)
        else:
            case_arg = ...
        try:
            before = store.get_doc(doc_id, owner_id=owner_id, is_admin=is_admin)
            if before:
                _existing_case(before["case_id"], user)
            doc = store.update_doc(
                doc_id,
                owner_id=owner_id,
                is_admin=is_admin,
                title=body.title,
                payload=body.payload,
                case_id=case_arg,
                expected_updated_at=body.expected_updated_at or (before and before["updated_at"]),
            )
        except PermissionError:
            raise HTTPException(status_code=403, detail="Access denied")
        except store.ConflictError as exc:
            raise HTTPException(status_code=409, detail=str(exc))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if not doc:
            raise HTTPException(status_code=404, detail="Visualization not found")
        if before:
            _log_link(before["case_id"], doc["case_id"], doc["title"], owner_id)
        return doc

    @router.post("/{doc_id}/duplicate")
    def duplicate_visualization(doc_id: int, user: dict = Depends(get_current_user)):
        owner_id, is_admin = _actor_identity(user)
        try:
            orig = store.get_doc(doc_id, owner_id=owner_id, is_admin=is_admin, shared=True)
        except PermissionError:
            raise HTTPException(status_code=403, detail="Access denied")
        if not orig:
            raise HTTPException(status_code=404, detail="Visualization not found")
        # A copy of someone else's document is a private draft until its new owner links it.
        existing_case = _existing_case(orig.get("case_id"), user, allow_missing=orig["owner_id"] == owner_id)
        target_case = existing_case if orig["owner_id"] == owner_id else None
        try:
            doc = store.create_doc(
                owner_id=owner_id, tool_type=orig["tool_type"], title=f'{orig["title"]} (Copy)'[:200],
                payload=orig["payload"], case_id=target_case,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        _log_link(None, doc["case_id"], doc["title"], owner_id)
        return doc

    @router.delete("/{doc_id}")
    def delete_visualization(doc_id: int, user: dict = Depends(get_current_user)):
        owner_id, is_admin = _actor_identity(user)
        try:
            before = store.get_doc(doc_id, owner_id=owner_id, is_admin=is_admin)
            if before:
                _existing_case(before["case_id"], user, allow_missing=True)
            deleted = store.delete_doc(doc_id, owner_id=owner_id, is_admin=is_admin)
        except PermissionError:
            raise HTTPException(status_code=403, detail="Access denied")
        if not deleted:
            raise HTTPException(status_code=404, detail="Visualization not found")
        _log_link(before["case_id"], None, before["title"], owner_id)
        return {"ok": True, "deleted": doc_id}

    return router
