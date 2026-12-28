"""Discord C2 Dump API router with Team Server authentication and ownership enforcement."""
from __future__ import annotations

from typing import Any, Callable, Dict

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

import deployment_config
import discord_c2_dump as dump


class InspectRequest(BaseModel):
    token: str = Field(max_length=256)
    guild_id: str = Field(max_length=22)


class CollectRequest(InspectRequest):
    channel_ids: list[str] = Field(default_factory=list, max_length=1000)
    download_attachments: bool = True
    max_attachment_mb: int = Field(default=25, ge=1, le=100)


def _actor(current_user: Dict[str, Any]) -> tuple[str, bool]:
    if not deployment_config.is_server_mode():
        return (str(current_user.get("username") or "workstation").strip().lower(), True)
    owner = str(current_user.get("username") or "").strip().lower()
    is_admin = current_user.get("role") == "admin"
    return owner, is_admin


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(prefix="/api/discord-c2", tags=["discord-c2"])

    @router.post("/inspect")
    def inspect(req: InspectRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, _ = _actor(current_user)
        try:
            return dump.inspect(req.token, req.guild_id, owner_id=owner)
        except dump.DiscordError as exc:
            raise HTTPException(400, str(exc)) from None

    @router.post("/collect")
    def collect(req: CollectRequest, current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, _ = _actor(current_user)
        try:
            return dump.start_collection(
                req.token,
                req.guild_id,
                req.channel_ids,
                req.download_attachments,
                req.max_attachment_mb,
                owner_id=owner,
            )
        except dump.DiscordError as exc:
            raise HTTPException(400, str(exc)) from None

    @router.get("/messages")
    def messages(
        guild_id: str = "",
        channel_id: str = "",
        search: str = "",
        limit: int = 100,
        offset: int = 0,
        pinned: bool = False,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ):
        owner, is_admin = _actor(current_user)
        try:
            return dump.messages(guild_id, channel_id, search, limit, offset, pinned, owner_id=owner, is_admin=is_admin)
        except dump.DiscordError as exc:
            raise HTTPException(400, str(exc)) from None

    @router.get("/jobs/{job_id}")
    def job(job_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, is_admin = _actor(current_user)
        try:
            return dump.job_status(job_id, owner_id=owner, is_admin=is_admin)
        except dump.DiscordError as exc:
            raise HTTPException(404 if "not found" in str(exc).lower() else 400, str(exc)) from None

    @router.post("/jobs/{job_id}/cancel")
    def cancel(job_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, is_admin = _actor(current_user)
        try:
            return dump.cancel_job(job_id, owner_id=owner, is_admin=is_admin)
        except dump.DiscordError as exc:
            raise HTTPException(404 if "not found" in str(exc).lower() else 400, str(exc)) from None

    @router.get("/channels")
    def channels(guild_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, is_admin = _actor(current_user)
        try:
            return dump.channel_status(guild_id, owner_id=owner, is_admin=is_admin)
        except dump.DiscordError as exc:
            raise HTTPException(400, str(exc)) from None

    @router.get("/names")
    def names(guild_id: str, search: str = "", current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, is_admin = _actor(current_user)
        try:
            return dump.names(guild_id, search, owner_id=owner, is_admin=is_admin)
        except dump.DiscordError as exc:
            raise HTTPException(400, str(exc)) from None

    @router.get("/attachments/{attachment_id}")
    def attachment(attachment_id: str, current_user: Dict[str, Any] = Depends(get_current_user)):
        owner, is_admin = _actor(current_user)
        try:
            path, name = dump.attachment(attachment_id, owner_id=owner, is_admin=is_admin)
            return FileResponse(path, filename=name, media_type="application/octet-stream")
        except dump.DiscordError as exc:
            raise HTTPException(404, str(exc)) from None

    @router.delete("/guilds/{guild_id}")
    def delete_guild(
        guild_id: str,
        dry_run: bool = False,
        confirm: bool = False,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ):
        owner, is_admin = _actor(current_user)
        if not dry_run and not confirm:
            raise HTTPException(400, "Explicit confirmation (confirm=true) is required to delete stored guild evidence.")
        try:
            return dump.delete_guild_evidence(guild_id, owner_id=owner, is_admin=is_admin, dry_run=dry_run)
        except dump.DiscordError as exc:
            status = 409 if "referenced in Case Manager" in str(exc) else 400
            raise HTTPException(status, str(exc)) from None

    return router
