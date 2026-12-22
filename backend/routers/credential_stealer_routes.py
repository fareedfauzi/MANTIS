"""Credential Stealer Intelligence & Authorized Evidence Analysis API router."""
from __future__ import annotations

import asyncio
import os
import re
import tempfile
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from pydantic import BaseModel

import credential_stealer as cred_stealer_mod
import deployment_config


class CSBatchDeleteRequest(BaseModel):
    sources: List[str] = []
    raw_sources: List[str] = []
    delete_all: bool = False


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(tags=["credential-stealer"])

    @router.get("/api/credential-stealer/overview")
    def cs_overview():
        return cred_stealer_mod.get_overview()

    @router.get("/api/credential-stealer/credentials")
    def cs_credentials(
        q: str = "",
        family: str = "",
        source_type: str = "",
        watchlist_only: bool = False,
        include_plaintext: bool = False,
        limit: int = 100,
        offset: int = 0,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ):
        if include_plaintext and deployment_config.is_server_mode() and current_user.get("role") != "admin":
            raise HTTPException(
                status_code=403,
                detail="Administrator role required to reveal plaintext credentials in Team Server mode.",
            )
        return cred_stealer_mod.search_credentials(
            q=q,
            family=family,
            source_type=source_type,
            watchlist_only=watchlist_only,
            limit=limit,
            offset=offset,
            include_plaintext=include_plaintext,
        )

    @router.post("/api/credential-stealer/credentials/migrate-encryption")
    def cs_migrate_encryption(
        batch_size: int = 1000,
        admin: Dict[str, Any] = Depends(require_admin_user),
    ):
        """Administrator-controlled non-destructive migration of legacy plaintext/v1 credentials to v2 encryption."""
        return cred_stealer_mod.migrate_credential_encryption(batch_size=batch_size)

    @router.get("/api/credential-stealer/credentials/sources")
    def cs_get_credentials_sources():
        return {"sources": cred_stealer_mod.get_credential_sources_stats()}

    @router.post("/api/credential-stealer/credentials/delete-batch")
    def cs_delete_credentials_batch(req: CSBatchDeleteRequest, admin: Dict[str, Any] = Depends(require_admin_user)):
        deleted = cred_stealer_mod.delete_credentials_by_sources(
            source_keys=req.sources,
            raw_sources=req.raw_sources,
            delete_all=req.delete_all,
        )
        return {"deleted_count": deleted}

    @router.delete("/api/credential-stealer/credentials")
    def cs_delete_all_credentials(admin: Dict[str, Any] = Depends(require_admin_user)):
        return {"deleted_count": cred_stealer_mod.delete_all_credentials()}

    @router.delete("/api/credential-stealer/credentials/{cred_id}")
    def cs_delete_credential(cred_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.delete_credential(cred_id):
            raise HTTPException(status_code=404, detail="Credential record not found")
        return {"deleted": True}

    @router.post("/api/credential-stealer/credentials/export")
    def cs_export_credentials(
        payload: Optional[dict] = None,
        current_user: Dict[str, Any] = Depends(get_current_user),
    ):
        body = payload or {}
        include_plaintext = bool(body.get("include_plaintext", False))
        if include_plaintext and deployment_config.is_server_mode() and current_user.get("role") != "admin":
            raise HTTPException(
                status_code=403,
                detail="Administrator role required to export plaintext credentials in Team Server mode.",
            )
        csv_text = cred_stealer_mod.export_credentials_csv(
            q=str(body.get("q") or ""),
            family=str(body.get("family") or ""),
            source_type=str(body.get("source_type") or ""),
            watchlist_only=bool(body.get("watchlist_only", False)),
            include_plaintext=include_plaintext,
        )
        return Response(
            content=csv_text,
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mantis_stealer_credentials.csv"'},
        )

    @router.post("/api/credential-stealer/browse-folder")
    def cs_browse_folder():
        return cred_stealer_mod.browse_local_folder()

    @router.post("/api/credential-stealer/browse-file")
    def cs_browse_file():
        return cred_stealer_mod.browse_local_file()

    @router.get("/api/credential-stealer/sources")
    def cs_list_sources():
        return {
            "local": cred_stealer_mod.list_local_sources(),
            "telegram": cred_stealer_mod.list_tg_sources(),
            "settings": cred_stealer_mod.get_settings(),
            "ai_status": cred_stealer_mod.get_mantis_ai_status(),
        }

    @router.post("/api/credential-stealer/sources/local")
    def cs_add_local_source(payload: dict):
        try:
            return cred_stealer_mod.add_and_scan_local_folder(
                folder_path=str((payload or {}).get("folder_path") or ""),
                label=str((payload or {}).get("label") or ""),
                recursive=bool((payload or {}).get("recursive", True)),
                auto_weekly=bool((payload or {}).get("auto_weekly", True)),
                background=bool((payload or {}).get("background", True)),
                delete_after_parse=bool((payload or {}).get("delete_after_parse", False)),
                parser_name=str((payload or {}).get("parser_name") or "") or None,
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/api/credential-stealer/sources/local/{source_id}/scan")
    def cs_scan_local_source(source_id: int, payload: Optional[dict] = None):
        try:
            del_opt = None if not payload or "delete_after_parse" not in payload else bool(payload["delete_after_parse"])
            parser_name = str((payload or {}).get("parser_name") or "") or None
            return cred_stealer_mod.scan_local_source_by_id(
                source_id, background=True, delete_after_parse=del_opt, parser_name=parser_name
            )
        except ValueError as exc:
            raise HTTPException(status_code=404, detail=str(exc))

    @router.delete("/api/credential-stealer/sources/local/{source_id}")
    def cs_delete_local_source(source_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.delete_local_source(source_id):
            raise HTTPException(status_code=404, detail="Local source not found")
        return {"deleted": True}

    @router.post("/api/credential-stealer/sources/upload")
    async def cs_upload_logs(
        files: List[UploadFile] = File(...),
        parser_name: Optional[str] = Form(None),
    ):
        if not files:
            raise HTTPException(status_code=400, detail="No files provided")
        with tempfile.TemporaryDirectory(prefix="mantis-cs-up-") as tmpdir:
            staged = []
            for uf in files:
                safe_name = re.sub(r'[<>:"/\\|?*]', "_", os.path.basename(uf.filename or "log.txt"))
                dst = os.path.join(tmpdir, safe_name)
                with open(dst, "wb") as out:
                    while True:
                        chunk = await uf.read(1024 * 1024)
                        if not chunk:
                            break
                        out.write(chunk)
                staged.append((safe_name, dst))
            return await asyncio.to_thread(
                cred_stealer_mod.ingest_staged_files,
                staged,
                source_label="Browser Upload",
                parser_name=(parser_name or "").strip() or None,
            )

    @router.post("/api/credential-stealer/sources/telegram")
    def cs_add_telegram_source(payload: dict):
        try:
            return cred_stealer_mod.add_tg_source(
                username=str((payload or {}).get("username") or ""),
                title=str((payload or {}).get("title") or ""),
                download_mode=str((payload or {}).get("download_mode") or "all"),
                max_messages=int((payload or {}).get("max_messages", 0)),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/api/credential-stealer/sources/telegram/{channel_id}/sync")
    def cs_sync_telegram_source(channel_id: int):
        try:
            return cred_stealer_mod.sync_tg_source_async(channel_id)
        except ValueError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc) else 409, detail=str(exc))

    @router.post("/api/credential-stealer/sources/telegram/{channel_id}/stop")
    def cs_stop_telegram_source(channel_id: int):
        try:
            return cred_stealer_mod.stop_tg_source(channel_id)
        except ValueError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc) else 409, detail=str(exc))

    @router.delete("/api/credential-stealer/sources/telegram/{channel_id}")
    def cs_delete_telegram_source(channel_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.delete_tg_source(channel_id):
            raise HTTPException(status_code=404, detail="Telegram channel source not found")
        return {"deleted": True}

    @router.post("/api/credential-stealer/settings")
    def cs_update_settings(payload: dict, admin: Dict[str, Any] = Depends(require_admin_user)):
        return cred_stealer_mod.save_settings(payload or {})

    @router.post("/api/credential-stealer/sync-all")
    def cs_sync_all():
        return cred_stealer_mod.sync_all_async(job_type="manual_all")

    @router.get("/api/credential-stealer/parsers")
    def cs_list_parsers():
        return {
            "parsers": cred_stealer_mod.list_parsers(),
            "unparsed_queue": cred_stealer_mod.list_unparsed_queue("pending"),
            "ai_status": cred_stealer_mod.get_mantis_ai_status(),
        }

    @router.post("/api/credential-stealer/parsers/ai-generate")
    def cs_ai_generate_parser(payload: dict):
        try:
            return cred_stealer_mod.ai_generate_parser(
                sample_snippet=str((payload or {}).get("sample_snippet") or ""),
                hint_family=str((payload or {}).get("hint_family") or ""),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=500, detail=f"AI parser generation failed: {exc}")

    @router.post("/api/credential-stealer/parsers/test")
    def cs_test_parser(payload: dict):
        try:
            return cred_stealer_mod.test_parser_pattern(
                sample_text=str((payload or {}).get("sample_text") or ""),
                pattern=str((payload or {}).get("pattern") or ""),
                mode=str((payload or {}).get("mode") or "block_regex"),
                stealer_family=str((payload or {}).get("stealer_family") or "Custom"),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.post("/api/credential-stealer/parsers")
    def cs_save_parser(payload: dict):
        try:
            return cred_stealer_mod.save_parser_and_reparse(
                name=str((payload or {}).get("name") or ""),
                stealer_family=str((payload or {}).get("stealer_family") or "Custom"),
                mode=str((payload or {}).get("mode") or "block_regex"),
                pattern=str((payload or {}).get("pattern") or ""),
                description=str((payload or {}).get("description") or ""),
                sample_text=str((payload or {}).get("sample_text") or ""),
                reparse_queue=bool((payload or {}).get("reparse_queue", True)),
            )
        except (ValueError, re.error) as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.delete("/api/credential-stealer/parsers/{parser_id}")
    def cs_delete_parser(parser_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.delete_parser(parser_id):
            raise HTTPException(status_code=404, detail="Custom parser not found or built-in parsers cannot be deleted")
        return {"deleted": True}

    @router.delete("/api/credential-stealer/unparsed/{unparsed_id}")
    def cs_dismiss_unparsed(unparsed_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.dismiss_unparsed_item(unparsed_id):
            raise HTTPException(status_code=404, detail="Unparsed queue item not found")
        return {"deleted": True}

    @router.delete("/api/credential-stealer/unparsed")
    def cs_dismiss_all_unparsed(admin: Dict[str, Any] = Depends(require_admin_user)):
        return {"dismissed_count": cred_stealer_mod.dismiss_all_unparsed()}

    @router.get("/api/credential-stealer/watchlist")
    def cs_list_watchlist():
        return {"items": cred_stealer_mod.list_watchlist()}

    @router.post("/api/credential-stealer/watchlist")
    def cs_add_watchlist(payload: dict):
        try:
            return cred_stealer_mod.add_watchlist_target(
                target_type=str((payload or {}).get("target_type") or "domain"),
                value=str((payload or {}).get("value") or ""),
                description=str((payload or {}).get("description") or ""),
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @router.delete("/api/credential-stealer/watchlist/{item_id}")
    def cs_delete_watchlist(item_id: int):
        if not cred_stealer_mod.delete_watchlist_target(item_id):
            raise HTTPException(status_code=404, detail="Watchlist item not found")
        return {"deleted": True}

    @router.get("/api/credential-stealer/jobs")
    def cs_list_jobs(limit: int = 30):
        return {"jobs": cred_stealer_mod.list_jobs(limit=limit)}

    @router.delete("/api/credential-stealer/jobs")
    def cs_clear_jobs(admin: Dict[str, Any] = Depends(require_admin_user)):
        return {"deleted_count": cred_stealer_mod.clear_jobs()}

    return router
