"""Credential Stealer Intelligence & Authorized Evidence Analysis API router."""
from __future__ import annotations

import asyncio
import os
import re
import tempfile
from contextlib import contextmanager
from itertools import chain
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

import credential_stealer as cred_stealer_mod
import deployment_config
from ai_providers.storage import resolve_scope_id


MAX_UPLOAD_FILES = 200


@contextmanager
def _http_errors():
    """Maps module errors to responses the UI can act on."""
    try:
        yield
    except cred_stealer_mod.DuplicateError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from None
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None


def _require_plaintext_access(user: Dict[str, Any]) -> None:
    if deployment_config.is_server_mode() and user.get("role") != "admin":
        raise HTTPException(status_code=403, detail="Administrator role required to view unmasked credentials in Team Server mode.")


class CSBatchDeleteRequest(BaseModel):
    sources: List[str] = []
    raw_sources: List[str] = []
    delete_all: bool = False


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(tags=["credential-stealer"])

    @router.get("/api/credential-stealer/overview")
    def cs_overview(user: Dict[str, Any] = Depends(get_current_user)):
        return cred_stealer_mod.get_overview(scope_id=resolve_scope_id(user))

    @router.get("/api/credential-stealer/credentials")
    def cs_credentials(
        q: str = "",
        family: str = "",
        source_type: str = "",
        watchlist_only: bool = False,
        include_plaintext: bool = False,
        limit: int = 100,
        offset: int = 0,
        source_name: str = "",
        date_from: str = "",
        date_to: str = "",
        sort: str = "last_seen_desc",
        current_user: Dict[str, Any] = Depends(get_current_user),
    ):
        if include_plaintext:
            _require_plaintext_access(current_user)
        with _http_errors():
            return cred_stealer_mod.search_credentials(
                q=q, family=family, source_type=source_type, watchlist_only=watchlist_only, limit=limit, offset=offset,
                include_plaintext=include_plaintext, source_name=source_name, date_from=date_from, date_to=date_to,
                sort=sort,
            )

    @router.post("/api/credential-stealer/credentials/migrate-encryption")
    def cs_migrate_encryption(
        batch_size: int = 1000,
        admin: Dict[str, Any] = Depends(require_admin_user),
    ):
        """Administrator-controlled non-destructive migration of legacy plaintext/v1 credentials to v2 encryption."""
        return cred_stealer_mod.migrate_credential_encryption(batch_size=batch_size)

    @router.get("/api/credential-stealer/credentials/sources")
    def cs_get_credentials_sources(user: Dict[str, Any] = Depends(get_current_user)):
        return {"sources": cred_stealer_mod.get_credential_sources_stats(), "families": cred_stealer_mod.list_families()}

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

    @router.get("/api/credential-stealer/credentials/{cred_id}")
    def cs_get_credential(
        cred_id: int, include_plaintext: bool = False, current_user: Dict[str, Any] = Depends(get_current_user),
    ):
        if include_plaintext:
            _require_plaintext_access(current_user)
        record = cred_stealer_mod.get_credential(cred_id, include_plaintext=include_plaintext)
        if not record:
            raise HTTPException(status_code=404, detail="Credential record not found")
        return record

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
        include_plaintext = body.get("include_plaintext") is True
        if include_plaintext:
            _require_plaintext_access(current_user)
        with _http_errors():
            rows = cred_stealer_mod.iter_credentials_csv(
                **{k: str(body.get(k) or "") for k in ("q", "family", "source_type", "source_name", "date_from", "date_to")},
                watchlist_only=bool(body.get("watchlist_only", False)),
                include_plaintext=include_plaintext,
            )
            first = next(rows)  # surface filter errors before the response starts
        return StreamingResponse(
            chain([first], rows),
            media_type="text/csv; charset=utf-8",
            headers={"Content-Disposition": 'attachment; filename="mantis_stealer_credentials.csv"'},
        )

    @router.post("/api/credential-stealer/browse-folder")
    def cs_browse_folder(admin: Dict[str, Any] = Depends(require_admin_user)):
        return cred_stealer_mod.browse_local_folder()

    @router.post("/api/credential-stealer/browse-file")
    def cs_browse_file(admin: Dict[str, Any] = Depends(require_admin_user)):
        return cred_stealer_mod.browse_local_file()

    @router.get("/api/credential-stealer/sources")
    def cs_list_sources(user: Dict[str, Any] = Depends(get_current_user)):
        return {
            "local": cred_stealer_mod.list_local_sources(),
            "telegram": cred_stealer_mod.list_tg_sources(),
            "settings": cred_stealer_mod.get_settings(),
            "schedule": cred_stealer_mod.get_schedule_status(),
            "ai_status": cred_stealer_mod.get_mantis_ai_status(scope_id=resolve_scope_id(user)),
        }

    @router.post("/api/credential-stealer/sources/local")
    def cs_add_local_source(payload: dict, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            return cred_stealer_mod.add_and_scan_local_folder(
                folder_path=str((payload or {}).get("folder_path") or ""),
                label=str((payload or {}).get("label") or ""),
                recursive=bool((payload or {}).get("recursive", True)),
                auto_weekly=bool((payload or {}).get("auto_weekly", True)),
                background=bool((payload or {}).get("background", True)),
                delete_after_parse=bool((payload or {}).get("delete_after_parse", False)),
                parser_name=str((payload or {}).get("parser_name") or "") or None,
            )

    @router.post("/api/credential-stealer/sources/local/{source_id}/scan")
    def cs_scan_local_source(source_id: int, payload: Optional[dict] = None, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            del_opt = None if not payload or "delete_after_parse" not in payload else bool(payload["delete_after_parse"])
            parser_name = str((payload or {}).get("parser_name") or "") or None
            return cred_stealer_mod.scan_local_source_by_id(
                source_id, background=True, delete_after_parse=del_opt, parser_name=parser_name
            )

    @router.delete("/api/credential-stealer/sources/local/{source_id}")
    def cs_delete_local_source(source_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.delete_local_source(source_id):
            raise HTTPException(status_code=404, detail="Local source not found")
        return {"deleted": True}

    @router.post("/api/credential-stealer/sources/upload")
    async def cs_upload_logs(
        files: List[UploadFile] = File(...),
        parser_name: Optional[str] = Form(None),
        job_id: str = Form(""),
        admin: Dict[str, Any] = Depends(require_admin_user),
    ):
        if job_id and (not re.fullmatch(r"cs-[0-9a-f]{10}", job_id) or cred_stealer_mod.get_job(job_id)):
            raise HTTPException(status_code=400, detail="The import ID is not valid.")
        if not files:
            raise HTTPException(status_code=400, detail="No files provided")
        if len(files) > MAX_UPLOAD_FILES:
            raise HTTPException(status_code=413, detail=f"Upload at most {MAX_UPLOAD_FILES} files at a time.")
        limit = cred_stealer_mod.MAX_UPLOAD_BYTES
        with tempfile.TemporaryDirectory(prefix="mantis-cs-up-", ignore_cleanup_errors=True) as tmpdir:
            staged = []
            received = 0
            for index, uf in enumerate(files):
                base = os.path.basename((uf.filename or "").replace("\\", "/"))
                safe_name = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", base).strip(". ")[-180:] or "log.txt"
                # One folder per file, so files with the same name do not replace each other.
                folder = os.path.join(tmpdir, str(index))
                os.mkdir(folder)
                dst = os.path.join(folder, safe_name)
                with open(dst, "wb") as out:
                    while chunk := await uf.read(1024 * 1024):
                        received += len(chunk)
                        if received > limit:
                            raise HTTPException(status_code=413, detail=f"The upload is larger than {limit // (1024 * 1024):,} MB.")
                        await asyncio.to_thread(out.write, chunk)
                staged.append((safe_name, dst))
            return await asyncio.to_thread(
                cred_stealer_mod.ingest_staged_files,
                staged,
                source_label="Browser Upload",
                parser_name=(parser_name or "").strip() or None,
                job_id=job_id,
            )

    @router.post("/api/credential-stealer/sources/telegram")
    def cs_add_telegram_source(payload: dict, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            return cred_stealer_mod.add_tg_source(
                username=str((payload or {}).get("username") or ""),
                title=str((payload or {}).get("title") or ""),
                download_mode=str((payload or {}).get("download_mode") or "all"),
                max_messages=int((payload or {}).get("max_messages", 0)),
            )

    @router.post("/api/credential-stealer/sources/telegram/{channel_id}/sync")
    def cs_sync_telegram_source(channel_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        try:
            return cred_stealer_mod.sync_tg_source_async(channel_id)
        except ValueError as exc:
            raise HTTPException(status_code=404 if "not found" in str(exc) else 409, detail=str(exc))

    @router.post("/api/credential-stealer/sources/telegram/{channel_id}/stop")
    def cs_stop_telegram_source(channel_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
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
        with _http_errors():
            return cred_stealer_mod.save_settings(payload or {})

    @router.get("/api/credential-stealer/retention/preview")
    def cs_retention_preview(days: Optional[int] = None, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            return cred_stealer_mod.cleanup_expired_credentials(retention_days=days, dry_run=True)

    @router.post("/api/credential-stealer/retention/cleanup")
    def cs_retention_cleanup(payload: Optional[dict] = None, admin: Dict[str, Any] = Depends(require_admin_user)):
        body = payload or {}
        if body.get("confirm") is not True:
            raise HTTPException(status_code=400, detail="Explicit confirmation (confirm=true) is required before deleting expired records.")
        days = body.get("retention_days")
        with _http_errors():
            return cred_stealer_mod.cleanup_expired_credentials(retention_days=int(days) if days is not None else None, dry_run=False)

    @router.post("/api/credential-stealer/sync-all")
    def cs_sync_all(admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            return cred_stealer_mod.sync_all_async(job_type="manual_all")

    @router.get("/api/credential-stealer/parsers")
    def cs_list_parsers(user: dict = Depends(get_current_user)):
        return {
            "parsers": cred_stealer_mod.list_public_parsers(),
            "unparsed_queue": cred_stealer_mod.list_unparsed_queue("pending"),
            "ai_status": cred_stealer_mod.get_mantis_ai_status(scope_id=resolve_scope_id(user)),
        }

    @router.post("/api/credential-stealer/parsers/ai-generate")
    def cs_ai_generate_parser(payload: dict, user: dict = Depends(get_current_user)):
        with _http_errors():
            return cred_stealer_mod.ai_generate_parser(
                sample_snippet=str((payload or {}).get("sample_snippet") or ""),
                hint_family=str((payload or {}).get("hint_family") or ""),
                scope_id=resolve_scope_id(user),
            )

    @router.post("/api/credential-stealer/parsers/test")
    def cs_test_parser(payload: dict, user: dict = Depends(get_current_user)):
        with _http_errors():
            return cred_stealer_mod.preview_parser(
                sample_text=str((payload or {}).get("sample_text") or ""),
                pattern=str((payload or {}).get("pattern") or ""),
                mode=str((payload or {}).get("mode") or "block_regex"),
                stealer_family=str((payload or {}).get("stealer_family") or "Custom"),
            )

    @router.post("/api/credential-stealer/parsers")
    def cs_save_parser(payload: dict, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            return cred_stealer_mod.save_parser_and_reparse(
                name=str((payload or {}).get("name") or ""),
                stealer_family=str((payload or {}).get("stealer_family") or "Custom"),
                mode=str((payload or {}).get("mode") or "block_regex"),
                pattern=str((payload or {}).get("pattern") or ""),
                description=str((payload or {}).get("description") or ""),
                sample_text=str((payload or {}).get("sample_text") or ""),
                reparse_queue=bool((payload or {}).get("reparse_queue", True)),
            )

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
    def cs_list_watchlist(user: Dict[str, Any] = Depends(get_current_user)):
        return {"items": cred_stealer_mod.list_watchlist()}

    @router.post("/api/credential-stealer/watchlist")
    def cs_add_watchlist(payload: dict, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            return cred_stealer_mod.add_watchlist_target(
                target_type=str((payload or {}).get("target_type") or "domain"),
                value=str((payload or {}).get("value") or ""),
                description=str((payload or {}).get("description") or ""),
            )

    @router.delete("/api/credential-stealer/watchlist/{item_id}")
    def cs_delete_watchlist(item_id: int, admin: Dict[str, Any] = Depends(require_admin_user)):
        if not cred_stealer_mod.delete_watchlist_target(item_id):
            raise HTTPException(status_code=404, detail="Watchlist item not found")
        return {"deleted": True}

    @router.get("/api/credential-stealer/jobs")
    def cs_list_jobs(limit: int = 30, status: str = "", job_type: str = "", user: Dict[str, Any] = Depends(get_current_user)):
        return {"jobs": cred_stealer_mod.list_jobs(limit=limit, status=status, job_type=job_type)}

    @router.get("/api/credential-stealer/jobs/{job_id}")
    def cs_get_job(job_id: str, user: Dict[str, Any] = Depends(get_current_user)):
        job = cred_stealer_mod.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found.")
        return job

    @router.post("/api/credential-stealer/jobs/{job_id}/cancel")
    def cs_cancel_job(job_id: str, admin: Dict[str, Any] = Depends(require_admin_user)):
        with _http_errors():
            cred_stealer_mod.cancel_import(job_id)
        return {"cancelling": True}

    @router.delete("/api/credential-stealer/jobs")
    def cs_clear_jobs(admin: Dict[str, Any] = Depends(require_admin_user)):
        return {"deleted_count": cred_stealer_mod.clear_jobs()}

    return router
