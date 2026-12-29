"""MANTIS web-service adapter for the binary analysis engine."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zipfile
import zlib
from dataclasses import asdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import pyzipper  # reads AES, which malware archives often use

import ai_case_service
import ai_providers as _ap
import ai_service
import deployment_config
from ai_providers import (
    AISecurityError,
    DEFAULT_MAX_OUTPUT_TOKENS,
    DEFAULT_PROVIDER_ID,
    DEFAULT_TIMEOUT_SECONDS,
    PROVIDERS_ORDERED,
    UnifiedAIAdapter,
    check_config_ready,
    discover_models as _ap_discover_models,
    get_provider_spec,
    oauth as _ap_oauth,
    resolve_provider_id,
    storage as _ap_storage,
    test_provider_connection as _ap_test_connection,
    to_omni_provider_id,
)
from omni_idb import runner
from omni_idb.config import (
    AppSettings,
    PROVIDERS,
    detect_ghidra,
    detect_ida,
    provider_defaults,
    resolve_ghidra_headless,
)
from omni_idb.discovery import ClassifyError, Sample, classify_sample, discover
from omni_idb.dotnet_export import ILSPYCMD_VERSION, is_ilspycmd_available


BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data" / "binary_lab"
JOBS_DIR = DATA_DIR / "jobs"
UPLOADS_DIR = DATA_DIR / "uploads"
OUTPUT_DIR = DATA_DIR / "output"
RUNTIME_DIR = BASE_DIR / "omni_runtime"
SETTINGS_PATH = Path(os.environ.get("MANTIS_BINARY_LAB_SETTINGS") or (DATA_DIR / "settings.json"))
MAX_EVENTS = 500
MAX_LOG_BYTES = 2 * 1024 * 1024
MAX_CATALOG_STRINGS = 5000
MAX_UPLOAD_BYTES = 1024 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 512
MAX_ARCHIVE_MEMBER_BYTES = 256 * 1024 * 1024

DEFAULT_SETTINGS: Dict[str, Any] = {
    "ida_path": "",
    "ghidra_path": "",
    "disassembler": "ida",
    "provider": DEFAULT_PROVIDER_ID,
    "api_url": "",
    "endpoint": "",
    "model": "",
    "executable": "",
    "executable_path": "",
    "api_key": "",
    "timeout_seconds": DEFAULT_TIMEOUT_SECONDS,
    "max_output_tokens": DEFAULT_MAX_OUTPUT_TOKENS,
    "rename_functions": False,
    "rename_functions_with_address": False,
    "rename_variables": False,
    "generate_workspace": True,
    "analyze_workspace": False,
    "autonomous_investigation": False,
    "threat_attribution_lookup": False,
    "dotnet_mode": "decompile",
    "goresym_path": "",
    "ilspycmd_path": "",
    "investigation_turns": 10,
    "recursive": True,
    "batch_size": 15,
    "workers": 3,
    "low_score_rescan": False,
    "cooldown_seconds": 1,
    "use_rename_cache": True,
    "token_budget": 0,
    "fallback_enabled": False,
    "fallback_provider": "ollama",
    "fallback_api_url": "",
    "fallback_model": "",
    "fallback_executable": "",
    "use_mantis_ai": True,
}

_NON_AI_ENGINE_KEYS = (
    "ida_path",
    "ghidra_path",
    "disassembler",
    "rename_functions",
    "rename_functions_with_address",
    "rename_variables",
    "generate_workspace",
    "analyze_workspace",
    "autonomous_investigation",
    "threat_attribution_lookup",
    "dotnet_mode",
    "goresym_path",
    "ilspycmd_path",
    "investigation_turns",
    "recursive",
    "batch_size",
    "workers",
    "low_score_rescan",
    "cooldown_seconds",
    "use_rename_cache",
    "token_budget",
    "fallback_enabled",
    "fallback_provider",
    "fallback_api_url",
    "fallback_model",
    "fallback_executable",
)

_ADMIN_ONLY_TOOL_KEYS = frozenset({"ida_path", "ghidra_path", "goresym_path", "ilspycmd_path"})

_LOCK = threading.RLock()
_CANCEL: Dict[str, threading.Event] = {}
_REPORT_RETRIES: set[str] = set()
_ACTIVE = frozenset({"queued", "running", "cancelling"})


def _max_parallel_jobs() -> int:
    try:
        return max(1, min(16, int(os.environ.get("MANTIS_BINARY_LAB_MAX_JOBS") or 2)))
    except ValueError:
        return 2


_SLOTS = threading.BoundedSemaphore(_max_parallel_jobs())


def _ensure_dirs() -> None:
    for path in (DATA_DIR, JOBS_DIR, UPLOADS_DIR, OUTPUT_DIR):
        path.mkdir(parents=True, exist_ok=True)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _safe_name(value: str) -> str:
    value = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(value or "sample").name).strip("._")
    return value[:180] or "sample"


def _validate_job_id(job_id: str) -> str:
    value = str(job_id or "").strip()
    if not re.fullmatch(r"bl_[a-f0-9]{16}", value):
        raise ValueError("Invalid Binary Lab job ID.")
    return value


def _job_path(job_id: str) -> Path:
    return JOBS_DIR / f"{_validate_job_id(job_id)}.json"


def _read_json(path: Path, default: Any) -> Any:
    if not path.is_file():
        return default
    for attempt in range(5):
        try:
            txt = path.read_text(encoding="utf-8")
            if not txt.strip():
                if attempt < 4:
                    time.sleep(0.02)
                    continue
                return default
            return json.loads(txt)
        except PermissionError:
            if attempt < 4:
                time.sleep(0.025)
                continue
            return default
        except (OSError, ValueError):
            if attempt < 4:
                time.sleep(0.02)
                continue
            return default
    return default


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temp.write_text(json.dumps(value, indent=2, ensure_ascii=False, default=str), encoding="utf-8")
    try:
        for attempt in range(8):
            try:
                os.replace(temp, path)
                return
            except PermissionError:
                if attempt == 7:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        temp.unlink(missing_ok=True)


def get_engine_settings() -> Dict[str, Any]:
    """The saved settings with the paths of the engines, found where none was chosen. It reads nothing about AI providers."""
    _ensure_dirs()
    saved = _read_json(SETTINGS_PATH, {})
    settings = {**DEFAULT_SETTINGS, **(saved if isinstance(saved, dict) else {})}
    # Never expose any residual plaintext key from legacy JSON
    settings["api_key"] = ""
    settings["host_platform"] = sys.platform
    settings["ilspycmd_version"] = ILSPYCMD_VERSION
    if not settings.get("ida_path"):
        detected = detect_ida()
        if not detected:
            try:
                disc = deployment_config.find_tool_binary("ida")
                if disc.get("found"):
                    detected = disc["path"]
            except Exception:
                pass
        settings["ida_path"] = str(detected) if detected else ""
    if not settings.get("ghidra_path"):
        detected_ghidra = detect_ghidra()
        if not detected_ghidra:
            try:
                disc = deployment_config.find_tool_binary("ghidra")
                if disc.get("found"):
                    detected_ghidra = disc["path"]
            except Exception:
                pass
        settings["ghidra_path"] = str(detected_ghidra) if detected_ghidra else ""
    settings["engine_root"] = str(RUNTIME_DIR)
    settings["engine_available"] = (RUNTIME_DIR / "scripts" / "batch_ida_runner.py").is_file()
    settings["ida_available"] = bool(settings.get("ida_path") and Path(settings["ida_path"]).exists())
    if not settings.get("ilspycmd_path"):
        detected_ilspy = is_ilspycmd_available()
        if not detected_ilspy:
            try:
                disc = deployment_config.find_tool_binary("ilspycmd")
                if disc.get("found"):
                    detected_ilspy = disc["path"]
            except Exception:
                pass
        settings["ilspycmd_path"] = str(detected_ilspy) if detected_ilspy else ""
    if not settings.get("goresym_path"):
        # The installer of MANTIS puts it in a folder that the engine does not search by itself.
        settings["goresym_path"] = deployment_config.find_tool_binary("goresym").get("path") or ""
    resolved_ghidra = resolve_ghidra_headless(settings.get("ghidra_path"))
    settings["ghidra_available"] = bool(resolved_ghidra and resolved_ghidra.exists())
    return settings


def get_settings(
    mask: bool = True,
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    settings = get_engine_settings()
    resolved_scope = scope_id or _ap_storage.SCOPE_WORKSTATION

    # Unified AI profile from encrypted storage (per-scope, independent per-provider)
    bl_state = _ap_storage.get_profile_state(resolved_scope, _ap_storage.PROFILE_BINARY_LAB)
    use_mantis_ai = bl_state.get("inherit_from_profile") == _ap_storage.PROFILE_MANTIS_AI
    bl_ai = ai_service.get_settings(
        mask=mask,
        scope_id=resolved_scope,
        is_admin=is_admin,
        profile_name=_ap_storage.PROFILE_BINARY_LAB,
    )
    mantis_ai = ai_service.get_settings(
        mask=True,
        scope_id=resolved_scope,
        is_admin=is_admin,
        profile_name=_ap_storage.PROFILE_MANTIS_AI,
    )

    settings["use_mantis_ai"] = use_mantis_ai
    settings["mantis_ai_available"] = bool(mantis_ai.get("available"))
    settings["mantis_ai_summary"] = {
        "provider": mantis_ai.get("provider", ""),
        "provider_label": mantis_ai.get("provider_label", ""),
        "category": mantis_ai.get("category", "api_key"),
        "auth_method": mantis_ai.get("auth_method", "api_key"),
        "transport": mantis_ai.get("transport", "openai_compatible"),
        "endpoint": mantis_ai.get("endpoint", ""),
        "model": mantis_ai.get("model", ""),
        "executable_path": mantis_ai.get("executable_path", ""),
        "timeout_seconds": mantis_ai.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS),
        "max_output_tokens": mantis_ai.get("max_output_tokens", DEFAULT_MAX_OUTPUT_TOKENS),
        "available": bool(mantis_ai.get("available")),
        "unavailable_reason": mantis_ai.get("unavailable_reason", ""),
        "availability": mantis_ai.get("availability"),
        "api_key_set": bool(mantis_ai.get("api_key_set")),
        "verification": mantis_ai.get("verification") or {},
        "account_status": mantis_ai.get("account_status"),
        "executable_status": mantis_ai.get("executable_status"),
    }

    # Expose Binary Lab's own independent AI profile fields (never overwritten by MANTIS AI!)
    settings["provider"] = bl_ai["provider"]
    settings["provider_label"] = bl_ai["provider_label"]
    settings["category"] = bl_ai["category"]
    settings["endpoint"] = bl_ai["endpoint"]
    settings["api_url"] = bl_ai["endpoint"]
    settings["model"] = bl_ai["model"]
    settings["executable"] = bl_ai["executable_path"]
    settings["executable_path"] = bl_ai["executable_path"]
    settings["timeout_seconds"] = bl_ai["timeout_seconds"]
    settings["max_output_tokens"] = bl_ai["max_output_tokens"]
    settings["api_key"] = bl_ai["api_key"]
    settings["api_key_set"] = bl_ai["api_key_set"]
    settings["verification"] = bl_ai["verification"]
    settings["account_status"] = bl_ai["account_status"]
    settings["executable_status"] = bl_ai["executable_status"]
    settings["categories"] = bl_ai["categories"]
    settings["providers"] = bl_ai["providers"]
    settings["provider_configs"] = bl_ai["provider_configs"]
    settings["account_unavailable"] = bl_ai["account_unavailable"]
    settings["deployment"] = bl_ai["deployment"]
    settings["ai_available"] = bool(mantis_ai.get("available") if use_mantis_ai else bl_ai.get("available"))
    return settings


def save_settings(
    payload: Dict[str, Any],
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    resolved_scope = scope_id or _ap_storage.SCOPE_WORKSTATION
    current = get_settings(mask=False, scope_id=resolved_scope, is_admin=is_admin)

    # 1. Persist non-AI reverse engineering settings (host tool paths require admin in server mode)
    clean_engine = _read_json(SETTINGS_PATH, {})
    if not isinstance(clean_engine, dict):
        clean_engine = {}

    for key in _NON_AI_ENGINE_KEYS:
        if key not in payload:
            # A program that was only detected is not saved as if somebody had chosen it.
            if key not in _ADMIN_ONLY_TOOL_KEYS:
                clean_engine.setdefault(key, current.get(key, DEFAULT_SETTINGS[key]))
            continue
        if deployment_config.is_server_mode() and not is_admin and key in _ADMIN_ONLY_TOOL_KEYS:
            if str(payload.get(key) or "").strip() != str(current.get(key) or "").strip():
                raise AISecurityError(f"Modifying host tool path '{key}' requires administrator privileges in Team Server mode.")
            continue
        default = DEFAULT_SETTINGS[key]
        value = payload.get(key, current.get(key, default))
        if isinstance(default, bool):
            clean_engine[key] = value.lower() == "true" if isinstance(value, str) else bool(value)
        elif isinstance(default, int):
            try:
                clean_engine[key] = max(1, int(value)) if key == "workers" else max(0, int(value))
            except (TypeError, ValueError):
                clean_engine[key] = default
        else:
            clean_engine[key] = str(value or "").strip()

    if clean_engine.get("fallback_provider"):
        fb = resolve_provider_id(clean_engine["fallback_provider"], strict=False)
        clean_engine["fallback_provider"] = fb or "ollama"
    clean_engine["dotnet_mode"] = clean_engine.get("dotnet_mode") if clean_engine.get("dotnet_mode") in {"skip", "decompile"} else "decompile"
    clean_engine["disassembler"] = clean_engine.get("disassembler") if clean_engine.get("disassembler") in {"ida", "ghidra", "auto"} else "ida"
    if clean_engine["disassembler"] == "ghidra":
        clean_engine["autonomous_investigation"] = False

    # Never persist plaintext API keys in settings.json
    clean_engine.pop("api_key", None)
    clean_engine.pop("fallback_api_key", None)

    # 2. Save Binary Lab AI profile settings into encrypted storage
    raw_use_mantis = payload.get("use_mantis_ai", current.get("use_mantis_ai", True))
    use_mantis_ai = raw_use_mantis.lower() == "true" if isinstance(raw_use_mantis, str) else bool(raw_use_mantis)
    clean_engine["use_mantis_ai"] = use_mantis_ai

    ai_payload: Dict[str, Any] = {
        "use_mantis_ai": use_mantis_ai,
        "enabled": True,
    }
    if not use_mantis_ai:
        ai_payload["provider"] = payload.get("provider", current.get("provider"))
        if "endpoint" in payload or "api_url" in payload:
            ai_payload["endpoint"] = payload.get("endpoint") if "endpoint" in payload else payload.get("api_url")
        if "model" in payload:
            ai_payload["model"] = payload.get("model")
        if "executable_path" in payload or "executable" in payload:
            ai_payload["executable_path"] = payload.get("executable_path") if "executable_path" in payload else payload.get("executable")
        if "api_key" in payload:
            raw_k = str(payload.get("api_key") or "").strip()
            if raw_k and raw_k not in ("••••••••", _ap_storage.MASK):
                ai_payload["api_key"] = raw_k
        if payload.get("clear_api_key"):
            ai_payload["clear_api_key"] = True
        if "timeout_seconds" in payload:
            ai_payload["timeout_seconds"] = payload.get("timeout_seconds")
        if "max_output_tokens" in payload:
            ai_payload["max_output_tokens"] = payload.get("max_output_tokens")

    _ap_storage.save_profile_settings(
        resolved_scope,
        _ap_storage.PROFILE_BINARY_LAB,
        ai_payload,
        is_admin=is_admin,
        set_active=True,
    )
    _write_json(SETTINGS_PATH, clean_engine)
    return get_settings(mask=True, scope_id=resolved_scope, is_admin=is_admin)


def save_engine_path(key: str, path: str) -> None:
    """Changes the path of one engine and nothing else in the settings."""
    if key not in _ADMIN_ONLY_TOOL_KEYS:
        raise ValueError("Unknown engine.")
    with _LOCK:
        saved = _read_json(SETTINGS_PATH, {})
        _write_json(SETTINGS_PATH, {**(saved if isinstance(saved, dict) else {}), key: path})


_ROOT_FOLDER = re.compile("|".join(sorted({re.escape(form) for folder in (BASE_DIR.parent, Path.home())
                                           for form in (str(folder), folder.as_posix())}, key=len, reverse=True)),
                          re.IGNORECASE if os.name == "nt" else 0)


def without_host_paths(value: Any, programs: tuple = (), folders: Optional[re.Pattern] = None) -> Any:
    """A copy of a job, a log or the settings without folders of the host and without the paths of its programs."""
    if isinstance(value, dict):
        settings = value.get("settings") if isinstance(value.get("settings"), dict) else {}
        found = {str(source.get(key) or "") for source in (value, settings) for key in _ADMIN_ONLY_TOOL_KEYS}
        programs = tuple(sorted({*programs, *(path for path in found if len(path) > 3)}, key=len, reverse=True))
        return {key: without_host_paths(item, programs, folders) for key, item in value.items()
                if key not in _ADMIN_ONLY_TOOL_KEYS and key not in ("engine_root", "output_root")}
    if isinstance(value, (list, tuple)):
        return [without_host_paths(item, programs, folders) for item in value]
    if isinstance(value, str) and ("/" in value or "\\" in value):
        for program in programs:
            value = value.replace(program, re.split(r"[\\/]", program)[-1])
        return _ROOT_FOLDER.sub("[server]", folders.sub("[server]", value) if folders else value)
    return value


def clear_provider_api_key(
    provider_id: str,
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    resolved_scope = scope_id or _ap_storage.SCOPE_WORKSTATION
    canonical = resolve_provider_id(provider_id, strict=True)
    _ap_storage.clear_credential(resolved_scope, _ap_storage.PROFILE_BINARY_LAB, canonical, _ap_storage.CRED_API_KEY)
    return get_settings(mask=True, scope_id=resolved_scope, is_admin=is_admin)


def discover_provider_models(
    payload: Dict[str, Any],
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    resolved_scope = scope_id or _ap_storage.SCOPE_WORKSTATION
    normalized = dict(payload or {})
    if "api_url" in normalized and "endpoint" not in normalized:
        normalized["endpoint"] = normalized["api_url"]
    return _ap_discover_models(resolved_scope, _ap_storage.PROFILE_BINARY_LAB, normalized, is_admin=is_admin)


def engine_status() -> Dict[str, Any]:
    settings = get_settings()
    return {
        "available": settings["engine_available"],
        "engine": "Binary Lab",
        "engine_version": "0.1.0",
        "engine_root": settings["engine_root"],
        "disassembler": settings.get("disassembler", "ida"),
        "ida_path": settings["ida_path"],
        "ida_available": settings["ida_available"],
        "ghidra_path": settings["ghidra_path"],
        "ghidra_available": settings["ghidra_available"],
        "ilspycmd_path": settings.get("ilspycmd_path", ""),
        "dotnet_available": True,
        "capabilities": {
            "native": bool(settings["ida_available"] or settings["ghidra_available"]),
            "dotnet": True,
            "ida": settings["ida_available"],
            "ghidra": settings["ghidra_available"],
            "workspace_export": True,
            "function_renaming": bool(settings["ida_available"]),
            "variable_renaming": bool(settings["ida_available"]),
            "workspace_analysis": True,
            "autonomous_investigation": bool(settings["ida_available"]),
            "threat_attribution_lookup": True,
            "reports": ["md", "html", "pdf"],
        },
    }


_ARCHIVE_PASSWORDS = ("infected", "malware", "clean", "password", "1234")
_BAD_MEMBER = (RuntimeError, NotImplementedError, zipfile.BadZipFile, pyzipper.BadZipFile, zlib.error, EOFError, OSError, ValueError)


def _unique_path(folder: Path, name: str) -> Path:
    path, counter = folder / name, 1
    while path.exists():
        path = folder / f"{Path(name).stem}-{counter}{Path(name).suffix}"
        counter += 1
    return path


def _extract_member(archive: Any, member: Any, passwords: List[Optional[bytes]], target: Path) -> bool:
    """Write one member. The size in the archive is only a claim, so the real size is limited too."""
    for password in passwords:
        try:
            size = 0
            with archive.open(member, pwd=password) as source, open(target, "wb") as out:
                while chunk := source.read(1024 * 1024):
                    size += len(chunk)
                    if size > MAX_ARCHIVE_MEMBER_BYTES or size > member.file_size:
                        raise ValueError("The member is larger than the archive says.")
                    out.write(chunk)
            if size:
                return True
        except _BAD_MEMBER:
            pass
        target.unlink(missing_ok=True)
    return False


def _extract_archive(path: Path, folder: Path, password: str, budget: int) -> tuple[List[str], List[dict], int]:
    """Extracted files, skipped members with the reason, and the number of bytes written."""
    extracted: List[str] = []
    skipped: List[dict] = []
    written = 0
    known = [password] if password else []
    passwords = [None, *(p.encode("utf-8") for p in dict.fromkeys([*known, *_ARCHIVE_PASSWORDS]))]

    def skip(name: str, reason: str) -> None:
        skipped.append({"path": f"{path.name}: {name}", "reason": reason})

    with pyzipper.AESZipFile(path, "r") as archive:
        members = [m for m in archive.infolist()
                   if not m.is_dir() and m.file_size > 0 and not m.filename.startswith((".", "__MACOSX"))]
        if len(members) > MAX_ARCHIVE_MEMBERS:
            skip(f"{len(members) - MAX_ARCHIVE_MEMBERS} files", f"Only the first {MAX_ARCHIVE_MEMBERS} files of an archive are read.")
        for member in members[:MAX_ARCHIVE_MEMBERS]:
            if member.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                skip(member.filename, f"Larger than {MAX_ARCHIVE_MEMBER_BYTES // 1024 ** 2} MB.")
                continue
            if written + member.file_size > budget:
                raise ValueError("Binary Lab archive expands beyond the 1 GiB batch limit.")
            encrypted = bool(member.flag_bits & 0x1)
            target = _unique_path(folder, f"extracted_{_safe_name(Path(member.filename).name)}")
            if _extract_member(archive, member, passwords[1:] if encrypted else [None], target):
                written += target.stat().st_size
                extracted.append(str(target))
            else:
                skip(member.filename, "The archive password is not known." if encrypted else "The file could not be extracted.")
    return extracted, skipped, written


def stage_uploads(files: Iterable[Any], password: str = "", skipped: Optional[List[dict]] = None) -> List[str]:
    """Store uploads and unpack ZIP archives. Members that could not be read are added to `skipped`."""
    _ensure_dirs()
    skipped = skipped if skipped is not None else []
    target = UPLOADS_DIR / f"upload-{uuid.uuid4().hex[:12]}"
    target.mkdir(parents=True, exist_ok=True)
    paths: List[str] = []
    total = 0
    unpacked = 0
    try:
        for upload in files:
            path = _unique_path(target, _safe_name(getattr(upload, "filename", "sample")))
            with open(path, "wb") as handle:
                while True:
                    chunk = upload.file.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise ValueError("Binary Lab upload exceeds the 1 GiB batch limit.")
                    handle.write(chunk)
            if not path.stat().st_size:
                path.unlink(missing_ok=True)
                continue
            if not zipfile.is_zipfile(path):
                paths.append(str(path))
                continue
            try:
                extracted, missed, written = _extract_archive(path, target, password, MAX_UPLOAD_BYTES - unpacked)
            except (zipfile.BadZipFile, pyzipper.BadZipFile, NotImplementedError, struct.error) as exc:
                extracted, missed, written = [], [{"path": path.name, "reason": f"The archive could not be read: {exc}"}], 0
            unpacked += written
            skipped.extend(missed)
            paths.extend(extracted or [str(path)])
        if not paths:
            shutil.rmtree(target, ignore_errors=True)
        return paths
    except Exception:
        shutil.rmtree(target, ignore_errors=True)
        raise


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _discover_paths(paths: Iterable[str], recursive: bool) -> tuple[List[Sample], List[dict]]:
    samples: List[Sample] = []
    rejected: List[dict] = []
    seen = set()
    for raw in paths:
        path = Path(str(raw or "")).expanduser().resolve()
        try:
            report = discover(path, recursive=recursive)
        except OSError as exc:
            rejected.append({"path": str(path), "reason": str(exc)})
            continue
        for item in report.samples:
            canonical = str(item.path.resolve()).lower()
            if canonical not in seen:
                seen.add(canonical)
                samples.append(item)
        rejected.extend({"path": str(item.path), "reason": item.reason} for item in report.rejected)
    return samples, rejected


def start_job(
    paths: Iterable[str],
    overrides: Optional[Dict[str, Any]] = None,
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
    skipped: Optional[List[dict]] = None,
) -> Dict[str, Any]:
    _ensure_dirs()
    resolved_scope = scope_id or _ap_storage.SCOPE_WORKSTATION
    overrides = dict(overrides) if isinstance(overrides, dict) else {}
    if deployment_config.is_server_mode() and not is_admin:
        for restricted_key in _ADMIN_ONLY_TOOL_KEYS | {"executable", "executable_path"}:
            if restricted_key in overrides:
                overrides.pop(restricted_key, None)
    raw_sandbox = overrides.get("sandbox")
    sandbox_options = dict(raw_sandbox) if isinstance(raw_sandbox, dict) else {}
    enabled = []
    for source, label in (("triage", "Triage"), ("vt", "VirusTotal"),
                          ("ktip_sandbox", "Kaspersky TIP"), ("ktip_similarity", "Kaspersky TIP")):
        if not sandbox_options.get(f"{source}_enabled"):
            continue
        key = sandbox_options.get(f"{source}_key")
        if not isinstance(key, str) or not key.strip():
            raise ValueError(f"Configure a {label} API key before enabling its sandbox option.")
        sandbox_options[f"{source}_key"] = key.strip()
        enabled.append(source)
    base = get_settings(mask=False, scope_id=resolved_scope, is_admin=is_admin)
    effective = {key: overrides.get(key, base.get(key, default)) for key, default in DEFAULT_SETTINGS.items()}
    effective["scope_id"] = resolved_scope
    effective["is_admin"] = is_admin
    if "endpoint" in overrides and "api_url" not in overrides:
        effective["api_url"] = overrides["endpoint"]
    if "api_url" in overrides and "endpoint" not in overrides:
        effective["endpoint"] = overrides["api_url"]
    if "executable_path" in overrides and "executable" not in overrides:
        effective["executable"] = overrides["executable_path"]
    if "executable" in overrides and "executable_path" not in overrides:
        effective["executable_path"] = overrides["executable"]
    if effective.get("disassembler") == "ghidra":
        effective["autonomous_investigation"] = False
        effective["rename_functions"] = False
        effective["rename_variables"] = False
        effective["rename_functions_with_address"] = False
        effective["generate_workspace"] = True
    workflow_mode = str(overrides.get("workflow_mode") or "").strip().lower()
    if workflow_mode:
        effective["workflow_mode"] = workflow_mode
    if workflow_mode == "ida_enrichment":
        if effective.get("disassembler") != "ida":
            raise ValueError("IDA Database Enrichment requires the IDA Pro engine.")
        effective["analyze_workspace"] = False
        effective["autonomous_investigation"] = False
    elif workflow_mode == "workspace_export":
        effective["generate_workspace"] = True
        effective["analyze_workspace"] = False
        effective["autonomous_investigation"] = False
        effective["rename_functions"] = False
        effective["rename_variables"] = False
        effective["threat_attribution_lookup"] = False
    if effective.get("dotnet_mode") not in {"skip", "decompile"}:
        effective["dotnet_mode"] = base.get("dotnet_mode", "decompile")
    samples, rejected = _discover_paths(paths, bool(effective.get("recursive", True)))
    rejected = [*(skipped or []), *rejected]
    if not samples:
        reason = rejected[0]["reason"] if rejected else "No supported samples were found."
        raise ValueError(reason)
    # The same content twice would be analysed, and paid for, twice.
    unique: Dict[str, Sample] = {}
    for sample in samples:
        digest = _sha256(sample.path)
        if digest in unique:
            rejected.append({"path": str(sample.path), "reason": f"Same content as {unique[digest].path.name}."})
        else:
            unique[digest] = sample
    samples = list(unique.values())
    job_id = f"bl_{uuid.uuid4().hex[:16]}"
    output_root = OUTPUT_DIR / job_id
    output_root.mkdir(parents=True, exist_ok=True)
    sample_rows = []
    for index, (digest, sample) in enumerate(unique.items()):
        sample_rows.append({
            "index": index,
            "path": str(sample.path),
            "name": sample.path.name,
            "size": sample.size,
            "kind": sample.kind.job_value,
            "sha256": digest,
            "status": "queued",
            "stage": "Queued",
            "message": "",
        })
    job = {
        "job_id": job_id,
        "scope_id": resolved_scope,
        "status": "queued",
        "created_at": _now(),
        "updated_at": _now(),
        "started_at": "",
        "finished_at": "",
        "output_root": str(output_root),
        "settings": {k: v for k, v in effective.items() if "key" not in k.lower()},
        "samples": sample_rows,
        "rejected": rejected,
        "events": [],
        "summary": {"total": len(samples), "succeeded": 0, "failed": 0, "cancelled": False},
    }
    if enabled:
        for sample in sample_rows:
            sample["sandbox"] = {name: {"status": "queued", "message": "Waiting to start"} for name in enabled}
            sample["sandbox"]["combined"] = {"status": "queued", "message": "Waiting for analysis"}
    _CANCEL[job_id] = threading.Event()  # before the record exists, so the list never takes the job for an interrupted one
    try:
        _write_json(_job_path(job_id), job)
    except Exception:
        _CANCEL.pop(job_id, None)
        raise
    if enabled:
        import binary_lab_sandbox
        threading.Thread(target=binary_lab_sandbox.run, args=(job_id, sample_rows, effective, sandbox_options, _CANCEL[job_id]), daemon=True, name=f"sandbox-{job_id}").start()
    thread = threading.Thread(target=_run_job, args=(job_id, samples, effective), daemon=True, name=f"binary-lab-{job_id}")
    thread.start()
    return job


def create_job_from_uploads(
    files: Iterable[Any],
    overrides: Optional[Dict[str, Any]] = None,
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    """Stage uploaded files to disk and start a new analysis job."""
    overrides = dict(overrides) if isinstance(overrides, dict) else {}
    skipped: List[dict] = []
    paths = stage_uploads(files, str(overrides.pop("archive_password", "") or ""), skipped)
    if not paths:
        raise ValueError("No valid supported files could be staged from the upload.")
    try:
        return start_job(paths, overrides, scope_id=scope_id, is_admin=is_admin, skipped=skipped)
    except Exception:
        uploads_root = UPLOADS_DIR.resolve()
        for raw_path in paths:
            try:
                resolved = Path(raw_path).resolve()
                if uploads_root in resolved.parents:
                    relative = resolved.relative_to(uploads_root)
                    staging_root = uploads_root / relative.parts[0]
                    shutil.rmtree(staging_root, ignore_errors=True)
            except (OSError, ValueError, IndexError):
                continue
        raise


def create_job_from_path(
    path: str,
    overrides: Optional[Dict[str, Any]] = None,
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    """Start a new analysis job for a local host file or directory."""
    path_str = str(path or "").strip()
    if not path_str:
        raise ValueError("A valid local file or directory path is required.")
    if path_str.startswith("staging:"):
        path_str = deployment_config.resolve_staging_ref(path_str, "samples")
    elif deployment_config.is_server_mode():
        resolved = Path(path_str).resolve()
        staging_root = Path(deployment_config.STAGING_SAMPLES_DIR).resolve()
        if resolved != staging_root and staging_root not in resolved.parents:
            raise AISecurityError(
                "On a Team Server, choose a file from Shared Storage or upload it. Other folders of the server cannot be analyzed."
            )
    return start_job([path_str], overrides, scope_id=scope_id, is_admin=is_admin)


def resolve_ai_config(
    settings: Dict[str, Any],
    *,
    scope_id: Optional[str] = None,
    is_admin: Optional[bool] = None,
) -> Dict[str, Any]:
    """Resolve the unified MANTIS AI execution config for Binary Lab.

    - When `use_mantis_ai` is True: explicitly inherits the active `mantis_ai` profile
      for the SAME `scope_id` (preserving endpoint, model, executable_path, timeout, max_output_tokens, credentials).
    - When `use_mantis_ai` is False: uses ONLY Binary Lab's own per-provider config & credentials
      (NEVER silently borrows MANTIS AI's credentials or unrelated env vars!).
    """
    resolved_scope = scope_id or str(settings.get("scope_id") or _ap_storage.SCOPE_WORKSTATION)
    eff_admin = bool(settings.get("is_admin", True)) if is_admin is None else bool(is_admin)
    use_mantis = bool(settings.get("use_mantis_ai", True))

    if use_mantis:
        cfg = _ap_storage.resolve_effective_config(resolved_scope, _ap_storage.PROFILE_MANTIS_AI, mask=False)
        cfg["inherited"] = True
        cfg["resolved_profile"] = _ap_storage.PROFILE_MANTIS_AI
        return cfg

    # Independent Binary Lab config: strictly isolated to `binary_lab` profile
    raw_provider = settings.get("provider") or _ap_storage.get_profile_state(resolved_scope, _ap_storage.PROFILE_BINARY_LAB)["active_provider"]
    pid = resolve_provider_id(raw_provider, strict=True)
    spec = get_provider_spec(pid, strict=True)
    saved = _ap_storage.get_provider_config(resolved_scope, _ap_storage.PROFILE_BINARY_LAB, pid, mask=False)

    endpoint = str(
        settings.get("endpoint")
        if settings.get("endpoint")
        else (settings.get("api_url") if settings.get("api_url") else saved.get("endpoint", ""))
    ).strip() if spec.requires_endpoint else ""
    executable_path = str(
        settings.get("executable_path")
        if settings.get("executable_path")
        else (settings.get("executable") if settings.get("executable") else saved.get("executable_path", ""))
    ).strip() if spec.requires_executable else ""
    model = str(settings.get("model") or saved.get("model") or "").strip()

    raw_key = str(settings.get("api_key") or "").strip()
    if not spec.accepts_api_key:
        api_key = ""
    elif raw_key and raw_key not in ("••••••••", _ap_storage.MASK):
        api_key = raw_key
    else:
        api_key = str(saved.get("api_key") or "")

    return {
        "scope_id": resolved_scope,
        "profile_name": _ap_storage.PROFILE_BINARY_LAB,
        "resolved_profile": _ap_storage.PROFILE_BINARY_LAB,
        "inherited": False,
        "enabled": True,
        "provider": pid,
        "endpoint": endpoint,
        "model": model,
        "executable_path": executable_path,
        "timeout_seconds": int(settings.get("timeout_seconds") or saved.get("timeout_seconds") or DEFAULT_TIMEOUT_SECONDS),
        "max_output_tokens": int(settings.get("max_output_tokens") or saved.get("max_output_tokens") or DEFAULT_MAX_OUTPUT_TOKENS),
        "api_key": api_key,
        "api_key_set": bool(api_key),
        "is_admin": eff_admin,
    }


def _to_omni_base_url(provider_id: str, endpoint: str) -> str:
    """Convert a MANTIS full endpoint URL to the Omni IDB / Genesect URL format without losing custom hosts."""
    url = str(endpoint or "").strip()
    if not url:
        return ""
    if provider_id in ("azure_openai", "gemini", "ollama"):
        return url
    return re.sub(r"/(chat/completions|messages)$", "", url.rstrip("/"))


def _provider_profile(
    settings: Dict[str, Any],
    *,
    scope_id: Optional[str] = None,
    is_admin: Optional[bool] = None,
) -> tuple[AppSettings, str, str]:
    resolved_scope = scope_id or str(settings.get("scope_id") or _ap_storage.SCOPE_WORKSTATION)
    eff_admin = bool(settings.get("is_admin", True)) if is_admin is None else bool(is_admin)
    ai_cfg = resolve_ai_config(settings, scope_id=resolved_scope, is_admin=eff_admin)
    spec = get_provider_spec(ai_cfg["provider"], strict=True)

    app_settings = AppSettings()
    for key in asdict(app_settings):
        if key in settings and key not in ("api_keys", "provider", "api_url", "model", "executable", "fallback_provider"):
            setattr(app_settings, key, settings[key])
    app_settings.output_root = str(settings.get("output_root") or "")
    app_settings.genesect_root = str(RUNTIME_DIR)
    app_settings.provider = to_omni_provider_id(spec.id)
    app_settings.api_url = _to_omni_base_url(spec.id, ai_cfg.get("endpoint", "")) if spec.requires_endpoint else ""
    app_settings.model = str(ai_cfg.get("model") or "")
    app_settings.executable = str(ai_cfg.get("executable_path") or "") if spec.requires_executable else ""
    api_key = str(ai_cfg.get("api_key") or "")

    # Explicitly configured fallback provider (never silently borrows unrelated credentials!)
    fallback_key = ""
    if settings.get("fallback_enabled") and settings.get("fallback_provider"):
        fb_pid = resolve_provider_id(settings.get("fallback_provider"), strict=False)
        if fb_pid:
            fb_spec = get_provider_spec(fb_pid, strict=True)
            fb_saved = _ap_storage.get_provider_config(resolved_scope, _ap_storage.PROFILE_BINARY_LAB, fb_pid, mask=False)
            app_settings.fallback_provider = to_omni_provider_id(fb_pid)
            fb_ep = str(settings.get("fallback_api_url") or fb_saved.get("endpoint") or "").strip()
            app_settings.fallback_api_url = _to_omni_base_url(fb_pid, fb_ep) if fb_spec.requires_endpoint else ""
            app_settings.fallback_model = str(settings.get("fallback_model") or fb_saved.get("model") or "").strip()
            app_settings.fallback_executable = str(settings.get("fallback_executable") or fb_saved.get("executable_path") or "").strip() if fb_spec.requires_executable else ""
            fallback_key = str(fb_saved.get("api_key") or "") if fb_spec.accepts_api_key else ""

    return app_settings, api_key, fallback_key


def test_provider_connection(
    payload: Dict[str, Any],
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    """Test Binary Lab AI connection through the exact same unified adapter as MANTIS AI.

    Never saves settings, never borrows unrelated credentials, and never bypasses TLS.
    """
    resolved_scope = scope_id or _ap_storage.SCOPE_WORKSTATION
    normalized = dict(payload or {})
    if "api_url" in normalized and "endpoint" not in normalized:
        normalized["endpoint"] = normalized["api_url"]
    if "executable" in normalized and "executable_path" not in normalized:
        normalized["executable_path"] = normalized["executable"]
    if normalized.get("api_key") == "••••••••":
        normalized["api_key"] = _ap_storage.MASK
    return _ap_test_connection(
        resolved_scope,
        _ap_storage.PROFILE_BINARY_LAB,
        normalized,
        is_admin=is_admin,
    )


def _update_job(job_id: str, mutator) -> Dict[str, Any]:
    with _LOCK:
        job = _read_json(_job_path(job_id), {})
        if not job:
            return {}
        mutator(job)
        job["updated_at"] = _now()
        _write_json(_job_path(job_id), job)
        return job


def _append_event(job: Dict[str, Any], kind: str, data: Dict[str, Any]) -> None:
    event = {"id": uuid.uuid4().hex[:12], "time": _now(), "kind": kind, **data}
    job.setdefault("events", []).append(event)
    job["events"] = job["events"][-MAX_EVENTS:]


def _event_text(event: Dict[str, Any], *keys: str) -> str:
    """A field of a saved event. Older records nest the fields in `data`."""
    nested = event.get("data") if isinstance(event.get("data"), dict) else {}
    for key in keys:
        value = event.get(key) or nested.get(key)
        if value:
            return str(value)
    return ""


def _run_job(job_id: str, samples: List[Sample], effective: Dict[str, Any], is_resume: bool = False,
             indexes: Optional[List[int]] = None) -> None:
    """Wait for a free slot, then run the job. `indexes` gives the place of each sample in the saved job."""
    cancel = _CANCEL.setdefault(job_id, threading.Event())
    held = _SLOTS.acquire(blocking=False)
    try:
        if not held:
            _update_job(job_id, lambda job: job.update({"stage_message": "Waiting for another Binary Lab job to finish"}))
            while not held and not cancel.is_set():
                held = _SLOTS.acquire(timeout=0.5)
        if cancel.is_set():
            def stopped(job: Dict[str, Any]) -> None:
                job.update({"status": "cancelled", "current_stage": "cancelled", "finished_at": _now()})
                for sample in job.get("samples") or []:
                    if sample.get("status") == "queued":
                        sample.update({"status": "cancelled", "stage": "cancelled"})
                job["summary"] = _summary(job, True)
            _update_job(job_id, stopped)
            return
        _run_job_inner(job_id, samples, effective, is_resume, indexes, cancel)
    except Exception as exc:
        _fail_job(job_id, exc)
    finally:
        if held:
            _SLOTS.release()
        _CANCEL.pop(job_id, None)


def _fail_job(job_id: str, exc: Exception) -> None:
    def fail(job: Dict[str, Any]) -> None:
        job["status"] = "failed"
        job["finished_at"] = _now()
        _append_event(job, "adapter_error", {"message": str(exc)[:1000]})
    _update_job(job_id, fail)


def _summary(job: Dict[str, Any], cancelled: bool) -> Dict[str, Any]:
    states = [sample.get("status") for sample in job.get("samples") or []]
    return {"total": len(states), "succeeded": states.count("complete"), "failed": states.count("failed"), "cancelled": cancelled}


def _run_job_inner(job_id: str, samples: List[Sample], effective: Dict[str, Any], is_resume: bool = False,
                   indexes: Optional[List[int]] = None, cancel: Optional[threading.Event] = None) -> None:
    effective = dict(effective)
    effective["output_root"] = str(OUTPUT_DIR / job_id)
    app_settings, api_key, fallback_key = _provider_profile(effective)
    event_queue: queue.Queue = queue.Queue()
    request = runner.RunRequest(
        settings=app_settings,
        api_key=api_key,
        fallback_api_key=fallback_key,
        samples=samples,
        is_resume=is_resume,
    )
    _update_job(job_id, lambda job: job.update({
        "status": "cancelling" if cancel is not None and cancel.is_set() else "running", "started_at": _now(), "stage_message": ""}))
    runner.start(request, event_queue, cancel)
    try:
        while True:
            try:
                event = event_queue.get(timeout=1)
            except queue.Empty:
                continue
            kind = str(event.kind)
            data = dict(event.data)
            if indexes and isinstance(data.get("index"), int) and 0 <= data["index"] < len(indexes):
                data["index"] = indexes[data["index"]]

            def apply(job: Dict[str, Any]) -> None:
                _append_event(job, kind, data)
                index = data.get("index")

                # Detect stage and message from event
                stage_val = data.get("stage")
                msg_val = data.get("message")
                curr_val = data.get("current")
                tot_val = data.get("total")

                if kind == "ida_log_line":
                    return
                elif kind in {"genesect_event", "omni_event", "progress"}:
                    stage_val = data.get("stage") or stage_val
                    msg_val = data.get("message") or msg_val
                    curr_val = data.get("current") or curr_val
                    tot_val = data.get("total") or tot_val
                elif kind == "log":
                    return
                elif kind == "sample_stage":
                    stage_val = data.get("stage") or stage_val
                    msg_val = data.get("message") or msg_val

                if stage_val:
                    job["current_stage"] = stage_val
                if msg_val:
                    job["stage_message"] = msg_val
                if curr_val is not None and tot_val:
                    try:
                        c_int = int(curr_val)
                        t_int = int(tot_val)
                        job["progress"] = {
                            "current": c_int,
                            "total": t_int,
                            "percent": round(100.0 * c_int / t_int, 1),
                            "stage": job.get("current_stage") or "",
                            "message": job.get("stage_message") or "",
                        }
                    except (ValueError, TypeError):
                        pass

                if isinstance(index, int) and 0 <= index < len(job.get("samples") or []):
                    sample = job["samples"][index]
                    if kind == "sample_started":
                        sample["status"] = "running"
                        sample["stage"] = stage_val or "disasm"
                    elif kind == "sample_status":
                        sample["status"] = data.get("status") or sample["status"]
                    elif kind == "sample_stage":
                        sample["stage"] = data.get("stage") or sample["stage"]
                    elif kind == "sample_finished":
                        sample["status"] = "complete" if data.get("ok") else ("cancelled" if data.get("stopped") else "failed")
                        stage_val = sample["status"]
                        sample["stage"] = stage_val
                        sample["message"] = data.get("message") or ""
                        sample["result"] = data.get("result") or {}
                    if stage_val:
                        sample["stage"] = stage_val
                    if msg_val:
                        sample["message"] = msg_val

                if kind == "progress":
                    job["progress"] = data
                if kind == "batch_finished":
                    for sample in job.get("samples") or []:
                        if data.get("cancelled") and sample.get("status") in ("queued", "running"):
                            sample.update({"status": "cancelled", "stage": "cancelled"})
                    job["summary"] = _summary(job, bool(data.get("cancelled")))
                    job["status"] = "cancelled" if data.get("cancelled") else ("failed" if data.get("failed") and not job["summary"]["succeeded"] else "complete")
                    job["current_stage"] = "complete" if job["status"] == "complete" else job["status"]
                    job["finished_at"] = _now()

            _update_job(job_id, apply)
            if kind == "batch_finished":
                break
    except Exception:
        if cancel is not None:
            cancel.set()  # the analysis must not go on without a job that records it
        raise


def job_record(job_id: str) -> Dict[str, Any]:
    """The saved job without a scan of its output files."""
    job = _read_json(_job_path(job_id), {})
    if not job:
        raise ValueError("Unknown Binary Lab job.")
    return job


def sample_output(job: Dict[str, Any], sample_index: int) -> Optional[Path]:
    """The output folder of one sample. Names alone are not enough: a.exe and aa.exe can be in the same job."""
    root = OUTPUT_DIR / _validate_job_id(job.get("job_id"))
    samples = job.get("samples") or []
    if not (0 <= sample_index < len(samples)) or not root.is_dir():
        return None
    folders = [d for d in root.iterdir()
               if d.is_dir() and d.name != "sandbox_evidence" and not d.name.startswith(".") and ".failed-" not in d.name]
    digest = str(samples[sample_index].get("sha256") or "").lower()
    if digest:
        for folder in folders:
            if folder.name.lower().endswith(f"-{digest[:12]}"):
                return folder
    workspace = str((samples[sample_index].get("result") or {}).get("workspace_path") or "")
    for folder in folders:
        if workspace and folder.resolve() in Path(workspace).resolve().parents:
            return folder
    return folders[0] if len(samples) == 1 and len(folders) == 1 else None


def _iso_mtime(path: Path) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(path.stat().st_mtime))


def _attribution_support(text: str, hypothesis: str, from_lookup: bool) -> tuple[str, str]:
    """How far the saved evidence supports an attribution: supported, unverified, ai, inconclusive or empty, with the reason.
    Reports of older versions could reach a high confidence through general words, so the evidence rows are read again."""
    from omni_idb.threat_attribution import GENERIC_STOP_WORDS, WEAK_ARTICLE_MATCHES

    name = hypothesis.strip().lower()
    if not name:
        return "", ""
    if name.startswith(("unknown", "inconclusive", "under analysis", "no candidate", "none", "not stated")):
        return "inconclusive", "The report found no candidate that its evidence supports."
    if not from_lookup:
        return "ai", "Stated by the AI report. MANTIS did not check it against other sources."
    if name in GENERIC_STOP_WORDS:
        return "unverified", f"\u201c{hypothesis}\u201d is a general word that also occurs in ordinary programs."

    def rows(heading: str) -> List[List[str]]:
        part = re.search(rf"^### {re.escape(heading)}[^\n]*\n(.*?)(?=^#|\Z)", text, re.MULTILINE | re.DOTALL)
        lines = [line for line in (part.group(1).splitlines() if part else []) if line.startswith("|")]
        return [[cell.strip(" *`") for cell in line.strip("|").split(" | ")] for line in lines[2:]]

    if any(len(row) > 4 and row[3] not in WEAK_ARTICLE_MATCHES for row in rows("2.1")) or rows("2.2"):
        return "supported", "At least one source names an indicator of this sample."
    return "unverified", "The matches are general words or the file name. No source names an indicator of this sample."


def _attribution(files: List[Path], markdown: Optional[Path]) -> Dict[str, Any]:
    """What the attribution report or the analysis report of one sample states. Missing values stay empty."""
    source = next((p for p in files if "threat_attribution" in p.name.lower() and p.suffix.lower() == ".md"), None)
    out = {"has": source is not None, "hypothesis": "", "confidence": "", "report": source, "support": "", "note": ""}
    path = source or markdown
    if not path:
        return out
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    out["has"] = out["has"] or "Threat Attribution" in text
    if out["has"]:
        found = re.search(r"(?:Primary Attribution Hypothesis|Candidate Threat Actor)[:* ]+([^\r\n]+)", text, re.IGNORECASE)
        out["hypothesis"] = found.group(1).strip().strip("*`").strip() if found else ""
        found = re.search(r"Confidence(?: Level)?(?:\*\*:|:\*\*|:)\s*\**([A-Za-z0-9_-]+)", text, re.IGNORECASE)
        out["confidence"] = found.group(1) if found else ""
        out["support"], out["note"] = _attribution_support(text, out["hypothesis"], source is not None)
    return out


_REPORT_ORDER = ("report.html", "report.htm", "workspace_analysis.html", "malware_analysis_report.html")
_COMPANIONS = (".idb", ".i64", ".gpr", ".zip", ".gzf", ".yar", ".yara")


def _folder_report(root: Path, folder: Path, sample_name: str) -> List[Dict[str, Any]]:
    """The one report to show for a sample, or its database/workspace artifacts when no report exists."""
    files = sorted((p for p in folder.rglob("*") if p.is_file()), key=lambda p: p.as_posix().lower())

    def rel(path: Optional[Path]) -> Optional[str]:
        return path.relative_to(root).as_posix() if path else None

    def rank(path: Path) -> tuple:
        name, parent = path.name.lower(), path.parent.name.lower()
        return (0 if parent == "report" else 2 if "workspace" in parent else 1,
                _REPORT_ORDER.index(name) if name in _REPORT_ORDER else len(_REPORT_ORDER))

    report_stems = {Path(name).stem for name in _REPORT_ORDER}
    pages = sorted((p for p in files if p.name.lower() in _REPORT_ORDER), key=rank)
    documents = sorted(
        (p for p in files if p.suffix.lower() in (".pdf", ".md") and p.stem.lower() in report_stems),
        key=rank,
    )
    extras: Dict[str, Path] = {}
    for path in sorted(files, key=lambda p: 0 if p.parent.name.lower() == "report" else 1):
        if path.suffix.lower() in _COMPANIONS:
            extras.setdefault(path.name.lower(), path)
    workspace_marker = next((p for p in files if p.name.lower() in ("agents.md", "functions.json")), None)
    if not pages and not documents:
        if not extras and not workspace_marker:
            return []
        primary_artifact = next(iter(extras.values()), workspace_marker)
        attribution = _attribution(files, None)
        return [{
            "path": rel(primary_artifact),
            "name": primary_artifact.name,
            "title": f"{sample_name} Database & Workspace Artifacts" if sample_name else "Database & Workspace Artifacts",
            "sample_name": sample_name,
            "category": "Database & Workspace Artifacts",
            "has_report": False,
            "is_html": False,
            "is_pdf": False,
            "is_attribution": False,
            "has_attribution": attribution["has"],
            "attribution_hypothesis": attribution["hypothesis"],
            "attribution_confidence": attribution["confidence"],
            "attribution_support": attribution["support"],
            "attribution_note": attribution["note"],
            "attribution_report_path": rel(attribution["report"]),
            "pdf_path": None,
            "md_path": None,
            "workspace_path": rel(workspace_marker.parent) if workspace_marker else None,
            "companion_files": [{"name": p.name, "path": rel(p), "size": p.stat().st_size} for p in extras.values()],
            "size": primary_artifact.stat().st_size,
            "modified_at": _iso_mtime(primary_artifact),
        }]
    primary = (pages or documents)[0]
    beside = [p for p in documents if p.parent == primary.parent]

    def companion(suffix: str) -> Optional[Path]:
        found = [p for p in beside if p.suffix.lower() == suffix]
        return next((p for p in found if p.stem.lower() == primary.stem.lower()), found[0] if found else None)

    markdown = companion(".md")
    attribution = _attribution(files, markdown)
    return [{
        "path": rel(primary), "name": primary.name,
        "title": f"{sample_name} Analysis Report" if sample_name else "Analysis Report",
        "sample_name": sample_name, "category": "Publication Report",
        "has_report": True,
        "is_html": primary.suffix.lower() in (".html", ".htm"),
        "is_pdf": primary.suffix.lower() == ".pdf", "is_attribution": False,
        "has_attribution": attribution["has"],
        "attribution_hypothesis": attribution["hypothesis"],
        "attribution_confidence": attribution["confidence"],
        "attribution_support": attribution["support"],
        "attribution_note": attribution["note"],
        "attribution_report_path": rel(attribution["report"]),
        "pdf_path": rel(companion(".pdf")), "md_path": rel(markdown),
        "workspace_path": rel(workspace_marker.parent) if workspace_marker else None,
        "companion_files": [{"name": p.name, "path": rel(p), "size": p.stat().st_size} for p in extras.values()],
        "size": primary.stat().st_size, "modified_at": _iso_mtime(primary),
    }]


def _describe_output(job: Dict[str, Any]) -> Dict[str, Any]:
    """Reports and sample details that are read from the output folders of a job."""
    root = OUTPUT_DIR / _validate_job_id(job.get("job_id"))
    reports: List[Dict[str, Any]] = []
    details: List[Dict[str, Any]] = []
    for index, sample in enumerate(job.get("samples") or []):
        folder = sample_output(job, index)
        found: Dict[str, Any] = {}
        if folder:
            reports.extend(
                {**report, "sample_index": index, "sample_sha256": sample.get("sha256")}
                for report in _folder_report(root, folder, sample.get("name") or "")
            )
            for path in folder.rglob("sample.json"):
                data = _read_json(path, {})
                digest = str(data.get("sha256") or "").lower() if isinstance(data, dict) else ""
                if data and (not digest or not sample.get("sha256") or digest == str(sample["sha256"]).lower()):
                    found = {key: data[key] for key in ("sha256", "md5", "file_type", "counts") if data.get(key)}
                    break
        details.append(found)
    return {"reports": reports, "samples": details}


_OUTPUT_CACHE: Dict[str, tuple] = {}
_OUTPUT_CACHE_SECONDS = 5


def _output_details(job: Dict[str, Any], job_id: str) -> Dict[str, Any]:
    """Pages poll a job every few seconds, and an exported workspace can hold thousands of files."""
    try:
        version = _job_path(job_id).stat().st_mtime_ns
    except OSError:
        version = 0
    active = job.get("status") in _ACTIVE
    cached = _OUTPUT_CACHE.get(job_id)
    if cached:
        same = cached[0] == version and not active
        fresh = active and cached[3] and time.monotonic() - cached[1] < _OUTPUT_CACHE_SECONDS
        if same or fresh:
            return copy.deepcopy(cached[2])
    details = _describe_output(job)
    while len(_OUTPUT_CACHE) >= 64:
        _OUTPUT_CACHE.pop(next(iter(_OUTPUT_CACHE)), None)
    _OUTPUT_CACHE[job_id] = (version, time.monotonic(), details, active)
    return copy.deepcopy(details)


def get_job(job_id: str) -> Dict[str, Any]:
    job = job_record(job_id)
    if (OUTPUT_DIR / job_id).is_dir():
        details = _output_details(job, job_id)
        job["reports"] = details["reports"]
        for sample, found in zip(job.get("samples") or [], details["samples"]):
            sample.update(found)
            if found.get("counts") and not job.get("counts"):
                job["counts"] = found["counts"]

    if not job.get("current_stage"):
        if job.get("status") in {"complete", "success"}:
            job["current_stage"] = "complete"
        elif job.get("status") in {"failed", "error", "cancelled", "interrupted"}:
            job["current_stage"] = job.get("status")
        else:
            stages = (_event_text(event, "stage") for event in reversed(job.get("events") or []))
            job["current_stage"] = next(filter(None, stages), "running" if job.get("status") == "running" else "queued")
    return job


def get_job_catalogs(job_id: str, sample_index: int = 0) -> Dict[str, Any]:
    job = _read_json(_job_path(job_id), {})
    if not job:
        raise ValueError("Job not found.")
    samples = job.get("samples") or []
    sample_name = samples[sample_index].get("name", "") if 0 <= sample_index < len(samples) else ""
    sample_dir = sample_output(job, sample_index)

    out = {
        "job_id": job_id,
        "sample_index": sample_index,
        "sample_name": sample_name,
        "functions": [],
        "variables": [],
        "strings": [],
        "strings_total": 0,
        "imports": [],
        "triage": {},
        "summary": {},
    }
    if not sample_dir:
        return out

    catalog_dir = None
    for candidate in (sample_dir / "AI Workspace" / "catalog", sample_dir / "catalog", sample_dir / "workspace" / "catalog"):
        if candidate.is_dir():
            catalog_dir = candidate
            break

    if catalog_dir:
        fn_path = catalog_dir / "functions.json"
        if fn_path.is_file():
            try:
                out["functions"] = _read_json(fn_path, [])
            except Exception:
                pass

        texts = _read_json(catalog_dir / "strings.json", [])
        texts = texts.get("strings") if isinstance(texts, dict) else texts
        texts = [item if isinstance(item, dict) else {"text": item} for item in texts if isinstance(item, (dict, str))] if isinstance(texts, list) else []  # .NET: plain texts
        out["strings_total"] = len(texts)
        out["strings"] = [{
            "address": str(item.get("address") or ""), "text": str(item.get("text") or item.get("value") or "")[:2000],
            "categories": item.get("categories") or [], "referenced_by": (item.get("referenced_by") or [])[:20],
        } for item in texts[:MAX_CATALOG_STRINGS]]

        found = _read_json(catalog_dir / "imports.json", [])
        if isinstance(found, dict):
            found = found.get("imports") or [{**item, "name": item.get("function")} for item in found.get("pinvoke_imports") or [] if isinstance(item, dict)] or [item for group in (found.get("by_capability") or {}).values() if isinstance(group, list) for item in group]
        imports: Dict[tuple, Dict[str, Any]] = {}  # an import with two capabilities is listed in both groups
        for item in found if isinstance(found, list) else []:
            if isinstance(item, dict) and item.get("name"):
                module = str(item.get("module") or item.get("library") or "")
                imports.setdefault((module, item["name"]), {
                    "module": module, "name": item["name"], "address": str(item.get("address") or ""),
                    "capabilities": item.get("capabilities") or [], "called_by": (item.get("called_by") or [])[:20],
                })
        out["imports"] = list(imports.values())

        var_path = catalog_dir / "function_variables.json"
        if var_path.is_file():
            try:
                var_raw = _read_json(var_path, {})
                var_items = []
                ws_dir = catalog_dir.parent
                vars_dir = ws_dir / "functions" / "variables"
                if vars_dir.is_dir():
                    for vf in sorted(vars_dir.glob("*.json"))[:500]:
                        vdata = _read_json(vf, {})
                        fn_addr = vdata.get("function") or vf.stem
                        fn_name = vdata.get("name") or fn_addr
                        for var_entry in vdata.get("variables") or []:
                            var_items.append({
                                "function_address": fn_addr,
                                "function_name": fn_name,
                                "name": var_entry.get("name"),
                                "type": var_entry.get("type"),
                                "location": var_entry.get("location"),
                                "argument": bool(var_entry.get("argument")),
                                "width": var_entry.get("width"),
                                "user_name": bool(var_entry.get("user_name")),
                            })
                elif isinstance(var_raw, dict) and isinstance(var_raw.get("index"), list):
                    for entry in var_raw["index"]:
                        var_items.append({
                            "function_address": entry.get("function"),
                            "function_name": entry.get("name"),
                            "count": entry.get("variables", 0),
                        })
                elif isinstance(var_raw, list):
                    var_items = var_raw
                out["variables"] = var_items
            except Exception:
                pass

        triage_path = catalog_dir / "triage_indicators.json"
        if triage_path.is_file():
            try:
                out["triage"] = _read_json(triage_path, {})
            except Exception:
                pass

        sample_json = catalog_dir / "sample.json"
        if sample_json.is_file():
            try:
                out["summary"] = _read_json(sample_json, {})
            except Exception:
                pass

    return out


def get_job_triage(job_id: str, sample_index: int = 0) -> Dict[str, Any]:
    """Static facts about one sample of a job. Needs no disassembler and no AI."""
    import static_triage

    samples = job_record(job_id).get("samples") or []
    if not (0 <= sample_index < len(samples)):
        raise LookupError("Sample not found in this job.")
    path = Path(str(samples[sample_index].get("path") or ""))
    if not path.is_file():
        raise LookupError("The sample file is no longer available.")
    return {"name": samples[sample_index].get("name", ""), **static_triage.analyse_file(path, samples[sample_index].get("sha256"))}


def get_job_ida_log(job_id: str, sample_index: int = 0) -> Dict[str, Any]:
    job = _read_json(_job_path(job_id), {})
    if not job:
        raise ValueError("Job not found.")
    folder = sample_output(job, sample_index)
    content = ""
    truncated = False
    if folder:
        names = ("ida.log", "ghidra.log", "analysis.log", "runner.log", "decompile.log")
        logs = [p for p in folder.rglob("*.log") if p.is_file() and p.name.lower() in names]
        if logs:
            log_file = min(logs, key=lambda p: names.index(p.name.lower()))
            try:
                with open(log_file, "rb") as handle:
                    handle.seek(0, os.SEEK_END)
                    truncated = handle.tell() > MAX_LOG_BYTES
                    handle.seek(-MAX_LOG_BYTES if truncated else 0, os.SEEK_END if truncated else os.SEEK_SET)
                    content = handle.read().decode("utf-8", errors="replace")
            except OSError:
                pass

    if not content:
        lines = []
        for event in job.get("events") or []:
            index = event.get("index")
            if event.get("kind") not in {"ida_log_line", "log", "omni_event", "sample_stage"}:
                continue
            if isinstance(index, int) and index != sample_index:
                continue
            text = _event_text(event, "line", "message", "stage")
            if text:
                lines.append(f"[{event.get('time') or ''}] {text}")
        content = "\n".join(lines)

    return {
        "job_id": job_id,
        "sample_index": sample_index,
        "content": content,
        "truncated": truncated,
        "size": len(content),
        "lines_count": len(content.splitlines()),
    }


def visible(job: Dict[str, Any], scope_id: Optional[str], is_admin: bool) -> bool:
    """On a Team Server a job with all its files belongs to the person who started it. Administrators see every job,
    also the older ones that name no owner."""
    return is_admin or not deployment_config.is_server_mode() or bool(scope_id and scope_id != _ap_storage.SCOPE_WORKSTATION and job.get("scope_id") == scope_id)


def require_access(job_id: str, *, scope_id: Optional[str] = None, is_admin: bool = False) -> Dict[str, Any]:
    """The job, or the same error as for a job that does not exist."""
    job = job_record(job_id)
    if not visible(job, scope_id, is_admin):
        raise ValueError("Unknown Binary Lab job.")
    return job


def list_jobs(limit: int = 50, *, scope_id: Optional[str] = None, is_admin: bool = True, sample_sha256: str = "") -> Dict[str, Any]:
    _ensure_dirs()
    cap = max(1, min(200, int(limit or 50)))
    rows = []
    for path in sorted(JOBS_DIR.glob("*.json"), key=lambda item: item.stat().st_mtime, reverse=True):
        if len(rows) >= cap:
            break
        if "_reversing_" in path.name:
            continue
        job = _read_json(path, None)
        if not job or not isinstance(job, dict):
            continue
        # Manual reversing notes share JOBS_DIR but are not analysis jobs. Only
        # return canonical <job_id>.json records to history consumers.
        job_id = str(job.get("job_id") or "")
        if not job_id or path.name != f"{job_id}.json" or not visible(job, scope_id, is_admin):
            continue
        if sample_sha256 and not any(
            str(sample.get("sha256") or "").lower() == sample_sha256 for sample in job.get("samples") or []
        ):
            continue
        if job.get("status") in _ACTIVE and job_id not in _CANCEL:
            job = _mark_interrupted(job_id) or job
        # The history shows no events. The job itself has them.
        rows.append({key: value for key, value in job.items() if key != "events"})
    return {"jobs": rows}


def _mark_interrupted(job_id: str) -> Dict[str, Any]:
    with _LOCK:
        job = _read_json(_job_path(job_id), {})
        if job and job.get("status") in _ACTIVE and job_id not in _CANCEL:
            job["status"] = "interrupted"
            job["finished_at"] = job.get("finished_at") or _now()
            _append_event(job, "interrupted", {"message": "MANTIS restarted while this job was active; resume is available."})
            try:
                _write_json(_job_path(job_id), job)
            except OSError:
                pass
        return job


def recover_interrupted_jobs() -> int:
    """Marks the jobs that were active when MANTIS stopped. Their finished samples stay, and resume is available."""
    if not JOBS_DIR.is_dir():
        return 0
    found = 0
    for path in JOBS_DIR.glob("*.json"):
        job_id = path.stem
        if not re.fullmatch(r"bl_[a-f0-9]{16}", job_id) or job_id in _CANCEL:
            continue
        job = _read_json(path, None)
        if isinstance(job, dict) and job.get("job_id") == job_id and job.get("status") in _ACTIVE:
            found += _mark_interrupted(job_id).get("status") == "interrupted"
    return found


def _require_control(job: Dict[str, Any], scope_id: Optional[str], is_admin: bool, action: str) -> None:
    """On a Team Server only the person who started a job, or an administrator, can stop or resume it."""
    if deployment_config.is_server_mode() and not is_admin and (not scope_id or job.get("scope_id") != scope_id):
        raise AISecurityError(f"You do not have permission to {action} another user's Binary Lab job.")


def cancel_job(job_id: str, *, scope_id: Optional[str] = None, is_admin: bool = True) -> Dict[str, Any]:
    with _LOCK:
        job = job_record(job_id)
        _require_control(job, scope_id, is_admin, "stop")
        if job.get("status") not in _ACTIVE:
            return {}
        event = _CANCEL.get(job_id)
        if event:
            event.set()
            return _update_job(job_id, lambda j: j.update({"status": "cancelling"}))
        return _update_job(job_id, lambda j: j.update({"status": "cancelled", "finished_at": _now()}))


def retry_sample_report(job_id: str, sample_index: int, *, scope_id: str, is_admin: bool):
    from omni_idb.workspace_analysis import analyze_workspace

    with _LOCK:
        job = job_record(job_id)
        _require_control(job, scope_id, is_admin, "retry the report for")
        if job.get("status") in _ACTIVE or job_id in _REPORT_RETRIES:
            raise ValueError("An analysis is already active for this job.")
        folder = sample_output(job, sample_index)
        workspace = folder / "AI Workspace" if folder else None
        if workspace is None or not (workspace / "catalog").is_dir():
            raise ValueError("This sample has no exported workspace to reuse.")
        sample = job["samples"][sample_index]
        settings, key, _ = _provider_profile(
            {**DEFAULT_SETTINGS, **(job.get("settings") or {})},
            scope_id=scope_id, is_admin=is_admin,
        )
        _REPORT_RETRIES.add(job_id)
    try:
        analyze_workspace(
            workspace,
            {"provider": settings.provider, "api_url": settings.api_url, "api_key": key,
             "model": settings.model, "executable": settings.executable},
            token_budget=settings.token_budget or None,
            sample_info={"filename": sample.get("name"), "sha256": sample.get("sha256")},
            report_dir=folder / "report",
        )
    except Exception:
        raise ValueError("Report generation failed. The existing workspace is available.") from None
    finally:
        with _LOCK:
            _REPORT_RETRIES.discard(job_id)
    return get_job(job_id)


def resume_job(
    job_id: str,
    *,
    scope_id: Optional[str] = None,
    is_admin: bool = True,
) -> Dict[str, Any]:
    job = job_record(job_id)
    _require_control(job, scope_id, is_admin, "resume")
    job_scope = str(job.get("scope_id") or scope_id or _ap_storage.SCOPE_WORKSTATION)
    rows = job.get("samples") or []
    # Finished samples are not analysed again, unless there is nothing else to do.
    wanted = [i for i, row in enumerate(rows) if row.get("status") != "complete"] or list(range(len(rows)))
    samples: List[Sample] = []
    indexes: List[int] = []
    for index in wanted:
        path = Path(str(rows[index].get("path") or ""))
        if not path.is_file():
            continue
        try:
            kind = classify_sample(path)
        except ClassifyError:
            continue
        samples.append(Sample(path=path, size=path.stat().st_size, kind=kind))
        indexes.append(index)
    if not samples:
        raise ValueError("Original samples are unavailable; this job cannot be resumed.")
    effective = {**DEFAULT_SETTINGS, **(job.get("settings") or {})}
    effective["scope_id"] = job_scope
    effective["is_admin"] = is_admin

    def reset(current: Dict[str, Any]) -> None:
        current["status"] = "queued"
        current["finished_at"] = ""
        current["current_stage"] = ""
        for index in indexes:
            current["samples"][index].update({"status": "queued", "stage": "Queued for resume", "message": ""})
        current["summary"] = _summary(current, False)
        _append_event(current, "resume_requested", {"message": "Resuming binary analysis from existing output."})

    with _LOCK:
        if job_record(job_id).get("status") in _ACTIVE or job_id in _REPORT_RETRIES:
            raise ValueError("Binary Lab job is already active.")
        _CANCEL[job_id] = threading.Event()
        updated = _update_job(job_id, reset)
    threading.Thread(target=_run_job, args=(job_id, samples, effective, True, indexes), daemon=True, name=f"binary-lab-{job_id}-resume").start()
    return updated


def delete_job(job_id: str) -> Dict[str, Any]:
    validated_job_id = _validate_job_id(job_id)
    job = job_record(validated_job_id)
    if job.get("status") in _ACTIVE or validated_job_id in _REPORT_RETRIES:
        raise ValueError("Stop the Binary Lab job before deleting it.")
    output = OUTPUT_DIR / validated_job_id
    if output.is_dir():
        shutil.rmtree(output, ignore_errors=True)
    upload_roots = set()
    for sample in job.get("samples") or []:
        path = Path(str(sample.get("path") or ""))
        try:
            resolved = path.resolve()
            uploads = UPLOADS_DIR.resolve()
            if uploads in resolved.parents:
                upload_roots.add(resolved.parent)
        except OSError:
            continue
    for root in upload_roots:
        if root.is_dir() and UPLOADS_DIR.resolve() in root.resolve().parents:
            shutil.rmtree(root, ignore_errors=True)
    for notes_path in JOBS_DIR.glob(f"{validated_job_id}_reversing_*.json"):
        notes_path.unlink(missing_ok=True)
    _job_path(validated_job_id).unlink(missing_ok=True)
    _OUTPUT_CACHE.pop(validated_job_id, None)
    return {"deleted": True, "job_id": validated_job_id}


def _output_root(job_id: str) -> Path:
    root = OUTPUT_DIR / _validate_job_id(job_id)
    if not root.is_dir():
        raise ValueError("Binary Lab output is not available.")
    return root.resolve()


def list_artifacts(job_id: str) -> Dict[str, Any]:
    root = _output_root(job_id)
    files = []
    reports = []
    for path in root.rglob("*"):
        if path.is_file() and not path.is_symlink():
            resolved = path.resolve()
            if root not in resolved.parents:
                continue
            rel = path.relative_to(root).as_posix()
            name_l = path.name.lower()
            rec = {
                "path": rel,
                "name": path.name,
                "size": path.stat().st_size,
                "modified_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(path.stat().st_mtime)),
            }
            files.append(rec)
            if name_l.endswith((".html", ".htm", ".pdf")) or "threat_attribution" in name_l or name_l in ("report.md", "workspace_analysis.md", "malware_analysis_report.md"):
                is_html = name_l.endswith((".html", ".htm"))
                is_pdf = name_l.endswith(".pdf")
                is_attr = "threat_attribution" in name_l
                cat = "HTML Report" if is_html else ("PDF Report" if is_pdf else ("Threat Attribution" if is_attr else "Markdown Report"))
                rep_rec = dict(rec)
                rep_rec["category"] = cat
                rep_rec["is_html"] = is_html
                rep_rec["is_pdf"] = is_pdf
                rep_rec["is_attribution"] = is_attr
                reports.append(rep_rec)
    def _sort_key(r):
        prio = 0 if r["is_html"] else (1 if r["is_attribution"] else (2 if r["is_pdf"] else 3))
        return (prio, r["name"])
    return {
        "job_id": job_id,
        "reports": sorted(reports, key=_sort_key),
        "files": sorted(files, key=lambda item: item["path"].lower()),
    }


def artifact_path(job_id: str, relative_path: str) -> Path:
    root = _output_root(job_id)
    clean_rel = str(relative_path or "").lstrip("/\\")
    candidate = (root / clean_rel).resolve()
    if candidate.is_symlink() or (candidate != root and root not in candidate.parents):
        raise ValueError("Invalid artifact path.")
    if not candidate.is_file():
        raise ValueError("Artifact not found.")
    return candidate


def zip_output(job_id: str) -> Path:
    """Write the output to a temporary ZIP. The caller deletes it. Output with databases can be too large for memory."""
    root = _output_root(job_id)
    handle, name = tempfile.mkstemp(prefix="mantis-lab-", suffix=".zip")
    os.close(handle)
    target = Path(name)
    try:
        with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for path in root.rglob("*"):
                if path.is_file() and not path.is_symlink() and root in path.resolve().parents:
                    archive.write(path, path.relative_to(root).as_posix())
    except Exception:
        target.unlink(missing_ok=True)
        raise
    return target


def _load_sample_catalogs(output_root_str: str, result: Dict[str, Any]) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "metadata": {},
        "indicators": [],
        "network_indicators": [],
        "imports": [],
        "report_summary": "",
    }
    ws_candidate = result.get("workspace_path")
    ws_path = Path(ws_candidate) if ws_candidate and Path(ws_candidate).is_dir() else None

    if not ws_path and output_root_str:
        out_root = Path(output_root_str)
        if out_root.is_dir():
            for child in out_root.glob("**/AI Workspace"):
                if child.is_dir():
                    ws_path = child
                    break

    if not ws_path or not ws_path.is_dir():
        return out

    catalog_dir = ws_path / "catalog"
    for m_name in ("assembly.json", "metadata.json", "sample.json"):
        m_file = catalog_dir / m_name
        if m_file.is_file():
            try:
                out["metadata"] = json.loads(m_file.read_text(encoding="utf-8"))
                break
            except Exception:
                pass

    t_file = catalog_dir / "triage_indicators.json"
    if t_file.is_file():
        try:
            t_data = json.loads(t_file.read_text(encoding="utf-8"))
            if isinstance(t_data, dict) and "indicators" in t_data:
                out["indicators"] = t_data["indicators"]
            elif isinstance(t_data, list):
                out["indicators"] = t_data
        except Exception:
            pass

    s_file = catalog_dir / "strings.json"
    if s_file.is_file():
        try:
            s_data = json.loads(s_file.read_text(encoding="utf-8"))
            if isinstance(s_data, dict):
                s_data = s_data.get("strings", [])
            ip_re = re.compile(r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$")
            domain_re = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$")
            seen_net = set()
            for item in (s_data if isinstance(s_data, list) else []):
                val = str((item.get("value") or item.get("text") or "") if isinstance(item, dict) else item).strip()
                if not val or len(val) < 4:
                    continue
                lower = val.lower()
                if lower.startswith(("http://", "https://")):
                    if val not in seen_net:
                        seen_net.add(val)
                        out["network_indicators"].append(val)
                elif ip_re.match(val) and not val.startswith(("127.", "0.", "255.")):
                    if val not in seen_net:
                        seen_net.add(val)
                        out["network_indicators"].append(val)
                elif domain_re.match(val) and not val.endswith((".exe", ".dll", ".sys", ".txt", ".json", ".xml", ".pdb")):
                    if val not in seen_net:
                        seen_net.add(val)
                        out["network_indicators"].append(val)
        except Exception:
            pass

    i_file = catalog_dir / "imports.json"
    if i_file.is_file():
        try:
            i_data = json.loads(i_file.read_text(encoding="utf-8"))
            if isinstance(i_data, dict):
                i_data = i_data.get("imports") or [{**x, "name": x.get("function")} for x in i_data.get("pinvoke_imports") or [] if isinstance(x, dict)] or [
                    item for group in (i_data.get("by_capability") or {}).values()
                    if isinstance(group, list) for item in group
                ]
            if isinstance(i_data, list):
                out["imports"] = list(dict.fromkeys(
                    f"{x.get('library') or x.get('module') or 'unknown'}!{x['name']}"
                    for x in i_data if isinstance(x, dict) and x.get("name")
                ))[:40]
        except Exception:
            pass

    rep_candidate = result.get("workspace_analysis_report")
    rep_file = Path(rep_candidate) if rep_candidate and Path(rep_candidate).is_file() else (ws_path.parent / "report" / "report.md")
    if rep_file.is_file():
        try:
            text = rep_file.read_text(encoding="utf-8")
            lines = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")]
            out["report_summary"] = " ".join(lines)[:400]
        except Exception:
            pass

    attr_file = ws_path / "threat_attribution_result.md"
    if not attr_file.is_file():
        attr_file = ws_path.parent / "report" / "threat_attribution_result.md"
    if attr_file.is_file():
        try:
            out["threat_attribution"] = attr_file.read_text(encoding="utf-8")
        except Exception:
            pass

    return out


def case_evidence(job_id: str, sample_index: int = 0) -> Dict[str, Any]:
    job = get_job(job_id)
    samples = job.get("samples") or []
    if not (0 <= sample_index < len(samples)):
        raise ValueError("Binary Lab sample index is invalid.")
    sample = samples[sample_index]
    sha256 = str(sample.get("sha256") or "").lower()
    if not re.fullmatch(r"[0-9a-f]{64}", sha256):
        raise ValueError("This sample has no verified SHA-256.")
    folder = sample_output(job, sample_index)
    catalogs = _load_sample_catalogs(str(folder), {}) if folder else {}
    provenance = {"job_id": job_id, "sample_index": sample_index, "sha256": sha256}
    observations = []

    def add(kind, value, statement, confidence, catalog=None):
        if value:
            observations.append({
                "type": kind, "value": value, "statement": statement, "confidence": confidence,
                "provenance": {**provenance, "catalog": catalog},
            })

    add("sample", sample.get("name"), "Sample recorded by Binary Lab.", "observed")
    for value in catalogs.get("imports", []):
        add("import", value, "Import recorded in static analysis.", "observed", "imports.json")
    for value in catalogs.get("network_indicators", [])[:40]:
        # Bare dotted strings can be filenames. Retain only explicit URL and IP forms.
        if value.lower().startswith(("http://", "https://")):
            add("url", value, "URL string in the sample. Network activity was not observed.", "candidate", "strings.json")
        elif re.fullmatch(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", value):
            add("ip", value, "IP string in the sample. Network activity was not observed.", "candidate", "strings.json")
    return {"sha256": sha256, "observations": observations}


def create_case(job_id: str, sample_index: int = 0, selected=None) -> Dict[str, Any]:
    preview = case_evidence(job_id, sample_index)
    observations = preview["observations"]
    if selected is not None:
        observations = [item for index, item in enumerate(observations) if index in selected]
    sha256 = preview["sha256"]
    context = {
        "page": "hash",
        "query": {"value": sha256},
        "providers": [{"provider": "binary_lab", "status": "findings_or_context", "count": 1, "error": ""}],
        "artifacts": [{"type": "hash", "value": sha256, "sources": ["binary_lab"]}],
    }
    return ai_case_service.sync_case_from_context(
        context, note="Imported structured Binary Lab evidence.", observations=observations,
    )


create_case_from_job = create_case

