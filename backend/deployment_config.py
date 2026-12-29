import errno
import os
import platform
import re
import shutil
import logging
import time
from typing import Dict, Any, List, Optional
from pathlib import Path

logger = logging.getLogger("mantis.deployment")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
ROOT_DIR = os.path.dirname(BASE_DIR)
ENV_PATH = os.path.join(ROOT_DIR, ".env")

# Standard server staging and tool paths
TOOLS_DIR = os.path.join(DATA_DIR, "tools")
STAGING_DIR = os.path.join(DATA_DIR, "staging")
WORKSPACE_DIR = os.path.join(DATA_DIR, "workspace")

STAGING_SAMPLES_DIR = os.path.join(STAGING_DIR, "samples")
STAGING_STEALER_DIR = os.path.join(STAGING_DIR, "stealer_logs")

TOOL_DIRS = {
    "ida": os.path.join(TOOLS_DIR, "ida"),
    "ghidra": os.path.join(TOOLS_DIR, "ghidra"),
    "goresym": os.path.join(TOOLS_DIR, "goresym"),
    "ilspycmd": os.path.join(TOOLS_DIR, "ilspycmd"),
}


def load_env_file() -> Dict[str, str]:
    """Parse .env file without external dependencies and populate os.environ."""
    loaded: Dict[str, str] = {}
    if not os.path.exists(ENV_PATH):
        return loaded

    try:
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if k:
                    loaded[k] = v
                    if k not in os.environ:
                        os.environ[k] = v
    except Exception as e:
        logger.warning(f"Error loading .env file: {e}")
    return loaded


# Load environment on module import
load_env_file()


def get_deployment_mode() -> str:
    """Return 'server' or 'workstation' (default: workstation)."""
    mode = os.environ.get("MANTIS_MODE", "").strip().lower()
    if mode in ("server", "team_server", "team", "headless"):
        return "server"
    return "workstation"


def is_server_mode() -> bool:
    """Check if server mode is active."""
    return get_deployment_mode() == "server"


def get_bind_host(mode: Optional[str] = None) -> str:
    """The address MANTIS listens on. MANTIS_HOST decides. Without it a Workstation is reachable from this computer only."""
    return os.environ.get("MANTIS_HOST", "").strip() or ("0.0.0.0" if (mode or get_deployment_mode()) == "server" else "127.0.0.1")


LISTENING: Dict[str, Any] = {}  # host and port as Uvicorn reported them (console_logging.py)


def _env_file_value(name: str) -> str:
    try:
        with open(ENV_PATH, "r", encoding="utf-8") as f:
            values = [line.split("=", 1)[1].strip().strip("\"'") for line in f if line.strip().startswith(f"{name}=")]
        return values[-1] if values else ""
    except OSError:
        return ""


def _os_release() -> str:
    """Python 3.11 and older call Windows 11 "10". The build number tells them apart."""
    release, build = platform.release(), platform.version().rpartition(".")[2]
    return "11" if platform.system() == "Windows" and release == "10" and build.isdigit() and int(build) >= 22000 else release


def get_runtime_info() -> Dict[str, Any]:
    """What runs now, for the Deployment page. `restart_required` names settings in .env that differ from the running process."""
    host, port = LISTENING.get("host") or "", LISTENING.get("port")
    if not host and os.environ.get("MANTIS_HOST", "").strip():  # the launchers pass on what they give to Uvicorn
        host, port = os.environ["MANTIS_HOST"].strip(), os.environ.get("MANTIS_PORT") or None
    pending = []
    saved_mode = _env_file_value("MANTIS_MODE").lower()
    if saved_mode and (saved_mode in ("server", "team_server", "team", "headless")) != is_server_mode():
        pending.append("MANTIS_MODE")
    saved_host = _env_file_value("MANTIS_HOST")
    if saved_host and host and saved_host != host:
        pending.append("MANTIS_HOST")
    return {
        "os": platform.system() or os.name,
        "os_release": _os_release(),
        "host": host,
        "port": int(port) if str(port or "").isdigit() else None,
        "reach": "unknown" if not host else "local" if host in ("localhost", "::1") or host.startswith("127.") else "network",
        "restart_required": pending,
    }


def set_deployment_mode(new_mode: str) -> str:
    """Update MANTIS_MODE in os.environ and persist to .env file."""
    raw = str(new_mode or "").strip().lower()
    if raw in ("server", "team", "team_server"):
        mode = "server"
    elif raw in ("workstation", "local"):
        mode = "workstation"
    else:
        raise ValueError("Invalid deployment mode. Expected 'workstation' or 'server'.")
    os.environ["MANTIS_MODE"] = mode

    lines: List[str] = []
    found = False
    if os.path.exists(ENV_PATH):
        try:
            with open(ENV_PATH, "r", encoding="utf-8") as f:
                lines = f.readlines()
        except Exception:
            lines = []

    new_lines = []
    for line in lines:
        if line.strip().startswith("MANTIS_MODE="):
            new_lines.append(f"MANTIS_MODE={mode}\n")
            found = True
        else:
            new_lines.append(line)

    if not found:
        if new_lines and not new_lines[-1].endswith("\n"):
            new_lines[-1] += "\n"
        new_lines.append(f"\n# Deployment Mode (workstation | server)\nMANTIS_MODE={mode}\n")

    try:
        with open(ENV_PATH, "w", encoding="utf-8") as f:
            f.writelines(new_lines)
    except Exception as e:
        logger.warning(f"Failed to write MANTIS_MODE to .env: {e}")

    # Ensure folders are provisioned if server mode
    if mode == "server":
        ensure_server_directories()

    return mode


def ensure_server_directories() -> Dict[str, str]:
    """Create the standard server directory tree if it does not exist."""
    created = {}
    for path, name in [
        (TOOLS_DIR, "tools_root"),
        (STAGING_DIR, "staging_root"),
        (WORKSPACE_DIR, "workspace"),
        (STAGING_SAMPLES_DIR, "staging_samples"),
        (STAGING_STEALER_DIR, "staging_stealer"),
        (TOOL_DIRS["ida"], "tool_ida"),
        (TOOL_DIRS["ghidra"], "tool_ghidra"),
        (TOOL_DIRS["goresym"], "tool_goresym"),
        (TOOL_DIRS["ilspycmd"], "tool_ilspycmd"),
    ]:
        os.makedirs(path, exist_ok=True)
        created[name] = path

    # Add a README inside staging and tools for team reference
    readme_staging = os.path.join(STAGING_DIR, "README.txt")
    if not os.path.exists(readme_staging):
        try:
            with open(readme_staging, "w", encoding="utf-8") as f:
                f.write(
                    "MANTIS Server Staging Directory\n"
                    "=================================\n\n"
                    "- samples/ : Drop malware binaries (.exe, .bin, .elf, etc.) here.\n"
                    "             They will appear in Malware Analysis and Reverse Engineering Utilities.\n\n"
                    "- stealer_logs/ : Drop credential logs (.zip, .rar, folders) here.\n"
                    "                 They will appear when an administrator adds an evidence source in Stealer Intelligence.\n"
                )
        except Exception:
            pass

    return created


def find_tool_binary(tool_name: str) -> Dict[str, Any]:
    """Auto-detect executable path for a reverse engineering tool."""
    candidates = []
    env_keys = {
        "ida": ["IDA_PATH", "IDAT64_PATH", "IDA64_PATH"],
        "ghidra": ["GHIDRA_PATH", "GHIDRA_HEADLESS_PATH", "GHIDRA_HOME"],
        "goresym": ["GORESYM_PATH"],
        "ilspycmd": ["ILSPYCMD_PATH"],
    }

    # 1. Check environment variables
    for k in env_keys.get(tool_name, []):
        val = os.environ.get(k, "").strip().strip('"')
        if val and os.path.exists(val):
            return {"found": True, "path": os.path.abspath(val), "source": f"env:{k}"}

    # 2. Check dedicated server tools directory
    tool_dir = TOOL_DIRS.get(tool_name)
    if tool_dir and os.path.exists(tool_dir):
        if tool_name == "ida":
            names = ["idat64.exe", "ida64.exe", "idat.exe", "ida.exe", "idat64", "ida64", "idal64", "idat", "ida"]
            for n in names:
                p = os.path.join(tool_dir, n)
                if os.path.isfile(p):
                    return {"found": True, "path": os.path.abspath(p), "source": "server_tools_dir"}
        elif tool_name == "ghidra":
            # Can be root folder containing support/analyzeHeadless or direct batch/binary
            headless_sub = os.path.join(tool_dir, "support", "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")
            if os.path.isfile(headless_sub):
                return {"found": True, "path": os.path.abspath(headless_sub), "source": "server_tools_dir"}
            names = ["analyzeHeadless.bat", "analyzeHeadless", "ghidraRun.bat", "ghidraRun"]
            for n in names:
                p = os.path.join(tool_dir, n)
                if os.path.isfile(p):
                    return {"found": True, "path": os.path.abspath(p), "source": "server_tools_dir"}
        elif tool_name == "goresym":
            names = ["GoReSym.exe", "goresym.exe", "GoReSym", "goresym"]
            for n in names:
                p = os.path.join(tool_dir, n)
                if os.path.isfile(p):
                    return {"found": True, "path": os.path.abspath(p), "source": "server_tools_dir"}
        elif tool_name == "ilspycmd":
            names = ["ilspycmd.exe", "ilspycmd.dll", "ilspycmd"]
            for n in names:
                p = os.path.join(tool_dir, n)
                if os.path.isfile(p):
                    return {"found": True, "path": os.path.abspath(p), "source": "server_tools_dir"}

    # 3. Check system PATH
    which_names = {
        "ida": ["idat64", "ida64", "idat", "ida"],
        "ghidra": ["analyzeHeadless", "ghidraRun"],
        "goresym": ["GoReSym", "goresym"],
        "ilspycmd": ["ilspycmd"],
    }
    for n in which_names.get(tool_name, []):
        w = shutil.which(n)
        if w:
            return {"found": True, "path": os.path.abspath(w), "source": "system_path"}

    return {"found": False, "path": "", "source": "not_found"}


def get_all_tools_status() -> Dict[str, Any]:
    """Return status of all reverse engineering tool binaries."""
    return {
        "ida": find_tool_binary("ida"),
        "ghidra": find_tool_binary("ghidra"),
        "goresym": find_tool_binary("goresym"),
        "ilspycmd": find_tool_binary("ilspycmd"),
    }


STAGING_CATEGORIES = ("samples", "stealer_logs")
_STAGING_REF = re.compile(r"staging:(samples|stealer_logs)/([^/\\\x00-\x1f]{1,255})")
_UNFINISHED = re.compile(r"\.upload-.*\.tmp|.*\.[0-9a-f]{32}\.part")
_WINDOWS_DEVICE = re.compile(r"(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?", re.IGNORECASE)


def _staging_dir(category: str) -> str:
    if category == "samples":
        return STAGING_SAMPLES_DIR
    if category == "stealer_logs":
        return STAGING_STEALER_DIR
    raise ValueError("Invalid staging category. Expected 'samples' or 'stealer_logs'.")


def _staging_listed(name: str) -> bool:
    return not name.startswith(".") and name.lower() != "readme.txt" and not _UNFINISHED.fullmatch(name)


def staging_ref(category: str, name: str) -> str:
    """The name of a shared file for the browser and for later requests. It says nothing about folders of the server."""
    return f"staging:{category}/{name}"


def resolve_staging_ref(ref: str, category: str) -> str:
    """The path of a shared file. Only direct entries of the folder count, also when a link in it points elsewhere."""
    match = _STAGING_REF.fullmatch(str(ref or "").strip())
    if not match or match[1] != category or not _staging_listed(match[2]):
        raise ValueError("This is not a file of the shared storage for this module.")
    root = Path(_staging_dir(category)).resolve()
    path = (root / match[2]).resolve()
    if path.parent != root:
        raise ValueError("This is not a file of the shared storage for this module.")
    if not path.exists():
        raise ValueError(f"'{match[2]}' is no longer in the shared storage. Refresh the list and choose again.")
    return str(path)


def list_staging_items(category: str = "all", *, host_paths: bool = False) -> Dict[str, List[Dict[str, Any]]]:
    """Files and folders of the shared storage. Every response uses this form. `path` is added for administrators only."""
    result: Dict[str, List[Dict[str, Any]]] = {}
    for name in STAGING_CATEGORIES:
        if category not in ("all", name):
            continue
        result[name] = items = []
        try:
            entries = list(os.scandir(_staging_dir(name)))
        except FileNotFoundError:
            continue
        except OSError as e:
            logger.warning("Error scanning shared storage %s: %s", name, e)
            continue
        for entry in entries:
            if not _staging_listed(entry.name):
                continue
            try:
                stat, is_dir = entry.stat(), entry.is_dir()
            except OSError:
                continue
            items.append({
                "ref": staging_ref(name, entry.name),
                "name": entry.name,
                "is_dir": is_dir,
                "size_bytes": 0 if is_dir else stat.st_size,
                "modified": int(stat.st_mtime),
                **({"path": os.path.abspath(entry.path)} if host_paths else {}),
            })
        items.sort(key=lambda x: x["name"].lower())
    return result


class StagingLimitError(ValueError):
    """Raised when a staging upload exceeds the configured maximum byte limit."""


class StagingConflictError(FileExistsError):
    """Raised when a staging upload collides with an existing file."""


def max_staging_upload_bytes() -> int:
    try:
        return max(1024, int(os.environ.get("MANTIS_MAX_STAGING_UPLOAD_BYTES", str(512 * 1024 * 1024))))
    except ValueError:
        return 512 * 1024 * 1024


def _staging_filename(filename: str) -> str:
    name = str(filename or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    if (not name or len(name) > 200 or not _staging_listed(name) or re.search(r'[<>:"|?*\x00-\x1f]', name)
            or name.endswith(".") or _WINDOWS_DEVICE.fullmatch(name)):
        raise ValueError("This file name is reserved or contains characters that a server cannot store. Rename the file.")
    return name


def save_staging_file(category: str, filename: str, file_obj) -> Dict[str, Any]:
    """Save an uploaded file into the staging drop zone with size limits and atomic collision protection."""
    import tempfile

    target_dir = _staging_dir(category)
    safe_name = _staging_filename(filename)
    os.makedirs(target_dir, exist_ok=True)
    dest_path = os.path.join(target_dir, safe_name)
    conflict = StagingConflictError(f"A file named '{safe_name}' already exists. Rename the file before uploading.")
    if os.path.lexists(dest_path):
        raise conflict
    limit = max_staging_upload_bytes()
    size_bytes = 0
    tmp_path = None

    try:
        with tempfile.NamedTemporaryFile(dir=target_dir, prefix=".upload-", suffix=".tmp", delete=False) as f_out:
            tmp_path = f_out.name
            chunks = [bytes(file_obj)] if isinstance(file_obj, (bytes, bytearray)) else iter(lambda: file_obj.read(1024 * 256), b"")
            for chunk in chunks:
                size_bytes += len(chunk)
                if size_bytes > limit:
                    raise StagingLimitError(f"'{safe_name}' is larger than the limit of {limit / 1024 ** 2:,.0f} MB." if limit >= 1024 ** 2 else f"'{safe_name}' is larger than the limit of {limit:,} bytes.")
                f_out.write(chunk)
        try:
            os.link(tmp_path, dest_path)
        except FileExistsError:
            raise conflict from None
        except OSError:  # a file system without hard links
            _publish_copy(tmp_path, dest_path, conflict)
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass

    return {"ref": staging_ref(category, safe_name), "name": safe_name, "category": category, "size_bytes": size_bytes}


def _publish_copy(source: str, target: str, conflict: Exception) -> None:
    try:
        out = open(target, "xb")
    except FileExistsError:
        raise conflict from None
    try:
        with out, open(source, "rb") as f:
            shutil.copyfileobj(f, out)
    except OSError:
        os.remove(target)
        raise


def staging_upload_outcome(category: str, filename: str, file_obj) -> Dict[str, Any]:
    """Saves one file of an upload and reports it. A problem never stops the other files and never shows internals."""
    shown = str(filename or "").replace("\\", "/").rsplit("/", 1)[-1][:200]
    try:
        return {"name": shown, "status": "saved", "http": 200, "detail": "", "item": save_staging_file(category, filename, file_obj)}
    except StagingLimitError as e:
        status, http, detail = "too_large", 413, str(e)
    except StagingConflictError as e:
        status, http, detail = "conflict", 409, str(e)
    except ValueError as e:
        status, http, detail = "invalid", 400, str(e)
    except OSError as e:
        logger.exception("Saving an upload to the shared storage failed")
        status, http, detail = "failed", 500, "The server could not save this file. An administrator finds the reason in the log."
        if e.errno == errno.ENOSPC:
            http, detail = 507, "The server has no free disk space for this file."
    return {"name": shown, "status": status, "http": http, "detail": detail, "item": None}


def remove_unfinished_uploads(older_than_s: int = 3600) -> int:
    """Removes what an interrupted upload left behind. These parts were never listed. Complete files are never touched."""
    removed = 0
    for category in STAGING_CATEGORIES:
        try:
            entries = list(os.scandir(_staging_dir(category)))
        except OSError:
            continue
        for entry in entries:
            try:
                if _UNFINISHED.fullmatch(entry.name) and entry.is_file(follow_symlinks=False) and entry.stat().st_mtime < time.time() - older_than_s:
                    os.remove(entry.path)
                    removed += 1
            except OSError:
                continue
    if removed:
        logger.info("Removed %d unfinished uploads from the shared storage.", removed)
    return removed


def delete_staging_file(category: str, filename: str) -> bool:
    """Delete one entry of the shared storage. A link is removed, never what it points to."""
    name = str(filename or "")
    if name != os.path.basename(name.replace("\\", "/")).strip() or not _staging_listed(name):
        return False
    path = os.path.join(_staging_dir(category), name)
    if os.path.islink(path) or os.path.isfile(path):
        os.remove(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)
    else:
        return False
    return True


def get_deployment_summary() -> Dict[str, Any]:
    """Complete summary of deployment mode, paths, tools, and staging state."""
    mode = get_deployment_mode()
    tools = get_all_tools_status()
    staging = list_staging_items("all", host_paths=True)

    return {
        "mode": mode,
        "is_server": mode == "server",
        "directories": {
            "root": ROOT_DIR,
            "data": DATA_DIR,
            "tools": TOOLS_DIR,
            "staging": STAGING_DIR,
            "workspace": WORKSPACE_DIR,
            "staging_samples": STAGING_SAMPLES_DIR,
            "staging_stealer": STAGING_STEALER_DIR,
        },
        "tools": tools,
        "staging": staging,
        "staging_max_bytes": max_staging_upload_bytes(),
        "runtime": get_runtime_info(),
    }


def get_analyst_summary() -> Dict[str, Any]:
    """The same summary for people who do not administer the server: no folders, addresses or tool paths of the host."""
    return {
        "mode": get_deployment_mode(),
        "is_server": is_server_mode(),
        "tools": {name: {"found": bool(tool.get("found"))} for name, tool in get_all_tools_status().items()},
        "staging": list_staging_items("all"),
        "staging_max_bytes": max_staging_upload_bytes(),
    }


# Auto-provision server directories if started in server mode
if is_server_mode():
    ensure_server_directories()
