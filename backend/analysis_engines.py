"""Readiness of the analysis engines (IDA Pro, Ghidra, GoReSym, ILSpyCmd).

Finding a program on disk says nothing about whether it runs without a window, has a licence or finds its runtime.
So an engine is "verified" only after an administrator ran the check and the program answered. The result counts
for that program file: a changed path or a changed file needs a new check.
"""
from __future__ import annotations

import functools
import json
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import binary_lab
import deployment_config
from omni_idb.config import resolve_ghidra_headless
from omni_idb.dotnet_export import _tool_cache_dir
from omni_idb.ghidra_export import _run_cancellable

CHECKS_PATH = Path(deployment_config.TOOLS_DIR) / "engine-checks.json"
ENGINES: Dict[str, Dict[str, Any]] = {
    "ida": {"label": "IDA Pro", "use": "Native code, decompiler and AI naming", "timeout": 180,
            "programs": ("idat64", "idat", "ida64", "ida"), "wrong": "Choose the IDA Pro folder, or its idat program."},
    "ghidra": {"label": "Ghidra", "use": "Native code and decompiler", "timeout": 300,
               "programs": (), "wrong": "Choose the Ghidra folder, or support/analyzeHeadless in it."},
    "ilspycmd": {"label": "ILSpyCmd", "use": ".NET decompiler", "timeout": 60,
                 "programs": ("ilspycmd",), "wrong": "Choose the ilspycmd program or its folder."},
    "goresym": {"label": "GoReSym", "use": "Go symbols, optional", "timeout": 60,
                "programs": ("GoReSym", "goresym"), "wrong": "Choose the GoReSym program or its folder."},
}
_lock = threading.Lock()
_running: set[str] = set()


def _program(engine: str, path: str) -> Optional[Path]:
    """The program that a path stands for: the file itself, or the one in the folder. None when it is something else."""
    target = Path(str(path or "").strip().strip("\"'")).expanduser()
    if engine == "ghidra":
        return resolve_ghidra_headless(target)
    names = ENGINES[engine]["programs"]
    suffixes = {"", ".exe", ".dll"} if engine == "ilspycmd" else {"", ".exe"}
    if target.is_dir():
        found = (target / f"{name}{suffix}" for name in names for suffix in (".exe", "", ".dll") if suffix in suffixes)
        return next((item for item in found if item.is_file()), None)
    known = {name.lower() for name in names}
    return target if target.is_file() and target.stem.lower() in known and target.suffix.lower() in suffixes else None


def _located(engine: str, settings: Optional[Dict[str, Any]] = None) -> tuple[str, str]:
    """(path, source) as an analysis would use it. Source: saved, environment or detected."""
    key = f"{engine}_path"
    saved = str((binary_lab._read_json(binary_lab.SETTINGS_PATH, {}) or {}).get(key) or "").strip()
    if saved:
        return saved, "saved"
    path = str((settings or binary_lab.get_engine_settings()).get(key) or "")
    if not path and engine == "ilspycmd":
        cached = _tool_cache_dir() / "tools" / "net8.0" / "any" / "ilspycmd.dll"
        path = str(cached) if cached.is_file() else ""
    if not path:
        return "", ""
    found = deployment_config.find_tool_binary(engine)
    named = found["source"].startswith("env:") and os.path.normcase(found["path"]) == os.path.normcase(os.path.abspath(path))
    return path, "environment" if named else "detected"


def _stamp(program: Path) -> List[Any]:
    stat = program.stat()
    return [os.path.normcase(str(program.resolve())), stat.st_size, int(stat.st_mtime)]


def _checks() -> Dict[str, Any]:
    try:
        saved = json.loads(CHECKS_PATH.read_text(encoding="utf-8"))
        return saved if isinstance(saved, dict) else {}
    except (OSError, ValueError):
        return {}


def state(engine: str, *, host_paths: bool = False, settings: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """not_configured, configured (a path was set), detected (found, never checked), verified or failed."""
    spec = ENGINES[engine]
    path, source = _located(engine, settings)
    program = _program(engine, path) if path else None
    found = {"id": engine, "label": spec["label"], "use": spec["use"], "state": "not_configured", "source": source,
             "checking": engine in _running, "checked_at": None, "detail": ""}
    if not path:
        if engine == "ilspycmd":
            found["detail"] = "Without it, the first .NET analysis downloads ILSpyCmd. That needs .NET 8."
    elif program is None:
        found.update(state="failed", detail="The configured path no longer leads to this program." if not os.path.exists(path) else spec["wrong"])
    else:
        found["state"] = "detected" if source == "detected" else "configured"
        check = _checks().get(engine) or {}
        if check.get("program") == _stamp(program):
            found.update(state="verified" if check.get("ok") else "failed", detail=check.get("detail") or "", checked_at=check.get("checked_at"))
    if host_paths:
        found["path"] = path
    return found


def states(*, host_paths: bool = False) -> List[Dict[str, Any]]:
    settings = binary_lab.get_engine_settings()  # the search takes time, so it runs once for all
    return [state(engine, host_paths=host_paths, settings=settings) for engine in ENGINES]


@functools.lru_cache(maxsize=1)
def _folders(_period: int) -> Optional[re.Pattern]:
    settings, out = binary_lab.get_engine_settings(), {str(Path.home())}
    for engine in ENGINES:
        program = _program(engine, _located(engine, settings)[0])
        if program is not None:
            out.add(str(program.parent))
    # The logs of the engines mix both separators in one path.
    parts = [r"[\\/]+".join(map(re.escape, re.split(r"[\\/]+", folder.rstrip("\\/")))) for folder in sorted(out, key=len, reverse=True) if len(folder) > 3]
    return re.compile("(?:" + "|".join(parts) + ")", re.I if os.name == "nt" else 0) if parts else None


def folders() -> Optional[re.Pattern]:
    """Finds the folders of the engines and of the account on this host, for texts that an analyst of a Team Server may read. The search takes time, so it runs once in five minutes."""
    return _folders(int(time.time() // 300))


def set_path(engine: str, path: str) -> None:
    """Saves where the program is. An empty path goes back to automatic detection."""
    path = str(path or "").strip().strip("\"'")
    if path:
        program = _program(engine, path)
        if program is None:
            raise ValueError(f"{ENGINES[engine]['label']} was not found there. {ENGINES[engine]['wrong']}")
        path = str(program.resolve())
    binary_lab.save_engine_path(f"{engine}_path", path)
    _folders.cache_clear()


def _command(engine: str, program: Path) -> List[str]:
    if program.suffix.lower() != ".dll":
        return [str(program)]
    dotnet = shutil.which("dotnet")
    if not dotnet:
        raise RuntimeError(".NET 8 is not installed.")
    return [dotnet, str(program)]


def _probe(engine: str, program: Path) -> str:
    """Runs the program once the way an analysis does, on a few harmless bytes. Returns what was shown, or raises."""
    timeout = ENGINES[engine]["timeout"]
    with tempfile.TemporaryDirectory(prefix="mantis-engine-", ignore_cleanup_errors=True) as name:
        folder = Path(name)
        blank = folder / "check.bin"
        blank.write_bytes(b"\x55\x89\xe5\x31\xc0\x5d\xc3" + b"\x90" * 57)  # push ebp; mov ebp, esp; xor eax, eax; pop ebp; ret
        command = _command(engine, program)
        if engine == "goresym":
            output = _run(command + ["-h"], folder, timeout, any_code=True)
            if "pclntab" not in output.lower() and "goresym" not in output.lower():
                raise RuntimeError("The program did not answer like GoReSym.")
            return "The program started and answered."
        if engine == "ilspycmd":
            version = re.search(r"\d+\.\d+[\w.+-]*", _run(command + ["--version"], folder, timeout))
            if not version:
                raise RuntimeError("The program did not report a version.")
            return f"Version {version[0][:40]} started and answered."
        if engine == "ghidra":
            output = _run(command + [str(folder), "check", "-import", str(blank), "-loader", "BinaryLoader", "-processor",
                                     "x86:LE:32:default", "-noanalysis", "-deleteProject"], folder, timeout)
            if "import succeeded" not in output.lower():
                raise RuntimeError("Ghidra started, but it did not import the test file.")
            return "Ghidra imported a test file without a window."
        _run(command + ["-A", "-B", f"-L{folder / 'ida.log'}", str(blank)], folder, timeout)
        if not any(folder.glob("check*.i64")) and not any(folder.glob("check*.idb")):
            raise RuntimeError("IDA ended without a database. Start it once by hand to check the licence.")
        return "IDA analyzed a test file without a window."


def _run(command: List[str], folder: Path, timeout: int, any_code: bool = False) -> str:
    try:
        return _run_cancellable(command, cwd=folder, timeout=timeout).stdout
    except TimeoutError:
        raise RuntimeError(f"The program did not finish within {timeout} seconds.") from None
    except OSError as exc:
        raise RuntimeError(f"The program could not be started ({exc.strerror or 'error'}).") from None
    except RuntimeError as exc:
        text = str(exc)
        if any_code:
            return text
        code = re.search(r"exit code (-?\d+)", text)
        raise RuntimeError(f"The program ended with error {code[1]}." if code else "The program ended with an error.") from None


def _check(engine: str, program: Path) -> None:
    result: Dict[str, Any] = {"ok": False, "detail": "The check could not be completed."}
    try:
        stamp = _stamp(program)
        try:
            result = {"ok": True, "detail": _probe(engine, program)}
        except RuntimeError as exc:
            result = {"ok": False, "detail": str(exc)}
        with _lock:
            saved = {**_checks(), engine: {**result, "program": stamp, "checked_at": time.time()}}
            CHECKS_PATH.parent.mkdir(parents=True, exist_ok=True)
            binary_lab._write_json(CHECKS_PATH, saved)
    finally:
        with _lock:
            _running.discard(engine)


def start_check(engine: str, *, wait: bool = False) -> None:
    """Checks one engine in the background. Raises ValueError when there is nothing to check."""
    path, _ = _located(engine)
    program = _program(engine, path) if path else None
    if program is None:
        raise ValueError(f"{ENGINES[engine]['label']} is not set up, so there is nothing to check.")
    with _lock:
        if engine in _running:
            return
        _running.add(engine)
    thread = threading.Thread(target=_check, args=(engine, program), daemon=True, name=f"engine-check-{engine}")
    thread.start()
    if wait:
        thread.join()
