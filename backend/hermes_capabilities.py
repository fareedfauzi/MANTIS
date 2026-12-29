"""A small manifest of what this Hermes connection can do. It says what was measured, what somebody stated, and what nobody knows.

A tool that exists is not a tool that works: "installed" and "validated" are different states. Host names, users, paths and other software are never collected.
"""
import platform
from pathlib import Path
from typing import Any, Dict, List, Optional

import hermes_connector as hermes
import hermes_skills

SYSTEM_NAMES = {"linux": "Linux", "windows": "Windows", "wsl": "WSL (Linux on Windows)", "macos": "macOS"}
TOOL_STATES = {"validated": "Validated", "installed": "Installed, not validated", "manual_only": "Manual use only", "unavailable": "Not available", "unsupported": "Not supported"}
_LICENSED = {"ida"}


def local_system(system: Optional[str] = None, release: Optional[str] = None, machine: Optional[str] = None) -> Dict[str, str]:
    """System of the computer that runs MANTIS. WSL counts as its own environment, because its programs are Linux programs on a Windows host."""
    system = (system if system is not None else platform.system()).lower()
    if release is None:
        try:
            release = Path("/proc/version").read_text(encoding="utf-8", errors="replace")[:300] if system == "linux" else ""
        except OSError:
            release = ""
    name = "wsl" if system == "linux" and "microsoft" in release.lower() else {"linux": "linux", "windows": "windows", "darwin": "macos"}.get(system, "")
    return {"system": name, "label": SYSTEM_NAMES.get(name, "Unknown"), "architecture": (machine if machine is not None else platform.machine())[:20], "known_from": "measured"}


def runtime(status: Dict[str, Any], stated: str = "", here: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """System on which Hermes runs. It can differ from the one of MANTIS."""
    if status.get("connection") != "server":
        return {**(here or local_system()), "location": "this_computer"}
    if stated in SYSTEM_NAMES:
        return {"system": stated, "label": SYSTEM_NAMES[stated], "architecture": "", "known_from": "stated", "location": "server"}
    return {"system": "", "label": "Not reported by Hermes", "architecture": "", "known_from": "unknown", "location": "server"}


def engine_tools(states: Any) -> List[Dict[str, Any]]:
    """The analysis engines of MANTIS. MANTIS runs them itself, before Hermes sees any evidence."""
    out = []
    for row in states if isinstance(states, list) else ():
        if not isinstance(row, dict) or not isinstance(row.get("label"), str):
            continue
        state = {"verified": "validated", "detected": "installed", "configured": "installed"}.get(str(row.get("state")), "unavailable")
        out.append({"name": row["label"][:60], "state": state, "runs_on": "mantis", "licensed": row.get("id") in _LICENSED,
                    "text": {"validated": "Its results can be used as evidence.", "installed": "Run its check in Settings, Analysis Tools before you rely on it."}.get(
                        state, "Needs its own license. Analyses continue without it." if row.get("id") in _LICENSED else "Optional. Analyses continue without it.")})
    return out


def _names(value: Any) -> List[str]:
    return [item[:64] for item in value[:200] if isinstance(item, str)] if isinstance(value, list) else []


def build(status: Dict[str, Any], check: Any, skills: List[Dict[str, Any]], engines: Any, *, stated: str = "", extra: Any = (), here: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """The manifest from separate facts. Missing or malformed parts become "unknown" or "unavailable", never "available"."""
    check = check if isinstance(check, dict) else {}
    server = status.get("connection") == "server"
    connected = status.get("can_run") is True
    ready = [row for row in skills if isinstance(row, dict) and row.get("usable") is True]
    complete = bool(skills) and len(ready) == len(skills)
    preload = server or check.get("preload") is True
    tools = engine_tools(engines)
    tools += [{"name": name, "state": "unsupported", "runs_on": "hermes", "licensed": False, "text": "MANTIS starts its analyses without tools, so this toolset is not used."} for name in _names(check.get("toolsets"))[:20]]
    tools += [{"name": row["name"], "state": "manual_only", "runs_on": "hermes", "licensed": False, "text": "Your own skill. MANTIS can add its instructions to a run, but scripts and programs that it names do not start."}
              for row in extra if isinstance(row, dict) and isinstance(row.get("name"), str)]
    validated = [tool["name"] for tool in tools if tool["runs_on"] == "mantis" and tool["state"] == "validated"]
    basic = connected and complete and preload
    why = "" if basic else status.get("text") if not connected else "This Hermes version cannot load skills for a single request. Update Hermes." if not preload else "A MANTIS skill is missing or not usable. Check the installation."
    levels = [
        {"id": "basic", "label": "Basic", "state": "available" if basic else "unavailable", "text": "Hermes interprets evidence that MANTIS already has." if basic else str(why or "Hermes is not connected.")},
        {"id": "enhanced", "label": "Enhanced", "state": "available" if basic and validated else "unavailable",
         "text": f"Adds code, strings and imports from {', '.join(validated)}, which MANTIS runs itself." if basic and validated else "Needs Basic and a validated analysis engine in Settings, Analysis Tools."},
        {"id": "advanced", "label": "Advanced", "state": "unsupported", "text": "Specialized tools on the Hermes host, such as debuggers or a Linux reversing toolkit. MANTIS does not start them. Use them yourself and add the result as a note."},
    ]
    return {"schema": 1, "mantis": here or local_system(), "hermes": {**runtime(status, stated, here), "version": str(status.get("version") or "")[:40], "state": str(status.get("state") or "unavailable")},
            "operations": {"skills": "loaded by Hermes" if not server else "sent with the request", "cancel": connected, "duplicate_protection": True, "tools": False},
            "skills": skills, "server_skills": sorted(set(_names(check.get("skills"))) & set(hermes_skills.NAMES)), "tools": tools, "levels": levels}


def manifest() -> Dict[str, Any]:
    saved, status = hermes.settings(), hermes.status()
    local = saved["connection"] == "local"
    try:
        import analysis_engines
        engines = analysis_engines.states()
    except Exception:
        engines = []
    try:
        skills, extra = hermes_skills.states(local), hermes_skills.extra() if local else []
    except hermes.HermesError:
        skills, extra = [], []
    checked = saved["check"] if status.get("checked_at") else {}
    return {**build(status, checked, skills, engines, stated=saved["server"]["system"], extra=extra), "extra_skills": extra}
