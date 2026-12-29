"""Optional connection to a Hermes Agent that the user installed. MANTIS never installs, updates or changes that installation.

Boundaries:
- Hermes runs with a home folder of its own (backend/data/hermes/home or MANTIS_HERMES_HOME). It never uses a personal home or
  profile. A profile below the personal home would not be enough: Hermes lets it fall back to the logins of the default profile.
- A run gets no tools. The toolset below contains none, Hermes refuses unknown toolsets, the configuration blocks the others,
  and MANTIS stops a run that reports the use of a tool.
- Hermes does the work in a gateway process that it starts for this home, outside of our process tree. Ending the command does
  not end the work, so a cancelled or late run also stops that gateway.
- The environment is an allowlist: no key of MANTIS reaches Hermes. MANTIS never opens .env or auth.json of the Hermes home.
- Hermes stores each conversation. MANTIS removes it after the run. A copy of the answer can stay in the Hermes home until Hermes clears it.

Instead of the program on this computer, an administrator can select a Hermes API server (hermes_remote.py).
"""
import hashlib
import json
import logging
import os
import re
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence

import yaml

from agent_redaction import redact
from ai_providers.cli_exec import _is_executable_file, _is_windows, _kill_process_tree

logger = logging.getLogger("mantis.hermes")

DATA_DIR = Path(__file__).resolve().parent / "data" / "hermes"
TESTED_VERSION = "1.1.2"
NO_TOOLS = "context_engine"  # a documented toolset without tools
REQUIRED_FLAGS = ("--query-file", "--format", "stream-json", "--toolsets", "--ignore-rules", "--max-turns", "--source")
RUN_TIMEOUT_S = 180
MAX_OUTPUT_CHARS = 1_000_000
_PROBE_TIMEOUT_S = 40
_STOP_TIMEOUT_S = 40

# Applied before every run. The user adds the model with Hermes itself, and those entries stay.
RESTRICTIONS: Dict[str, Any] = {
    "security": {"allow_lazy_installs": False},
    "memory": {"memory_enabled": False, "user_profile_enabled": False},
    "approvals": {"mode": "manual", "single_query_mode": "deny"},
    "hooks_auto_accept": False,
    "kanban": {"dispatch_in_gateway": False},
    "gateway": {"unmanaged_idle_exit_seconds": 30},
    "auxiliary": {"title_generation": {"enabled": False}},  # otherwise every run sends its text to the model a second time
    # Without the next line, Hermes sends the same evidence up to nine times in each of six rounds while a provider is overloaded, and waits up to six hours for a lost network.
    "agent": {"api_max_retries": 1, "auto_recovery_cycles": 0, "offline_wait_minutes": 0,
              "max_turns": 2, "disabled_toolsets": [
        "terminal", "file", "code_execution", "browser", "web", "search", "vision", "image_gen", "video_gen", "tts", "skills", "memory",
        "session_search", "todo", "delegation", "cronjob", "kanban", "computer_use", "connections", "clarify", "project", "x_search", "homeassistant"]},
}
_ENVIRONMENT = frozenset((
    "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "APPDATA",
    "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "USERNAME", "USER", "LOGNAME", "LANG", "LC_ALL", "TZ",
    "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "XDG_RUNTIME_DIR", "SSL_CERT_FILE", "SSL_CERT_DIR", "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"))

SYSTEMS = ("linux", "windows", "wsl", "macos")  # of a server, as the administrator states it: Hermes does not report it
_KEY = "hermes_api_server"  # name in the encrypted store
_LOCK = threading.RLock()
_CHECKING = threading.Lock()


class HermesError(Exception):
    """A failure with a code and a text for the user. It never holds output of Hermes."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message


# ---- Settings --------------------------------------------------------------
def _read(path: Path) -> Dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {}
    except (OSError, ValueError):
        return {}


def write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temp = tempfile.mkstemp(dir=path.parent, prefix=".write-")
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="\n") as file:
            file.write(text)
        for attempt in range(6):
            try:
                os.replace(temp, path)
                return
            except PermissionError:  # another process on Windows has the file open for a moment
                if attempt == 5:
                    raise
                time.sleep(0.05 * (attempt + 1))
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def settings() -> Dict[str, Any]:
    saved = _read(DATA_DIR / "settings.json")
    server = saved.get("server") if isinstance(saved.get("server"), dict) else {}
    return {"enabled": saved.get("enabled") is not False, "path": str(saved.get("path") or ""), "check": saved.get("check") or {}, "last_run": saved.get("last_run") or {},
            "connection": "server" if saved.get("connection") == "server" else "local", "analysts": saved.get("analysts") is True,
            "server": {"url": str(server.get("url") or ""), "system": server.get("system") if server.get("system") in SYSTEMS else "", "allow_http": server.get("allow_http") is True}}


def _save(**changes) -> None:
    with _LOCK:
        write_text(DATA_DIR / "settings.json", json.dumps({**settings(), **changes}, indent=2))


def save_settings(enabled: Optional[bool] = None, path: Optional[str] = None, connection: Optional[str] = None, server: Optional[Dict[str, Any]] = None, analysts: Optional[bool] = None) -> None:
    """`server` holds url, key, system and allow_http. An empty key keeps the saved one, but only for the same address."""
    changes: Dict[str, Any] = {}
    if server is not None:
        import hermes_remote
        old, given = settings()["server"], str(server.get("key") or "").strip()
        url = hermes_remote.validate_url(server.get("url"), server.get("allow_http") is True)
        if given and (len(given) > 512 or not re.fullmatch(r"[\x21-\x7e]+", given)):
            raise ValueError("The key holds characters that a key cannot have.")
        if not given and (url != old["url"] or not server_key()):
            raise ValueError("Enter the key of the Hermes API server (API_SERVER_KEY).")
        system = server.get("system") or ""
        if system and system not in SYSTEMS:
            raise ValueError("Unknown operating system.")
        if given:
            from ai_providers.storage import save_integration_secret
            save_integration_secret(_KEY, given)
        changes["server"] = {"url": url, "system": system, "allow_http": server.get("allow_http") is True}
        if given or url != old["url"]:
            changes.update(check={}, last_run={})
    if connection is not None:
        if connection not in ("local", "server"):
            raise ValueError("Unknown kind of connection.")
        if connection != settings()["connection"]:
            changes.update(connection=connection, check={}, last_run={})
    if analysts is not None:
        changes["analysts"] = bool(analysts)
    if path is not None:
        path = path.strip().strip('"')
        if path:
            _validate_path(path)
        if path != settings()["path"]:
            changes.update(path=path, check={}, last_run={})
    if enabled is not None:
        changes["enabled"] = bool(enabled)
    if changes:
        _save(**changes)


def server_key() -> str:
    from ai_providers.storage import get_integration_secret
    return get_integration_secret(_KEY)


def forget_server() -> None:
    from ai_providers.storage import save_integration_secret
    save_integration_secret(_KEY, "")
    _save(server={}, **({"check": {}, "last_run": {}} if settings()["connection"] == "server" else {}))


def client():
    import hermes_remote
    url, key = settings()["server"]["url"], server_key()
    if not url or not key:
        raise HermesError("configuration_required", "Enter the address and the key of the Hermes API server.")
    return hermes_remote.Client(url, key)


def _validate_path(path: str) -> None:
    """Only a Hermes program. A script file on Windows would pass its arguments through a shell."""
    file = Path(path).expanduser()
    if not file.is_absolute():
        raise ValueError("Enter the full path of the Hermes program.")
    if file.name.lower() not in (("hermes.exe",) if _is_windows() else ("hermes",)):
        raise ValueError(f"The program must be named {'hermes.exe' if _is_windows() else 'hermes'}.")
    if not _is_executable_file(str(file)):
        raise ValueError("There is no Hermes program at this path, or it cannot be started.")


def find_program() -> str:
    """Path of the program without starting it, or ''."""
    chosen = settings()["path"]
    if chosen:
        return str(Path(chosen).expanduser()) if _is_executable_file(str(Path(chosen).expanduser())) else ""
    # Not shutil.which: on Windows it also looks in the current folder.
    name = "hermes.exe" if _is_windows() else "hermes"
    for folder in os.environ.get("PATH", "").split(os.pathsep):
        folder = folder.strip('"')
        if os.path.isabs(folder) and _is_executable_file(os.path.join(folder, name)):
            return os.path.join(folder, name)
    return ""


# ---- Home of MANTIS --------------------------------------------------------
def home_dir() -> Path:
    home = Path(os.environ.get("MANTIS_HERMES_HOME") or DATA_DIR / "home").expanduser().resolve()
    for personal in (Path.home() / ".hermes", Path(os.environ.get("LOCALAPPDATA") or Path.home() / ".hermes") / "hermes"):
        personal = personal.resolve()
        if home == personal or personal in home.parents or home in personal.parents:
            raise HermesError("home_not_allowed", "MANTIS_HERMES_HOME points to your personal Hermes folder. MANTIS needs a folder of its own.")
    return home


def _config() -> Dict[str, Any]:
    path = home_dir() / "config.yaml"
    try:
        value = yaml.safe_load(path.read_text(encoding="utf-8-sig")) if path.is_file() else {}
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        raise HermesError("config_unreadable", "The configuration in the Hermes folder of MANTIS cannot be read. Correct or remove its config.yaml, then check again.") from None
    if value is not None and not isinstance(value, dict):
        raise HermesError("config_unreadable", "The configuration in the Hermes folder of MANTIS is not valid. Correct or remove its config.yaml, then check again.")
    return value or {}


def _merged(value: Any, rules: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(value) if isinstance(value, dict) else {}
    for key, rule in rules.items():
        out[key] = _merged(out.get(key), rule) if isinstance(rule, dict) else rule
    return out


def prepare_home() -> None:
    """Creates the folder and puts the restrictions back, also after the user or Hermes changed the file."""
    home, config = home_dir(), _config()
    try:
        home.mkdir(parents=True, exist_ok=True)
        if not _is_windows():
            os.chmod(home, 0o700)
        wanted = _merged(config, RESTRICTIONS)
        if wanted != config:
            write_text(home / "config.yaml", yaml.safe_dump(wanted, sort_keys=False, allow_unicode=True))
    except OSError:
        raise HermesError("home_not_writable", "MANTIS cannot write to its Hermes folder. Check the permissions and the free space.") from None


def configured_model() -> Dict[str, str]:
    """Provider and model that the user selected with Hermes. No key and no address."""
    model = _config().get("model")
    if not isinstance(model, dict):
        return {}
    provider, name = model.get("provider"), model.get("default")
    if not (isinstance(provider, str) and provider.strip() and provider.strip().lower() != "auto" and isinstance(name, str) and name.strip()):
        return {}
    return {"provider": provider.strip()[:80], "model": name.strip()[:160]}


def environment() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k.upper() in _ENVIRONMENT}
    return {**env, "HERMES_HOME": str(home_dir()), "HERMES_DISABLE_LAZY_INSTALLS": "1", "PYTHONUTF8": "1", "NO_COLOR": "1"}


def setup_command() -> str:
    """The command with which the user selects a provider and model in the folder of MANTIS."""
    home, program = str(home_dir()), settings()["path"]
    if _is_windows():
        quote = lambda text: "'" + text.replace("'", "''") + "'"
        return f"$env:HERMES_HOME = {quote(home)}; {'& ' + quote(program) if program else 'hermes'} model"
    import shlex
    return f"HERMES_HOME={shlex.quote(home)} {shlex.quote(program) if program else 'hermes'} model"


# ---- Discovery and state ---------------------------------------------------
def _argv(program: str, *args: str) -> List[str]:
    return [program, *args]


def _call(program: str, *args: str, timeout: int = _PROBE_TIMEOUT_S) -> subprocess.CompletedProcess:
    return subprocess.run(_argv(program, *args), stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout, shell=False, env=environment(), cwd=tempfile.gettempdir())


def _fingerprint(program: str) -> str:
    try:
        stat = os.stat(program)
        return f"{program}|{int(stat.st_mtime)}|{stat.st_size}"
    except OSError:
        return program


def check() -> Dict[str, Any]:
    """Asks the installed Hermes for its version and options. Contacts no model."""
    if not _CHECKING.acquire(blocking=False):
        raise HermesError("busy", "A check is already running.")
    try:
        if not settings()["enabled"]:
            raise HermesError("disabled", "Hermes is turned off in MANTIS.")
        if settings()["connection"] == "server":
            return _check_server()
        program = find_program()
        if not program:
            _save(check={})
            return status()
        prepare_home()
        result: Dict[str, Any] = {"fingerprint": _fingerprint(program), "version": "", "state": "unavailable", "missing": [], "checked_at": now()}
        try:
            shown = _call(program, "--version")
            match = re.search(r"Hermes Agent v?(\d+(?:\.\d+){1,3})", shown.stdout or "")
            if shown.returncode == 0 and match:
                result["version"] = match.group(1)
                chat, stop = _call(program, "chat", "--help"), _call(program, "gateway", "stop", "--help")
                result["missing"] = [flag for flag in REQUIRED_FLAGS if flag not in chat.stdout] + ([] if "--yes" in stop.stdout else ["gateway stop --yes"])
                result["state"] = "incompatible" if result["missing"] else "ok"
                result["preload"] = "--skills" in chat.stdout
                if result["state"] == "ok":
                    import hermes_skills
                    hermes_skills.install()
                    result["local_skills"] = _listed_skills(program)
            elif shown.returncode == 0:
                result["state"] = "incompatible"
        except (OSError, subprocess.SubprocessError) as exc:
            logger.warning("Hermes did not answer the check: %s", type(exc).__name__)
        _save(check=result, last_run={})
        return status()
    finally:
        _CHECKING.release()


def _listed_skills(program: str) -> Optional[List[str]]:
    """Names of the enabled skills that Hermes itself finds in this home and did not bring along. None when it gave no list."""
    try:
        shown = _call(program, "skills", "list", "--source", "local", "--enabled-only")
    except (OSError, subprocess.SubprocessError):
        return None
    if shown.returncode:
        return None
    names = [cells[1].strip() for line in (shown.stdout or "").splitlines() if len(cells := re.split(r"[│|┃]", line)) > 3]
    return [name for name in names if re.fullmatch(r"[a-z0-9][a-z0-9._-]{0,63}", name)][:200]


def _server_fingerprint() -> str:
    return f"{settings()['server']['url']}|{hashlib.sha256(server_key().encode()).hexdigest()[:16]}"


def _check_server() -> Dict[str, Any]:
    import hermes_remote
    try:
        http = client()
    except HermesError:
        _save(check={})
        return status()
    _save(check={**hermes_remote.probe(http.url, http.key), "fingerprint": _server_fingerprint(), "checked_at": now()}, last_run={})
    return status()


_SERVER_STATES = {
    "ok": "", "unavailable": "unavailable", "incompatible": "incompatible", "key_rejected": "configuration_required", "tools_enabled": "configuration_required"}
_STATES = {
    "disabled": ("Turned off", "MANTIS does not start Hermes. All other functions keep working."),
    "not_installed": ("Not installed", "MANTIS found no Hermes program on this computer."),
    "detected": ("Detected", "Hermes is installed. Check whether MANTIS can use it."),
    "incompatible": ("Incompatible version", "This Hermes version lacks options that MANTIS needs."),
    "unavailable": ("Unavailable", "Hermes is installed but did not answer."),
    "configuration_required": ("Configuration required", "Select a provider and model for MANTIS in Hermes."),
    "unverified": ("Ready to verify", "Hermes is configured. Run the connection test."),
    "available": ("Available", "The last connection test succeeded."),
    "execution_failure": ("Execution failed", "The last connection test failed."),
}


def _server_status(saved: Dict[str, Any], details: bool) -> Dict[str, Any]:
    checked, last, server = saved["check"], saved["last_run"], saved["server"]
    state, reason, has_key = "", "", bool(server["url"] and server_key())
    if not saved["enabled"]:
        state = "disabled"
    elif not has_key:
        state, reason = "configuration_required", "Enter the address and the key of the Hermes API server."
    elif checked.get("fingerprint") != _server_fingerprint():
        state, reason, checked = "detected", "The address and the key are saved. Check the connection.", {}
    else:
        state, reason = _SERVER_STATES.get(checked.get("state"), "unavailable"), str(checked.get("reason") or "")
    if not state:
        state = "unverified" if last.get("route") != f"server|{server['url']}" else "available" if last.get("ok") else "execution_failure"
        reason = str(last.get("message") or "") if state == "execution_failure" else "The Hermes server answers. Run the connection test." if state == "unverified" else ""
    label, text = _STATES[state]
    label = {"detected": "Not checked", "unavailable": "Connection unavailable"}.get(state, label)
    out = {"state": state, "label": label, "text": reason or text, "enabled": saved["enabled"], "connection": "server", "installed": has_key, "version": checked.get("version", ""),
           "tested_version": TESTED_VERSION, "checked_at": checked.get("checked_at", ""), "provider": last.get("provider", "") if state == "available" else "", "model": last.get("model", "") if state == "available" else "",
           "verified_at": last.get("at", "") if state == "available" else "", "can_run": state in ("unverified", "available", "execution_failure")}
    if details:
        out.update(server={**server, "has_key": bool(server_key())}, path="", custom_path=saved["path"], home="", setup_command="", problem=checked.get("state", ""))
    return out


def status(details: bool = True) -> Dict[str, Any]:
    """State of the integration. Starts no process. Without `details`, folders, addresses and commands of the server are left out."""
    saved = settings()
    if saved["connection"] == "server":
        return _server_status(saved, details)
    program, checked, last = find_program(), saved["check"], saved["last_run"]
    state, reason, model = "", "", {}
    if not saved["enabled"]:
        state = "disabled"
    elif not program:
        state, reason = "not_installed", "The saved path no longer leads to a Hermes program." if saved["path"] else ""
    elif not checked or checked.get("fingerprint") != _fingerprint(program):
        state, checked = "detected", {}
    elif checked.get("state") != "ok":
        state = "incompatible" if checked.get("state") == "incompatible" else "unavailable"
        if checked.get("missing"):
            reason = f"Missing: {', '.join(checked['missing'])}."
    try:
        home = str(home_dir())
        if not state:
            model = configured_model()
            route = f"{model.get('provider')}|{model.get('model')}"
            if not model:
                state = "configuration_required"
            elif last.get("route") != route:
                state = "unverified"
            else:
                state = "available" if last.get("ok") else "execution_failure"
                reason = "" if last.get("ok") else str(last.get("message") or "")
    except HermesError as exc:
        home = ""
        state, reason = (state, reason) if state in ("disabled", "not_installed") else ("configuration_required", exc.message)
    label, text = _STATES[state]
    out = {"state": state, "label": label, "text": reason or text, "enabled": saved["enabled"], "connection": "local", "installed": bool(program), "version": checked.get("version", ""),
           "tested_version": TESTED_VERSION, "checked_at": checked.get("checked_at", ""), "provider": model.get("provider", ""), "model": model.get("model", ""),
           "verified_at": last.get("at", "") if state == "available" else "", "can_run": state in ("unverified", "available", "execution_failure")}
    if details:
        out.update(path=program, custom_path=saved["path"], home=home, setup_command=setup_command() if home else "", server={**saved["server"], "has_key": bool(server_key())}, problem="")
    return out


def destination() -> str:
    """Where a run goes, in words. The user approves exactly this text."""
    saved = settings()
    if saved["connection"] == "server":
        return f"the Hermes server at {saved['server']['url']}, and from there the provider and model selected on that server"
    model = configured_model()
    return f"Hermes on this computer, and from there the provider {model.get('provider', 'selected in Hermes')} with the model {model.get('model', 'selected in Hermes')}"


def retention() -> List[Dict[str, str]]:
    """What stays where after a run. Only what was verified with Hermes 1.1.2, and no promise about disks or providers."""
    if settings()["connection"] == "server":
        place = {"where": "Hermes server", "text": "MANTIS asks the server to delete the conversation. Remains can stay in its database files and logs, and the request list keeps the answer for about 24 hours. MANTIS cannot check or clear them."}
    else:
        place = {"where": "Hermes on this computer", "text": "MANTIS deletes the conversation after the run. A copy of the answer stays in the Hermes folder of MANTIS until Hermes clears it. This is no secure deletion, so parts can be recoverable from the disk."}
    return [place, {"where": "Model provider", "text": "Receives the full request. How long it keeps requests and answers, and whether it uses them, depends on its terms and your account. MANTIS cannot see or change that."},
            {"where": "MANTIS", "text": "Keeps the result and the evidence that was sent until you delete the analysis."}]


def record_outcome(ok: bool, provider: str, model: str, message: str = "") -> None:
    saved = settings()
    route = f"server|{saved['server']['url']}" if saved["connection"] == "server" else f"{provider}|{model}"
    _save(last_run={"ok": ok, "route": route, "message": message, "at": now(), "provider": provider, "model": model})


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# ---- Execution -------------------------------------------------------------
def stop_gateway() -> bool:
    """Stops the gateway of the MANTIS home, and with it all work that Hermes does there. Other homes are not affected."""
    program = find_program()
    if not program:
        return False
    try:
        return _call(program, "gateway", "stop", "--yes", timeout=_STOP_TIMEOUT_S).returncode == 0
    except (OSError, subprocess.SubprocessError, HermesError) as exc:
        logger.warning("The Hermes gateway of MANTIS could not be stopped: %s", type(exc).__name__)
        return False


def _error_of(result: Dict[str, Any]) -> HermesError:
    """Hermes texts can hold addresses, keys and answers of a provider, so only their kind is passed on."""
    text = str(result.get("error") or result.get("text") or "").lower()
    if re.search(r"\b(401|403)\b|unauthori[sz]ed|invalid.{0,12}key|authentication|credential", text):
        return HermesError("login_rejected", "The provider rejected the login, or Hermes has none for it. Run the setup command again.")
    if re.search(r"\b429\b|rate.?limit|quota|insufficient", text):
        return HermesError("limit_reached", "The provider reports a rate or usage limit. Try again later.")
    if "unknown_skill" in text or "unknown skill" in text:
        return HermesError("skill_unavailable", "Hermes did not find a skill of this request. Check the installation in Settings, Agentic AI.")
    if re.search(r"context.{0,20}(length|window|size)|too (long|large|many tokens)", text):
        return HermesError("too_large", "The evidence is too large for the selected model. Select less, or another model.")
    if re.search(r"\b50[0-4]\b|\b529\b|overloaded|internal server error|service unavailable|connection error|timed? ?out", text):
        return HermesError("provider_unavailable", "The provider is overloaded or cannot be reached. MANTIS does not repeat the request. Try again later.")
    if re.search(r"gateway", text):
        return HermesError("gateway_failed", "Hermes could not start its background process.")
    return HermesError("run_failed", "Hermes reported an error during the run. Its logs folder has the details.")


def forget_runs() -> bool:
    """Removes the conversations of MANTIS from its Hermes home, also after a cancelled run, and compacts its database so that no submitted evidence stays in it.
    Hermes 1.1.2 keeps a copy of the answers in an internal table until it clears them itself. No command removes them, and MANTIS does not edit that database.
    Hermes also writes the first words of a request to its log. Every request of MANTIS starts with the same fixed sentence, so the log holds no evidence."""
    program = find_program()
    if not program:
        return False
    try:
        # `sessions prune` skips conversations that Hermes regards as open, and those of a finished run stay open. So each one is deleted by its ID.
        listed = _call(program, "sessions", "list", "--source", "tool", "--all", "--limit", "50", timeout=_STOP_TIMEOUT_S)
        found = re.findall(r"\s([A-Za-z0-9][A-Za-z0-9_\-]{15,120})\s*$", listed.stdout or "", re.M)
        delete = lambda name: _call(program, "sessions", "delete", "--yes", name, timeout=_STOP_TIMEOUT_S).returncode == 0
        # After a run that MANTIS ended, Hermes refuses the deletion until its lost turn is discarded.
        done = [delete(name) or _call(program, "sessions", "discard", "--yes", name, timeout=_STOP_TIMEOUT_S).returncode == 0 and delete(name) for name in found]
        stop_gateway()
        return listed.returncode == 0 and all(done) and _call(program, "sessions", "optimize", timeout=_STOP_TIMEOUT_S).returncode == 0
    except (OSError, subprocess.SubprocessError, HermesError) as exc:
        logger.warning("The conversation of a run could not be removed from the Hermes folder of MANTIS: %s", type(exc).__name__)
        return False


def run_prompt(prompt: str, *, cancel: threading.Event, progress: Callable[[str], None], timeout_s: Optional[int] = None, skills: Sequence[str] = (), info: Optional[Dict[str, Any]] = None) -> str:
    """One question to the model through Hermes, without tools. Returns the answer, which is still untrusted text.
    Hermes loads `skills` before the question, and fails when one is not there."""
    program = find_program()
    if not program:
        raise HermesError("not_installed", "The Hermes program was not found.")
    prepare_home()
    limit = timeout_s or RUN_TIMEOUT_S
    command = _argv(program, "chat", "--query-file", "-", "--format", "stream-json", "--toolsets", NO_TOOLS, "--ignore-rules", "--max-turns", "2", "--source", "tool",
                    *(part for name in skills for part in ("--skills", name)))
    result: Dict[str, Any] = {}
    failure: List[HermesError] = []
    with tempfile.TemporaryDirectory(prefix="mantis-hermes-", ignore_cleanup_errors=True) as folder:  # empty, so Hermes finds no project files
        options: Dict[str, Any] = {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)} if _is_windows() else {"start_new_session": True}
        try:
            proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8",
                                    errors="replace", shell=False, cwd=folder, env=environment(), **options)
        except OSError:
            raise HermesError("start_failed", "Hermes could not be started.") from None

        def read() -> None:
            size, answering = 0, False
            while line := proc.stdout.readline(MAX_OUTPUT_CHARS + 1):
                size += len(line)
                if size > MAX_OUTPUT_CHARS:
                    return failure.append(HermesError("output_too_large", "Hermes returned more data than allowed. The run was stopped."))
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                kind = event.get("type") if isinstance(event, dict) else None
                if kind == "tool_use":
                    return failure.append(HermesError("tool_use_blocked", "Hermes tried to use a tool. MANTIS allows none, so the run was stopped."))
                if kind == "text" and not answering:
                    answering = True
                    progress("answering")
                elif kind == "result":
                    result.update(event)

        reader = threading.Thread(target=read, daemon=True, name="hermes-output")
        reader.start()
        deadline = time.monotonic() + limit
        try:
            try:
                proc.stdin.write(prompt)
                proc.stdin.close()
            except OSError:
                pass  # the program ended early, and its result says why
            progress("started")
            while proc.poll() is None and not failure:
                if cancel.is_set():
                    raise HermesError("cancelled", "The run was cancelled.")
                if time.monotonic() >= deadline:
                    raise HermesError("timeout", f"Hermes did not finish within {limit} seconds. The provider may be unreachable.")
                time.sleep(0.1)
            reader.join(timeout=5)
            if failure:
                raise failure[0]
        except BaseException as exc:
            _kill_process_tree(proc)
            if not stop_gateway() and isinstance(exc, HermesError):
                exc.message += " Hermes did not confirm that its background process ended, so the request to the model may continue for a short time."
            raise
        finally:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            reader.join(timeout=2)
            if not reader.is_alive():
                proc.stdout.close()
    if info is not None:
        info["usage"] = usage_of(result.get("tokens"))
    if not result:
        raise HermesError("malformed_output", "Hermes ended without a result that MANTIS can read.")
    if proc.returncode != 0 or result.get("exit_code") != 0 or result.get("error"):
        raise _error_of(result)
    answer = result.get("text")
    if not isinstance(answer, str) or not answer.strip():
        raise HermesError("empty_answer", "The model returned an empty answer.")
    return answer


def usage_of(value: Any) -> Dict[str, Any]:
    """Tokens and cost that Hermes reported. {} when it reported none, because a zero would look like a measurement."""
    value = value if isinstance(value, dict) else {}
    names = {"input": ("input", "input_tokens"), "output": ("output", "output_tokens"), "cache_read": ("cache_read", "cache_read_tokens"), "cache_write": ("cache_write", "cache_write_tokens"),
             "cost_usd": ("actual_cost_usd", "estimated_cost_usd")}
    out = {}
    for key, options in names.items():
        found = next((value[o] for o in options if isinstance(value.get(o), (int, float)) and not isinstance(value.get(o), bool) and 0 < value[o] < 1e9), None)
        if found is not None:
            out[key] = round(float(found), 6) if key == "cost_usd" else int(found)
    return out


def clean(value: Any) -> Any:
    """Removes text that looks like a credential before something is stored or shown."""
    return redact(value)
