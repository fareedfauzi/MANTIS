"""Cross-platform capability-based CLI executable detection and safe subprocess execution.

Design guarantees:
  - Capability-based Windows / Linux / macOS detection (no blanket OS restrictions).
  - Accurate custom executable path validation (never marks nonexistent paths as valid).
  - ZERO automatic permission-bypass flags (no `--dangerously-skip-permissions`, no `--skip-trust`).
  - Safe argument lists (`shell=False`), prompt delivery via stdin where supported to avoid
    Windows 32KB / POSIX ARG_MAX limits.
  - Process-tree termination on timeout or cancellation (POSIX process groups / Windows taskkill).
  - Never fabricates "OK" on empty stdout.
"""
from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ai_providers.errors import AICancelledError, AIProviderError, AITimeoutError
from ai_providers.registry import (
    CATEGORY_CLI,
    ProviderSpec,
    get_provider_spec,
    resolve_provider_id,
)

logger = logging.getLogger("mantis.ai.cli")

_WINDOWS_EXEC_EXTS = (".exe", ".cmd", ".bat", ".com")
_WINDOWS_BATCH_EXTS = (".cmd", ".bat")
_MAX_WINDOWS_ARGV_PROMPT_CHARS = 24000


def _is_windows() -> bool:
    return sys.platform.startswith("win")


def _is_executable_file(path: str) -> bool:
    if not path or not os.path.isfile(path):
        return False
    if _is_windows():
        ext = os.path.splitext(path)[1].lower()
        return ext in _WINDOWS_EXEC_EXTS or os.access(path, os.X_OK)
    return os.access(path, os.X_OK)


def _gh_has_copilot_extension(gh_exe: str) -> bool:
    """Verify `gh` actually has the `copilot` subcommand installed so bare `gh` isn't a false positive."""
    try:
        proc = subprocess.run(
            [gh_exe, "extension", "list"],
            capture_output=True,
            text=True,
            timeout=4,
            shell=False,
        )
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).lower()
        return proc.returncode == 0 and "gh-copilot" in out
    except Exception:
        return False


def _probe_version(exe: str, version_args: Tuple[str, ...] = ("--version",)) -> str:
    try:
        proc = subprocess.run(
            [exe, *version_args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,  # a busy computer needs more than 5 seconds to start a CLI
            shell=False,
        )
        raw = (proc.stdout or proc.stderr or "").strip()
        if not raw:
            return ""
        return raw.splitlines()[0].strip()[:120]
    except Exception:
        return ""


def detect_cli_executable(provider_id: str) -> Optional[str]:
    """Detect an installed executable for a CLI provider on the current OS."""
    spec = get_provider_spec(provider_id, strict=False)
    if not spec or spec.category != CATEGORY_CLI or not spec.cli_spec:
        return None

    candidates = spec.cli_spec.windows_candidates if _is_windows() else spec.cli_spec.posix_candidates
    for item in candidates:
        expanded = os.path.expanduser(item)
        found: Optional[str] = None
        if os.path.isabs(expanded):
            if _is_executable_file(expanded):
                found = expanded
        else:
            resolved = shutil.which(expanded)
            if resolved and _is_executable_file(resolved):
                found = resolved
        if not found:
            continue
        if spec.cli_spec.requires_gh_copilot_check and Path(found).stem.lower() == "gh":
            if not _gh_has_copilot_extension(found):
                continue
        return found
    return None


def validate_cli_executable(
    provider_id: str,
    custom_path: str = "",
    *,
    include_version: bool = False,
) -> Dict[str, Any]:
    """Return accurate executable availability status for a CLI provider.

    Explicitly separates:
      - `executable_found`: bool (whether an executable binary actually exists & is executable)
      - `source`: "custom" | "detected" | "missing" | "invalid_custom"
      - `path`: resolved path if valid, else ""
      - `custom_path`: raw custom path provided
      - `version`: CLI version string if probed
      - `error`: actionable error when missing or invalid
    """
    canonical = resolve_provider_id(provider_id, strict=False)
    spec = get_provider_spec(canonical, strict=False) if canonical else None
    if not spec or spec.category != CATEGORY_CLI or not spec.cli_spec:
        return {
            "provider": canonical or str(provider_id or ""),
            "executable_found": False,
            "source": "not_cli",
            "path": "",
            "detected_path": "",
            "custom_path": custom_path,
            "version": "",
            "error": "Selected provider does not use a CLI executable.",
        }

    detected = detect_cli_executable(spec.id) or ""
    custom = str(custom_path or "").strip()

    if custom:
        if custom.startswith(("http://", "https://")):
            return {
                "provider": spec.id,
                "executable_found": False,
                "source": "invalid_custom",
                "path": "",
                "detected_path": detected,
                "custom_path": custom,
                "version": "",
                "error": "Executable path must be a local binary path or command name, not an HTTP URL.",
            }
        expanded = os.path.expanduser(custom)
        resolved = ""
        if os.path.isabs(expanded):
            if _is_executable_file(expanded):
                resolved = expanded
        else:
            which_path = shutil.which(expanded)
            if which_path and _is_executable_file(which_path):
                resolved = which_path
        if not resolved:
            return {
                "provider": spec.id,
                "executable_found": False,
                "source": "invalid_custom",
                "path": "",
                "detected_path": detected,
                "custom_path": custom,
                "version": "",
                "error": f"Executable not found or not executable: {custom}",
            }
        if spec.cli_spec.requires_gh_copilot_check and Path(resolved).stem.lower() == "gh":
            if not _gh_has_copilot_extension(resolved):
                return {
                    "provider": spec.id,
                    "executable_found": False,
                    "source": "invalid_custom",
                    "path": "",
                    "detected_path": detected,
                    "custom_path": custom,
                    "version": "",
                    "error": "GitHub CLI (`gh`) was found, but the `gh-copilot` extension is not installed.",
                }
        version = _probe_version(resolved, spec.cli_spec.version_args) if include_version else ""
        return {
            "provider": spec.id,
            "executable_found": True,
            "source": "custom",
            "path": resolved,
            "detected_path": detected,
            "custom_path": custom,
            "version": version,
            "error": "",
        }

    if detected:
        version = _probe_version(detected, spec.cli_spec.version_args) if include_version else ""
        return {
            "provider": spec.id,
            "executable_found": True,
            "source": "detected",
            "path": detected,
            "detected_path": detected,
            "custom_path": "",
            "version": version,
            "error": "",
        }

    return {
        "provider": spec.id,
        "executable_found": False,
        "source": "missing",
        "path": "",
        "detected_path": "",
        "custom_path": "",
        "version": "",
        "error": f"{spec.label} executable (`{spec.cli_spec.default_binary}`) was not found on PATH or standard install locations.",
    }


def _kill_process_tree(proc: subprocess.Popen) -> None:
    try:
        if proc.poll() is not None:
            return
        if _is_windows():
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                timeout=5,
                shell=False,
            )
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
                time.sleep(0.2)
                if proc.poll() is None:
                    os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def format_messages_for_cli(messages: List[Dict[str, str]]) -> str:
    system_parts = [str(m.get("content") or "") for m in messages if m.get("role") == "system" and m.get("content")]
    convo_parts = []
    for m in messages:
        role = str(m.get("role") or "user").lower()
        if role == "system":
            continue
        content = str(m.get("content") or "")
        if not content:
            continue
        if role == "assistant":
            convo_parts.append(f"ASSISTANT:\n{content}")
        else:
            convo_parts.append(content)
    sections = []
    if system_parts:
        sections.append("INSTRUCTIONS:\n" + "\n\n".join(system_parts))
    if convo_parts:
        sections.append("INPUT:\n" + "\n\n".join(convo_parts))
    return "\n\n".join(sections).strip()


def build_cli_command(
    spec: ProviderSpec,
    exe: str,
    prompt: str,
    model: str = "",
) -> Tuple[List[str], Optional[str]]:
    """Build safe argv + optional stdin payload for a CLI provider.

    NEVER injects `--dangerously-skip-permissions` or `--skip-trust`.
    Always honors the configured `model` when provided (unless "default"/"auto").
    """
    clean_model = str(model or "").strip()
    pass_model = bool(clean_model and clean_model.lower() not in ("default", "auto"))

    if spec.id == "claude_code":
        cmd = [exe, "-p", "--output-format", "text"]
        if pass_model:
            cmd.extend(["--model", clean_model])
        return cmd, prompt

    if spec.id == "codex_cli":
        cmd = [exe, "exec", "-"]
        if pass_model:
            cmd.extend(["--model", clean_model])
        return cmd, prompt

    def _guard_argv_prompt() -> None:
        if _is_windows():
            if os.path.splitext(exe)[1].lower() in _WINDOWS_BATCH_EXTS:
                raise AIProviderError(
                    f"{spec.label} cannot safely pass prompts via command-line arguments to a Windows .cmd/.bat wrapper. "
                    "Point to a native .exe binary or use a stdin-capable CLI provider (e.g. Claude Code or Codex CLI)."
                )
            if len(prompt) > _MAX_WINDOWS_ARGV_PROMPT_CHARS:
                raise AIProviderError(
                    f"Prompt length ({len(prompt)} chars) exceeds safe Windows command-line limits for {spec.label}. "
                    "Shorten the prompt or use a stdin-capable CLI provider."
                )

    if spec.id == "antigravity":
        _guard_argv_prompt()
        cmd = [exe, "--print", prompt, "--output-format", "text", "--disable-slash-commands"]
        if pass_model:
            cmd.extend(["--model", clean_model])
        return cmd, None

    if spec.id == "copilot_cli":
        if Path(exe).stem.lower() == "gh":
            raise AIProviderError(
                "The deprecated 'gh copilot explain' extension is not supported for general AI inference. "
                "Configure the standalone GitHub Copilot CLI binary instead."
            )
        _guard_argv_prompt()
        cmd = [exe, "-p", prompt, "-s"]
        if pass_model:
            cmd.extend(["--model", clean_model])
        return cmd, None

    if spec.id == "opencode":
        _guard_argv_prompt()
        cmd = [exe, "run"]
        if pass_model:
            cmd.extend(["--model", clean_model])
        cmd.append(prompt)
        return cmd, None

    raise AIProviderError(f"Unsupported CLI provider transport: {spec.id}")


def run_cli_inference(
    provider_id: str,
    messages: List[Dict[str, str]],
    *,
    model: str = "",
    executable_path: str = "",
    timeout_seconds: int = 60,
    cwd: Optional[str] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Tuple[str, int]:
    """Execute a CLI AI provider safely with timeout and cooperative process-tree cancellation.

    Returns `(output_text, latency_ms)`.
    """
    spec = get_provider_spec(provider_id, strict=True)
    if spec.category != CATEGORY_CLI or not spec.cli_spec:
        raise AIProviderError(f"{spec.label} is not a CLI provider.")

    validation = validate_cli_executable(spec.id, executable_path, include_version=False)
    if not validation["executable_found"]:
        raise AIProviderError(validation["error"] or f"{spec.label} executable not found.")

    exe = validation["path"]
    prompt = format_messages_for_cli(messages)
    cmd, stdin_data = build_cli_command(spec, exe, prompt, model=model)

    popen_kwargs: Dict[str, Any] = {
        "stdin": subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": False,
        "cwd": cwd or None,
    }
    if _is_windows():
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    started = time.monotonic()
    deadline = started + max(5, int(timeout_seconds or 60))

    try:
        proc = subprocess.Popen(cmd, **popen_kwargs)
    except FileNotFoundError as exc:
        raise AIProviderError(f"{spec.label} executable '{exe}' was not found.") from exc
    except OSError as exc:
        raise AIProviderError(f"Failed to start {spec.label} executable '{exe}': {exc}") from exc

    stdout_chunks: List[str] = []
    stderr_chunks: List[str] = []

    def _reader(stream, sink: List[str]) -> None:
        try:
            data = stream.read()
            if data:
                sink.append(data)
        except Exception:
            pass

    t_out = threading.Thread(target=_reader, args=(proc.stdout, stdout_chunks), daemon=True)
    t_err = threading.Thread(target=_reader, args=(proc.stderr, stderr_chunks), daemon=True)
    t_out.start()
    t_err.start()

    if stdin_data is not None and proc.stdin is not None:
        try:
            proc.stdin.write(stdin_data)
            proc.stdin.close()
        except BrokenPipeError:
            pass
        except Exception:
            try:
                proc.stdin.close()
            except Exception:
                pass

    try:
        while proc.poll() is None:
            if cancel_event is not None and cancel_event.is_set():
                _kill_process_tree(proc)
                raise AICancelledError(f"{spec.label} inference was cancelled.")
            if time.monotonic() >= deadline:
                _kill_process_tree(proc)
                raise AITimeoutError(f"{spec.label} timed out after {int(timeout_seconds)}s.")
            time.sleep(0.1)
    finally:
        t_out.join(timeout=2)
        t_err.join(timeout=2)
        for stream in (proc.stdin, proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    latency_ms = int((time.monotonic() - started) * 1000)
    stdout_text = "".join(stdout_chunks).strip()
    stderr_text = "".join(stderr_chunks).strip()

    if proc.returncode != 0:
        err = (stderr_text or stdout_text or f"exit status {proc.returncode}").strip()
        raise AIProviderError(f"{spec.label} failed (exit {proc.returncode}): {err[:400]}")

    if not stdout_text:
        raise AIProviderError(f"{spec.label} returned an empty response.")

    return stdout_text, latency_ms
