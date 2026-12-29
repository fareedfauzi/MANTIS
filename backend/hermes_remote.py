"""Hermes on another host, in WSL or in a container, through its own API server (gateway platform `api_server`).

Only documented routes of that server are used: /health, /v1/capabilities, /v1/skills, /v1/toolsets, /v1/runs with an Idempotency-Key,
its events and stop, and /api/sessions to remove the stored conversation. The server gives a run the tools that its administrator enabled there,
and a request cannot take them away. So MANTIS refuses a server with enabled tools, and stops a run that reports the use of one.
"""
import ipaddress
import json
import logging
import re
import socket
import threading
import time
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import requests

logger = logging.getLogger("mantis.hermes")

REQUIRED = {"run_submission": "starting a run", "run_status": "reading its state", "run_stop": "stopping it"}
CONNECT_S, READ_S = 5, 20
LOST_AFTER_S = 45
MAX_BODY = 2_000_000
_POLL_S = 1.0
_WSL_HOST = ("localhost", "127.0.0.1", "::1")


def _error(code: str, message: str) -> Exception:
    from hermes_connector import HermesError
    return HermesError(code, message)


def _addresses(host: str) -> List[Any]:
    try:
        return [ipaddress.ip_address(host.strip("[]"))]
    except ValueError:
        try:
            return [ipaddress.ip_address(row[4][0].split("%")[0]) for row in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)]
        except (OSError, ValueError, UnicodeError):
            return []


def validate_url(url: str, allow_http: bool = False) -> str:
    """The address without a path. Unencrypted only on this computer, or in a private network after the administrator allowed it."""
    url = str(url or "").strip().rstrip("/")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("The address is not valid. Example: http://127.0.0.1:8642") from None
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host or re.search(r"[\s\\]", url) or port == 0:
        raise ValueError("Enter an address that starts with http:// or https://, for example http://127.0.0.1:8642")
    if parts.username is not None or parts.password is not None or parts.query or parts.fragment:
        raise ValueError("The address must not hold a user name, a key or parameters. Enter the key in its own field.")
    if parts.path not in ("", "/", "/v1"):
        raise ValueError("Enter only the address and the port, without a path.")
    found = _addresses(host)
    if any(ip.is_link_local or ip.is_multicast or ip.is_unspecified for ip in found):
        raise ValueError("This address is reserved and cannot be a Hermes server.")
    if parts.scheme == "http" and not (host in _WSL_HOST or found and all(ip.is_loopback for ip in found)):
        if not found:
            raise ValueError("This host name was not found. Check the address.")
        if not all(ip.is_private for ip in found):
            raise ValueError("Use https:// for a server on the internet. Evidence and the key would travel unencrypted.")
        if not allow_http:
            raise ValueError("This connection is not encrypted. Use https://, or allow an unencrypted connection in your private network.")
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown}{f':{port}' if port else ''}"


class Client:
    def __init__(self, url: str, key: str):
        self.url, self.key = url, key
        self.http = requests.Session()
        host = urlsplit(url).hostname or ""
        if (found := _addresses(host)) and all(ip.is_private for ip in found):
            self.http.trust_env = False  # a proxy cannot reach this computer or this network, and must not see the key

    def call(self, method: str, path: str, *, key: bool = True, timeout: float = READ_S, **options) -> requests.Response:
        headers = {**({"Authorization": f"Bearer {self.key}"} if key else {}), **options.pop("headers", {})}
        response = self.http.request(method, self.url + path, headers=headers, timeout=(CONNECT_S, timeout), allow_redirects=False, stream=True, **options)
        if 300 <= response.status_code < 400:
            response.close()
            raise _error("unexpected_answer", "The server sends MANTIS to another address. Enter the address of the Hermes API server itself.")
        return response

    def json(self, method: str, path: str, **options) -> tuple:
        with self.call(method, path, **options) as response:
            size, parts = 0, []
            for part in response.iter_content(65536):
                size += len(part)
                if size > MAX_BODY:
                    raise _error("output_too_large", "Hermes returned more data than allowed.")
                parts.append(part)
            try:
                value = json.loads(b"".join(parts) or b"{}")
            except (ValueError, RecursionError):
                value = None
            return response.status_code, value if isinstance(value, dict) else {}


def _rows(value: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = value.get("data")
    return [row for row in rows[:500] if isinstance(row, dict) and isinstance(row.get("name"), str)] if isinstance(rows, list) else []


def _enabled_tools(value: Dict[str, Any]) -> List[str]:
    """Names of enabled toolsets that hold tools. An entry that MANTIS cannot read counts as enabled."""
    names = []
    for row in value.get("data") if isinstance(value.get("data"), list) else ():
        if not isinstance(row, dict):
            names.append("unknown")
        elif row.get("enabled") is not False and (not isinstance(row.get("tools"), list) or row["tools"]):
            names.append(str(row.get("name") or "unknown")[:60])
    return sorted(set(names))


TOOLS_TEXT = "The API server of Hermes gives runs tools ({names}). MANTIS analyses need none. In the configuration of that Hermes set platform_toolsets: api_server: [context_engine], restart its gateway, then check again."


def probe(url: str, key: str) -> Dict[str, Any]:
    """Version, features, skills and toolsets of the server. Contacts no model."""
    out: Dict[str, Any] = {"state": "unavailable", "version": "", "reason": "", "missing": [], "features": {}, "skills": [], "toolsets": [], "model_api": False}
    client = Client(url, key)
    try:
        code, health = client.json("GET", "/health", key=False)
        if code != 200 or health.get("platform") != "hermes-agent":
            return {**out, "reason": "A server answered, but it is not the API server of Hermes. Check the address and the port."}
        version = re.match(r"\d+(?:\.\d+){1,3}", str(health.get("version") or ""))
        out["version"] = version.group() if version else ""
        code, caps = client.json("GET", "/v1/capabilities")
        if code in (401, 403):
            return {**out, "state": "key_rejected", "reason": "The Hermes server rejected the key. Enter the value of API_SERVER_KEY of that server."}
        features = caps.get("features") if code == 200 else None
        if not isinstance(features, dict):
            return {**out, "state": "incompatible", "reason": "The Hermes server does not describe its functions. Update Hermes on that host."}
        idempotent = features.get("runs_idempotency")
        out["features"] = {**{name: features.get(name) is True for name in (*REQUIRED, "run_events_sse")}, "runs_idempotency": idempotent is True or isinstance(idempotent, dict) and idempotent.get("supported") is True}
        missing = [text for name, text in REQUIRED.items() if not out["features"][name]] + ([] if out["features"]["runs_idempotency"] else ["protection against duplicate runs"])
        if missing:
            return {**out, "state": "incompatible", "missing": missing, "reason": f"This Hermes server does not support: {', '.join(missing)}."}
        code, skills = client.json("GET", "/v1/skills")
        out["skills"] = [row["name"][:64] for row in _rows(skills)] if code == 200 else []
        code, toolsets = client.json("GET", "/v1/toolsets")
        if code != 200 or not isinstance(toolsets.get("data"), list):
            return {**out, "state": "incompatible", "reason": "The Hermes server does not list its tools, so MANTIS cannot see whether a run would get any."}
        out["toolsets"] = _enabled_tools(toolsets)
        if out["toolsets"]:
            return {**out, "state": "tools_enabled", "reason": TOOLS_TEXT.format(names=", ".join(out["toolsets"][:6]))}
        return {**out, "state": "ok"}
    except requests.exceptions.SSLError:
        return {**out, "reason": "The certificate of the server is not valid for this address."}
    except requests.RequestException:
        return {**out, "reason": "MANTIS cannot reach the Hermes server. Check that its gateway runs, the address, the port and the firewall."}
    except Exception as exc:
        from hermes_connector import HermesError
        if isinstance(exc, HermesError):
            return {**out, "reason": exc.message}
        raise


def _submit(client: Client, body: Dict[str, Any], run_key: str, cancel: threading.Event) -> str:
    """Starts the run once. The same key makes a repeated request return the first run, so a lost answer cannot start a second one."""
    for attempt in range(3):
        if cancel.is_set():
            if attempt == 0:
                raise _error("cancelled", "The run was cancelled.")
            break  # an answer was lost, so nobody knows whether there is a run to stop
        try:
            code, answer = client.json("POST", "/v1/runs", json=body, headers={"Idempotency-Key": run_key})
        except requests.ConnectTimeout:
            raise _error("connection_unavailable", "MANTIS cannot reach the Hermes server. Nothing was sent.") from None
        except requests.RequestException as exc:
            if isinstance(exc, requests.ConnectionError) and attempt == 0 and "refused" in str(exc).lower():
                raise _error("connection_unavailable", "MANTIS cannot reach the Hermes server. Nothing was sent.") from None
            cancel.wait(1 + attempt)
            continue
        run_id = answer.get("run_id")
        if code in (200, 201, 202) and isinstance(run_id, str) and re.fullmatch(r"[A-Za-z0-9_\-]{1,120}", run_id):
            return run_id
        if code in (401, 403):
            raise _error("login_rejected", "The Hermes server rejected the key. Check it in Settings, Agentic AI.")
        if code == 429:
            raise _error("limit_reached", "The Hermes server is busy. Try again later.")
        if code == 413:
            raise _error("too_large", "The evidence is too large for this Hermes server. Select less.")
        raise _error("run_failed", f"The Hermes server refused the run (HTTP {code}).")
    raise _error("status_uncertain", "The connection was lost while the run was sent. It is not known whether Hermes started it, so MANTIS does not send it again by itself.")


def _watch(client: Client, run_id: str, found: Dict[str, Any], stopped: threading.Event) -> None:
    """Reads the events only to notice a tool at once and to show progress. The state of the run comes from polling."""
    try:
        with client.call("GET", f"/v1/runs/{run_id}/events", timeout=60) as response:
            if response.status_code != 200:
                return
            size = 0
            for line in response.iter_lines(chunk_size=1, decode_unicode=False):
                size += len(line)
                if stopped.is_set() or size > MAX_BODY:
                    return
                if not line.startswith(b"data:"):
                    continue
                try:
                    event = json.loads(line[5:])
                except ValueError:
                    continue
                kind = event.get("event") if isinstance(event, dict) else ""
                if isinstance(kind, str) and kind.startswith("tool."):
                    found["tool"] = True
                    return
                if kind == "message.delta":
                    found["answering"] = True
    except Exception:
        return  # polling continues without the events


def stop(client: Client, run_id: str, info: Dict[str, Any]) -> bool:
    """Whether the server confirmed that the run ended. Also learns the session of a run that ended before its first status, so that forget() can remove it."""
    try:
        code, _ = client.json("POST", f"/v1/runs/{run_id}/stop", timeout=10)
        for _ in range(10):
            code, run = client.json("GET", f"/v1/runs/{run_id}", timeout=10)
            info["session_id"] = str(run.get("session_id") or info.get("session_id") or "")[:200]
            if code == 404 or run.get("status") in ("completed", "failed", "cancelled"):
                return True
            time.sleep(0.5)
    except Exception:
        logger.warning("The Hermes server did not confirm that a run was stopped")
    return False


def run_prompt(client: Client, prompt: str, instructions: str, *, run_key: str, cancel: threading.Event, progress: Callable[[str], None], timeout_s: int, info: Dict[str, Any]) -> str:
    """One question through the API server. Returns the answer, which is still untrusted text."""
    from hermes_connector import HermesError, _error_of, usage_of
    try:
        code, toolsets = client.json("GET", "/v1/toolsets")
    except requests.RequestException:
        raise _error("connection_unavailable", "MANTIS cannot reach the Hermes server. Nothing was sent.") from None
    if code in (401, 403):
        raise _error("login_rejected", "The Hermes server rejected the key. Check it in Settings, Agentic AI.")
    names = _enabled_tools(toolsets) if code == 200 and isinstance(toolsets.get("data"), list) else ["unknown"]
    if names:
        raise _error("tools_enabled", TOOLS_TEXT.format(names=", ".join(names[:6])))
    deadline = time.monotonic() + timeout_s
    run_id = _submit(client, {"input": prompt, "instructions": instructions}, run_key, cancel)
    info["remote_run_id"] = run_id
    found: Dict[str, Any] = {}
    stopped = threading.Event()
    threading.Thread(target=_watch, args=(client, run_id, found, stopped), daemon=True, name="hermes-events").start()
    try:
        progress("started")
        answering, seen = False, time.monotonic()
        while True:
            if cancel.is_set():
                raise _error("cancelled", "The run was cancelled.")
            if found.get("tool"):
                raise _error("tool_use_blocked", "Hermes tried to use a tool. MANTIS allows none, so the run was stopped.")
            if time.monotonic() >= deadline:
                raise _error("timeout", f"Hermes did not finish within {timeout_s} seconds. The provider may be unreachable.")
            if found.get("answering") and not answering:
                answering = True
                progress("answering")
            try:
                code, run = client.json("GET", f"/v1/runs/{run_id}")
                lost = code >= 500
            except requests.RequestException:
                lost = True
            if lost:
                if time.monotonic() - seen > LOST_AFTER_S:
                    raise _error("status_uncertain", "The connection to the Hermes server was lost during the run. It may have finished there. MANTIS does not send it again by itself.")
                cancel.wait(_POLL_S)
                continue
            seen = time.monotonic()
            if code != 200:
                raise _error("run_failed", f"The Hermes server no longer knows this run (HTTP {code}).")
            info["session_id"] = str(run.get("session_id") or info.get("session_id") or "")[:200]
            state = run.get("status")
            if state == "completed":
                break
            if state in ("failed", "cancelled"):
                raise _error("run_failed", "The run was stopped on the Hermes server.") if state == "cancelled" else _error_of({"error": run.get("error")})
            cancel.wait(_POLL_S)
        runtime = run.get("runtime") if isinstance(run.get("runtime"), dict) else {}
        info.update(provider=str(runtime.get("provider") or "")[:80], model=str(runtime.get("model") or "")[:160])
        info["usage"] = usage_of(run.get("usage"))
        if _used_tools(client, info["session_id"], info) or found.get("tool"):
            raise _error("tool_use_blocked", "Hermes used a tool during the run. MANTIS allows none, so the answer was discarded.")
        answer = run.get("output")
        if not isinstance(answer, str) or not answer.strip():
            raise _error("empty_answer", "The model returned an empty answer.")
        return answer
    except HermesError as exc:
        if exc.code in ("cancelled", "timeout", "tool_use_blocked", "status_uncertain") and not stop(client, run_id, info):
            exc.message += " The Hermes server did not confirm that the run ended."
        raise
    finally:
        stopped.set()


def _used_tools(client: Client, session_id: str, info: Dict[str, Any]) -> bool:
    """Reads the stored session: whether a tool was called, and the cost, which the run itself does not report."""
    from hermes_connector import usage_of
    if not re.fullmatch(r"[A-Za-z0-9_\-:.]{1,200}", session_id or ""):
        return False
    try:
        code, session = client.json("GET", f"/api/sessions/{session_id}")
    except requests.RequestException:
        return False
    session = session.get("session") if isinstance(session.get("session"), dict) else session
    info["usage"] = {**usage_of(session), **info.get("usage", {})}
    count = session.get("tool_call_count")
    return code == 200 and isinstance(count, int) and count > 0


def forget(client: Client, session_id: str) -> bool:
    """Removes the stored conversation from the server. Its log files are not reachable through the API."""
    if not re.fullmatch(r"[A-Za-z0-9_\-:.]{1,200}", session_id or ""):
        return False
    try:
        code, answer = client.json("DELETE", f"/api/sessions/{session_id}", timeout=15)
        return code == 200 and answer.get("deleted") is True
    except Exception:
        return False
