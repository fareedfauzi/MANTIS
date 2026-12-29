"""Runs of the optional Hermes integration: queue, progress, cancellation, results. Tasks are the connection test below, with a fixed and
harmless document, and the analyses of agentic_analysis.py. No request can supply a prompt, a file or a tool.

A run is one JSON record, and its checked result a second file. Both belong to the account that started the run.
"""
import hashlib
import json
import logging
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

import hermes_connector as hermes

logger = logging.getLogger("mantis.hermes")

ACTIVE = frozenset({"queued", "running", "cancelling"})
KEEP_PER_OWNER = 20  # connection tests
KEEP_ANALYSES = 200
MAX_QUEUED = 5
STAGES = ("queued", "starting", "started", "answering", "checking", "finished")

# ---- The connection test ---------------------------------------------------
TASK = "connection_test"
DOCUMENT = """OFFICE PLANT REGISTER
Document ID: PLANTS-001
Fern, reception, 3 pots
Aloe, kitchen, 2 pots
Ivy, meeting room, 4 pots
"""
EXPECTED = {"document_id": "PLANTS-001", "title": "OFFICE PLANT REGISTER", "total_pots": 9, "plants": [
    {"name": "Fern", "place": "reception", "pots": 3}, {"name": "Aloe", "place": "kitchen", "pots": 2}, {"name": "Ivy", "place": "meeting room", "pots": 4}]}


def _prompt(run_id: str) -> str:
    return f"""This is a connection test. Read the document and answer with one JSON object and nothing else. Do not use tools.

Fields:
- run_id: exactly "{run_id}"
- document_id, title: as written in the document
- plants: a list with one object for each plant, in the order of the document: name, place, pots (number)
- total_pots: the sum of all pots (number)

Document:
<document>
{DOCUMENT}</document>
"""


def validate_answer(answer: str, run_id: str) -> Dict[str, Any]:
    """The result, when it has exactly the expected form and agrees with the document. Otherwise a HermesError."""
    text = answer.strip()
    fenced = re.fullmatch(r"```(?:json)?\s*\n(.*?)\n?```", text, re.S)
    try:
        value = json.loads(fenced.group(1) if fenced else text)
    except (ValueError, RecursionError):
        raise hermes.HermesError("malformed_answer", "The model did not answer in the requested format. Try again or select another model.") from None
    if not isinstance(value, dict) or set(value) != {"run_id", *EXPECTED}:
        raise hermes.HermesError("malformed_answer", "The answer does not have the requested fields. Try again or select another model.")
    if value.pop("run_id") != run_id:
        raise hermes.HermesError("wrong_run", "The answer belongs to another run and was discarded.")
    # Compared as text, because True == 1 and 9.0 == 9 in Python
    if json.dumps(value, sort_keys=True) != json.dumps(EXPECTED, sort_keys=True):
        raise hermes.HermesError("wrong_facts", "The answer does not agree with the test document. The connection works, but this model is not reliable enough.")
    return value


@dataclass
class Work:
    """What one run does. `request` gives (question, instructions), `check` turns the answer into the result or raises HermesError."""
    request: Callable[[str], tuple]
    check: Callable[[str, str], Dict[str, Any]]
    timeout_s: Optional[int] = None
    skills: List[str] = field(default_factory=list)


def _connection_test() -> Work:
    return Work(lambda run_id: (_prompt(run_id), ""), lambda answer, run_id: {"run_id": run_id, "task": TASK, "result": validate_answer(answer, run_id)})


# ---- Storage ---------------------------------------------------------------
_LOCK = threading.RLock()
_CANCEL: Dict[str, threading.Event] = {}
_WORK: Dict[str, Work] = {}
_SLOT = threading.Lock()  # one run at a time, because stopping a run stops all work in the Hermes home


def _runs_dir() -> Path:
    return hermes.DATA_DIR / "runs"


def _path(run_id: str) -> Path:
    if not re.fullmatch(r"hr_[a-f0-9]{16}", str(run_id or "")):
        raise KeyError(run_id)
    return _runs_dir() / f"{run_id}.json"


def _load(run_id: str) -> Dict[str, Any]:
    run = hermes._read(_path(run_id))
    if run.get("run_id") != run_id:
        raise KeyError(run_id)
    if run.get("status") in ACTIVE and run_id not in _CANCEL:
        run.update(status="interrupted", finished_at=run.get("finished_at") or hermes.now(), error={"code": "interrupted", "message": "MANTIS was restarted during this run."}, cleanup="unknown")
        _store(run)
    elif run.get("cleanup") == "pending" and run_id not in _CANCEL:
        run["cleanup"] = "unknown"
        _store(run)
    return run


def _store(run: Dict[str, Any]) -> None:
    hermes.write_text(_path(run["run_id"]), json.dumps(run, indent=2, ensure_ascii=False))


def _change(run_id: str, stage: str = "", **changes) -> Dict[str, Any]:
    with _LOCK:
        run = _load(run_id)
        run.update(changes)
        if stage:
            run["stage"] = stage
            run["events"] = [*run["events"], {"at": hermes.now(), "stage": stage}][-20:]
        _store(run)
        return run


def _all() -> List[Dict[str, Any]]:
    folder, out = _runs_dir(), []
    for path in folder.glob("hr_*.json") if folder.is_dir() else ():
        if path.name.endswith(".result.json"):
            continue
        try:
            out.append(_load(path.stem))
        except KeyError:
            continue
    return sorted(out, key=lambda run: (run.get("created_at", ""), run.get("order", 0)), reverse=True)


def _visible(run: Dict[str, Any], user: Dict[str, Any]) -> bool:
    if not (user.get("role") == "admin" or run.get("owner_id") == user.get("id")):
        return False
    case_id = (run.get("target") or {}).get("case_id")
    if not case_id:
        return True
    # A case can become private after the run. Its evidence is then closed here as well.
    import ti_cases
    from agentic_packet import case_actor
    try:
        ti_cases.require_case_access(case_id, *case_actor(user).values())
    except ti_cases.AccessDeniedError:
        return False
    except KeyError:
        pass  # a deleted case: the owner keeps the result
    return True


def get(run_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """A run of this account. KeyError for unknown and for foreign runs, so the two cannot be told apart. Administrators see every run."""
    with _LOCK:
        run = _load(run_id)
    if not _visible(run, user):
        raise KeyError(run_id)
    return public(run)


def recent(user: Dict[str, Any], limit: int = 10, task: str = "", target: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """`target`: only runs whose target has these values."""
    with _LOCK:
        found = [run for run in _all() if (not task or run.get("task") == task) and all((run.get("target") or {}).get(k) == v for k, v in (target or {}).items())]
    out = []
    for run in found:
        if len(out) >= limit:
            break
        if _visible(run, user):
            out.append(public(run))
    return out


def public(run: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in run.items() if k not in ("owner_id", "order")}


def result(run_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """The stored result. A file that changed after the check is not returned."""
    run = get(run_id, user)
    if run["status"] != "completed":
        raise KeyError(run_id)
    try:
        raw = _path(run_id).with_suffix(".result.json").read_bytes()
    except OSError:
        raise KeyError(run_id) from None
    if hashlib.sha256(raw).hexdigest() != run.get("result_sha256"):
        raise hermes.HermesError("result_changed", "The stored result was changed after the run and is not shown.")
    return json.loads(raw)


# ---- Lifecycle -------------------------------------------------------------
def delete(run_id: str, user: Dict[str, Any]) -> None:
    with _LOCK:
        run = _load(run_id)
        if not _visible(run, user):
            raise KeyError(run_id)
        if run["status"] in ACTIVE:
            raise hermes.HermesError("busy", "Cancel the run before you delete it.")
        _remove(run_id)


def _remove(run_id: str) -> None:
    _path(run_id).unlink(missing_ok=True)
    _path(run_id).with_suffix(".result.json").unlink(missing_ok=True)


def start(user: Dict[str, Any], task: str = TASK, work: Optional[Work] = None, record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    work, record = work or _connection_test(), record or {}
    state = hermes.status()
    if not state["can_run"]:
        raise hermes.HermesError(state["state"], state["text"])
    with _LOCK:
        active = [run for run in _all() if run["status"] in ACTIVE]
        if any(run["owner_id"] == user["id"] and run.get("task") == task and (run.get("target") or {}) == (record.get("target") or {}) for run in active):
            raise hermes.HermesError("busy", "You already have a connection test in progress." if task == TASK else "You already have an analysis of this in progress.")
        if len(active) >= MAX_QUEUED:
            raise hermes.HermesError("busy", "Too many runs are waiting. Try again later.")
        run_id = f"hr_{secrets.token_hex(8)}"
        run = {**record, "run_id": run_id, "task": task, "connection": state["connection"], "owner_id": user["id"], "owner": user.get("username", ""), "status": "queued", "stage": "queued", "created_at": hermes.now(),
               "order": time.time_ns(), "started_at": "", "finished_at": "", "hermes_version": state["version"], "provider": state["provider"], "model": state["model"],
               "timeout_s": work.timeout_s or hermes.RUN_TIMEOUT_S, "events": [{"at": hermes.now(), "stage": "queued"}], "error": None, "result_sha256": ""}
        _CANCEL[run_id], _WORK[run_id] = threading.Event(), work
        try:
            _store(run)
            threading.Thread(target=_work, args=(run_id,), daemon=True, name=f"hermes-{run_id}").start()
        except BaseException:
            _CANCEL.pop(run_id, None)
            _WORK.pop(run_id, None)
            raise
        _prune(user["id"])
    return public(run)


def _prune(owner_id: str) -> None:
    ended = [r for r in _all() if r.get("owner_id") == owner_id and r["status"] not in ACTIVE]
    for run in [r for r in ended if r.get("task") == TASK][KEEP_PER_OWNER:] + [r for r in ended if r.get("task") != TASK][KEEP_ANALYSES:]:
        _remove(run["run_id"])


def _ask(run_id: str, work: Work, cancel: threading.Event, info: Dict[str, Any]) -> str:
    """The answer of the model, through the connection that is selected now."""
    question, instructions = work.request(run_id)
    progress = lambda stage: _change(run_id, stage)
    if hermes.settings()["connection"] == "server":
        import hermes_remote
        info["client"] = client = hermes.client()
        return hermes_remote.run_prompt(client, question, instructions, run_key=run_id, cancel=cancel, progress=progress, timeout_s=work.timeout_s or hermes.RUN_TIMEOUT_S, info=info)
    info["local"] = True
    return hermes.run_prompt(question, cancel=cancel, progress=progress, timeout_s=work.timeout_s, skills=work.skills, info=info)


def _reached(info: Dict[str, Any]) -> bool:
    """Whether Hermes may have stored something of this run."""
    return bool(info.get("local") or info.get("remote_run_id"))


def _forget(info: Dict[str, Any]) -> bool:
    """Hermes stores every conversation. MANTIS has the result, so the conversation with the evidence is removed. Returns whether Hermes confirmed it."""
    try:
        if info.get("client") and info.get("session_id"):
            import hermes_remote
            return hermes_remote.forget(info["client"], info["session_id"])
        if info.get("local"):
            return hermes.forget_runs()
    except Exception:
        logger.exception("A Hermes conversation could not be removed")
    return False


def _work(run_id: str) -> None:
    cancel, work, held, info = _CANCEL[run_id], _WORK[run_id], False, {}
    started, error = time.monotonic(), None
    try:
        while not (held := _SLOT.acquire(timeout=0.2)):
            if cancel.is_set():
                break
        if cancel.is_set():
            raise hermes.HermesError("cancelled", "The run was cancelled.")
        started = time.monotonic()
        # The settings can change while a run waits.
        state = hermes.status()
        if not state["can_run"]:
            raise hermes.HermesError(state["state"], state["text"])
        with _LOCK:
            if (approved := _load(run_id).get("destination")) and approved != hermes.destination():
                raise hermes.HermesError("destination_changed", "The Hermes connection or its model was changed while this run waited. Nothing was sent. Start the analysis again.")
            if not cancel.is_set():
                _change(run_id, "starting", status="running", started_at=hermes.now(), provider=state["provider"], model=state["model"], hermes_version=state["version"])
        answer = _ask(run_id, work, cancel, info)
        if info.get("provider") or info.get("model"):
            _change(run_id, provider=info.get("provider", ""), model=info.get("model", ""))
        _change(run_id, "checking", usage=info.get("usage") or {})
        raw = json.dumps(hermes.clean(work.check(answer, run_id)), indent=2, ensure_ascii=False)
        with _LOCK:
            if cancel.is_set():
                raise hermes.HermesError("cancelled", "The run was cancelled.")
            hermes.write_text(_path(run_id).with_suffix(".result.json"), raw)
            _finish(run_id, "completed", started, cleanup="pending", result_sha256=hashlib.sha256(raw.encode()).hexdigest())
    except hermes.HermesError as exc:
        error = {"code": exc.code, "message": exc.message}
    except Exception:
        logger.exception("A Hermes run failed")
        error = {"code": "internal", "message": "MANTIS could not finish the run. The server log has the details."}
    finally:
        try:
            if error:
                _finish(run_id, "cancelled" if error["code"] == "cancelled" else "unavailable" if error["code"] in ("connection_unavailable", "status_uncertain") else "failed", started, error=error,
                        **({"cleanup": "pending"} if _reached(info) else {}), **({"usage": info["usage"]} if info.get("usage") else {}))
        except Exception:
            logger.exception("The end of a Hermes run could not be saved")
        finally:
            if info:
                done = _forget(info)
                try:
                    if _reached(info):
                        _change(run_id, cleanup="done" if done else "failed")
                except Exception:
                    logger.exception("The state of a Hermes clean-up could not be saved")
            _CANCEL.pop(run_id, None)
            _WORK.pop(run_id, None)
            if held:
                _SLOT.release()


def _finish(run_id: str, status: str, started: float, **changes) -> None:
    run = _change(run_id, "finished", status=status, finished_at=hermes.now(), duration_s=round(time.monotonic() - started, 1), **changes)
    # An analysis can fail because of its size or its answer. Only the connection test says that the connection does not work.
    if status == "completed" or run["task"] == TASK and status in ("failed", "unavailable"):
        hermes.record_outcome(status == "completed", run["provider"], run["model"], (run["error"] or {}).get("message", ""))


def note_promotion(run_id: str, rows: List[Dict[str, Any]]) -> None:
    with _LOCK:
        run = _load(run_id)
        known = {(row["finding"], row["case_id"]) for row in run.get("promoted") or []}
        _change(run_id, promoted=[*(run.get("promoted") or []), *(row for row in rows if (row["finding"], row["case_id"]) not in known)][-500:])


def cancel(run_id: str, user: Dict[str, Any]) -> Dict[str, Any]:
    with _LOCK:
        run = _load(run_id)
        if not _visible(run, user):
            raise KeyError(run_id)
        if run["status"] in ACTIVE and run_id in _CANCEL:
            _CANCEL[run_id].set()
            run = _change(run_id, status="cancelling")
        return public(run)


def cancel_all(wait_s: float = 0) -> None:
    """For turning Hermes off and for the end of MANTIS."""
    for event in list(_CANCEL.values()):
        event.set()
    deadline = time.monotonic() + wait_s
    while _CANCEL and time.monotonic() < deadline:
        time.sleep(0.1)
