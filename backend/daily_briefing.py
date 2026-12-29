"""Stores one collection of Today's Intelligence for each calendar day.

A collection starts only when the current day has no briefing or when the user asks
for one. It runs in the background, once at a time, and replaces the stored briefing
only when it succeeded. Days follow the clock and time zone of the MANTIS host.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import json
import logging
import threading
from typing import Any, Dict, List

import persistent_snapshot
import ransomware_intel
import todays_intelligence

logger = logging.getLogger(__name__)
NAMESPACE = "todays_intelligence"
RETRY_AFTER = timedelta(minutes=10)  # opening the page again soon after a failure does not start another attempt
_LOCK = threading.Lock()
_MEMORY: Dict[str, Any] = {"briefing": None, "state": None, "running": False}
_VIEWS: Dict[Any, Dict[str, Any]] = {}  # recent answers, so that opening the page again is immediate


def _now() -> datetime:
    return datetime.now().astimezone()


def _load() -> None:
    """Reads the stored briefing once per process. The caller holds the lock."""
    if _MEMORY["state"] is None:
        for name in ("state", "briefing"):
            data = (persistent_snapshot.load(NAMESPACE, name) or {}).get("data")
            _MEMORY[name] = data if isinstance(data, dict) else {} if name == "state" else None


def stored() -> Dict[str, Any]:
    """The stored collection for other pages, which only read it. Empty when there is none."""
    with _LOCK:
        _load()
        return _MEMORY["briefing"] or {}


LOCAL_LANES = ("netapi_compromised", "telegram_monitor", "exposed_agents", "osv_malicious", "offensive_ai_intel")


def _blocks(raw: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """The sources that are asked over the network, by name. TweetFeed is asked once for each period."""
    out = {"ransomware": raw["ransomware"]}
    for name, block in raw["lanes"].items():
        if name in LOCAL_LANES:
            continue  # read from the MANTIS databases
        if name == "tweetfeed":
            out.update({f"{name}:{mode}": lane for mode, lane in block.items()})
        else:
            out[name] = block
    return {name: block for name, block in out.items() if block.get("configured") is not False}


def _failed(block: Dict[str, Any]) -> bool:
    return bool(block.get("error") and not block.get("items"))


def _names(blocks: List[str]) -> List[str]:
    return sorted({name.split(":")[0] for name in blocks})


def _merge(raw: Dict[str, Any], earlier: Dict[str, Any] | None) -> None:
    """Keeps the records a source delivered earlier the same day when it does not answer now."""
    if not earlier or earlier["collected_at"][:10] != raw["collected_at"][:10]:
        return
    before = _blocks(earlier)
    for name, block in _blocks(raw).items():
        old = before.get(name)
        if not _failed(block) or not old or _failed(old):
            continue
        since = old.get("carried") or earlier["collected_at"]
        kept = {**old, "carried": since, "note": f"No answer to the last refresh. Showing the records collected at {since[11:16]}."}
        base, _, mode = name.partition(":")
        if mode:
            raw["lanes"][base][mode] = kept
        elif name == "ransomware":
            denied = any(isinstance(s, dict) and s.get("auth_error") for s in block.get("sources") or [])
            raw["ransomware"] = {**kept, "access": ""} if denied else kept
        else:
            raw["lanes"][name] = kept


def _without_keys(data: Any, keys: Dict[str, str]) -> Any:
    """Provider messages can repeat a key. No key is written to disk."""
    text = json.dumps(data, ensure_ascii=False)
    found = [k for k in keys.values() if len(k) >= 8 and k in text]
    for key in found:
        text = text.replace(key, "[removed]")
    return json.loads(text) if found else data


def _save_state(**changes: Any) -> None:
    _MEMORY["state"] = {**(_MEMORY["state"] or {}), **changes}
    persistent_snapshot.save(NAMESPACE, "state", _MEMORY["state"])


def _collect(keys: Dict[str, str]) -> None:
    try:
        raw = todays_intelligence.collect_intelligence(keys)
        blocks = _blocks(raw)
        failed = [name for name, block in blocks.items() if _failed(block)]
        earlier = _MEMORY["briefing"]  # only this thread replaces it
        if earlier and len(failed) * 2 > len(blocks):
            with _LOCK:
                _save_state(last_result="failed", failed_sources=_names(failed), error="Most sources did not answer.")
            return
        _merge(raw, earlier)
        gaps = _names(failed + [name for name, block in blocks.items() if block.get("partial")] + ["kev"] * bool(raw["kev"].get("not_synced") or raw["kev"].get("error")))
        raw = _without_keys(raw, keys)
        raw.update(date=raw["collected_at"][:10], result="partial" if gaps else "complete", failed_sources=gaps)
        persistent_snapshot.save(NAMESPACE, "briefing", raw, day=raw["date"], compress_day=True)
        with _LOCK:
            _MEMORY["briefing"] = raw
            done = {} if gaps else {"last_complete_at": raw["collected_at"]}
            _save_state(last_result=raw["result"], failed_sources=gaps, error="", **done)
    except Exception:
        logger.exception("Today's Intelligence collection failed")
        with _LOCK:
            _MEMORY["state"] = {**(_MEMORY["state"] or {}), "last_result": "failed", "failed_sources": [], "error": "The collection stopped with an error. Details are in the MANTIS log."}
            try:
                persistent_snapshot.save(NAMESPACE, "state", _MEMORY["state"])
            except OSError:
                logger.exception("The collection state could not be stored")
    finally:
        with _LOCK:
            _MEMORY["running"] = False


def ensure(keys: Dict[str, str], force: bool = False) -> bool:
    """Starts a collection when one is due. Returns True when this call started it."""
    with _LOCK:
        _load()
        if _MEMORY["running"]:
            return False
        now, briefing, state = _now(), _MEMORY["briefing"], _MEMORY["state"]
        if not force:
            if briefing and briefing["date"] == now.date().isoformat():
                return False
            attempt = state.get("last_attempt_at") if state.get("last_result") == "failed" else ""
            if attempt and attempt[:10] == now.date().isoformat() and now - datetime.fromisoformat(attempt) < RETRY_AFTER:
                return False
        _MEMORY["running"] = True
        try:
            _save_state(last_attempt_at=now.isoformat(), last_result="interrupted", error="", failed_sources=[])
            threading.Thread(target=_collect, args=(dict(keys),), name="todays-intelligence", daemon=True).start()
        except BaseException:
            _MEMORY["running"] = False
            raise
    return True


def status() -> Dict[str, Any]:
    with _LOCK:
        _load()
        now, briefing, state = _now(), _MEMORY["briefing"] or {}, _MEMORY["state"]
        offset = now.strftime("%z")
        return {
            "date": briefing.get("date", ""), "today": now.date().isoformat(), "is_current": briefing.get("date") == now.date().isoformat(),
            "timezone": f"UTC{offset[:1]}{int(offset[1:3])}" + (f":{offset[3:]}" if offset[3:] != "00" else ""),
            "collected_at": briefing.get("collected_at", ""), "result": briefing.get("result", ""), "failed_sources": briefing.get("failed_sources", []),
            "collecting": _MEMORY["running"], "last_attempt_at": state.get("last_attempt_at", ""), "last_complete_at": state.get("last_complete_at", ""),
            "last_result": state.get("last_result", ""), "error": state.get("error", ""),
        }


def invalidate_views() -> None:
    """Drop cached dashboard views so local MANTIS DB updates appear without an external refresh."""
    with _LOCK:
        _VIEWS.clear()


def view(filters: Dict[str, Any], limit: int, refresh_local: bool = False) -> Dict[str, Any] | None:
    """The stored briefing for one period and filter set, or None when nothing was collected yet."""
    scope = ransomware_intel.readable_scope()  # an answer ends with the access to Ransomware.live
    with _LOCK:
        _load()
        raw = _MEMORY["briefing"]
        if not raw:
            return None
        if not refresh_local:
            key = (raw["collected_at"], limit, json.dumps(filters, sort_keys=True), scope)
            if key in _VIEWS:
                return _VIEWS[key]
    if refresh_local:
        fresh_local = todays_intelligence.collect_local_lanes()
        with _LOCK:
            if _MEMORY["briefing"] is raw:
                merged_lanes = {**(raw.get("lanes") or {}), **fresh_local}
                raw = {**raw, "lanes": merged_lanes}
                _MEMORY["briefing"] = raw
                _VIEWS.clear()
    key = (raw["collected_at"], limit, json.dumps(filters, sort_keys=True), scope)
    result = todays_intelligence.build_dashboard(limit=limit, filters=filters, raw=raw)
    with _LOCK:
        if len(_VIEWS) >= 12:
            _VIEWS.pop(next(iter(_VIEWS)))
        _VIEWS[key] = result
    return result
