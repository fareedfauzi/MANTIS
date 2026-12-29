"""Persistent snapshot-first access for Kaspersky TIP threat-actor pages."""

from __future__ import annotations

from hashlib import sha256
import threading
import logging
from typing import Any, Callable, Dict

import deployment_config
import persistent_snapshot
from intel_query import TIP_KEY_ENVS, provider_server_key, query_tip_actors, query_tip_actor_profile, query_tip_actor_samples

logger = logging.getLogger("mantis.ktip_actor_snapshots")


INTERVAL_SECONDS = 24 * 3600
_LAST_KEY = ""
_STOP = threading.Event()
_THREAD: threading.Thread | None = None
_KEY_WARMED = False
_KEY_WARM_LOCK = threading.Lock()


def _snapshot_key(kind: str, identity: str, key: str) -> Dict[str, str]:
    return {"kind": kind, "identity": identity, "scope": sha256(key.encode()).hexdigest()}


def _configured_key() -> str:
    """The key for the daily refresh. A Team Server uses its key only when the administrator shares it."""
    return _LAST_KEY or provider_server_key("tip", TIP_KEY_ENVS)


def _cached(kind: str, identity: str, api_key: str, fetch: Callable[[], Dict[str, Any]],
            force_refresh: bool = False) -> Dict[str, Any]:
    global _LAST_KEY, _KEY_WARMED
    key = (api_key or _configured_key()).strip()
    if not key:
        return {"error": "No API Key provided"}
    # On a Team Server the key belongs to one analyst, so the daily refresh must not use it later.
    personal = deployment_config.is_server_mode()
    new_runtime_key = not personal and not _LAST_KEY
    if not personal:
        _LAST_KEY = key
    snapshot_key = _snapshot_key(kind, identity, key)
    previous = persistent_snapshot.load("kaspersky_threat_actors", snapshot_key)
    if previous and not force_refresh:
        if kind == "actors" and new_runtime_key:
            with _KEY_WARM_LOCK:
                warm_now = not _KEY_WARMED
                _KEY_WARMED = True
            if warm_now:
                threading.Thread(
                    target=lambda: actors(key, force_refresh=True),
                    name="kaspersky-actor-key-warmup",
                    daemon=True,
                ).start()
        return persistent_snapshot.decorate(
            previous.get("data", {}), "cache", previous, "Served from the latest Kaspersky snapshot"
        )
    try:
        data = fetch()
    except Exception as exc:
        logger.warning("Kaspersky TIP actors were not loaded: %s", type(exc).__name__)
        data = {"error": "Kaspersky TIP could not be reached."}
    if isinstance(data, dict) and not data.get("error"):
        envelope = persistent_snapshot.save("kaspersky_threat_actors", snapshot_key, data)
        return persistent_snapshot.decorate(data, "live", envelope, "Kaspersky TIP refreshed successfully")
    if isinstance(data, dict) and data.get("error") in {"Status 401", "Status 403"}:
        return {"error": "Kaspersky TIP refused the API token or its license does not include actor profiles. Check the token in Settings."}
    if previous:
        return persistent_snapshot.decorate(
            previous.get("data", {}), "stale", previous,
            "Kaspersky TIP is unavailable; using the last successful snapshot",
        )
    return data


def actors(api_key: str = "", force_refresh: bool = False) -> Dict[str, Any]:
    key = (api_key or _configured_key()).strip()
    return _cached("actors", "all", key, lambda: query_tip_actors(key), force_refresh)


def stored_actors(api_key: str) -> list:
    """Actors from the last snapshot, without contacting Kaspersky."""
    key = api_key.strip()
    if not key:
        return []
    envelope = persistent_snapshot.load("kaspersky_threat_actors", _snapshot_key("actors", "all", key)) or {}
    return (envelope.get("data") or {}).get("items") or []


def profile(actor_id: str, api_key: str = "", force_refresh: bool = False) -> Dict[str, Any]:
    key = (api_key or _configured_key()).strip()
    return _cached("profile", actor_id, key, lambda: query_tip_actor_profile(actor_id, key), force_refresh)


def samples(actor_id: str, api_key: str = "", force_refresh: bool = False) -> Dict[str, Any]:
    key = (api_key or _configured_key()).strip()
    return _cached("samples", actor_id, key, lambda: query_tip_actor_samples(actor_id, key), force_refresh)


def _loop() -> None:
    if _configured_key():
        actors(force_refresh=True)
    while not _STOP.wait(INTERVAL_SECONDS):
        if _configured_key():
            actors(force_refresh=True)


def start_scheduler() -> None:
    global _THREAD
    if _THREAD and _THREAD.is_alive():
        return
    _STOP.clear()
    _THREAD = threading.Thread(target=_loop, name="kaspersky-actor-snapshots", daemon=True)
    _THREAD.start()


def stop_scheduler() -> None:
    _STOP.set()
