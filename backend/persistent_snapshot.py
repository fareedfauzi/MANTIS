"""Small, secret-free persistent JSON snapshot store for intelligence features."""

from __future__ import annotations

from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
import threading
import time
from typing import Any, Dict


DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "intelligence_snapshots")
_LOCK = threading.RLock()


def _now_text() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _digest(key: Any) -> str:
    raw = json.dumps(key, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def save(namespace: str, key: Any, data: Any, day: str = "", compress_day: bool = False, daily: bool = True) -> Dict[str, Any]:
    """Stores the latest copy and one copy for the day. `day` replaces the UTC date as the name of that copy, `daily=False` leaves it out."""
    snapshot_id = _digest(key)
    day = day or datetime.now(timezone.utc).date().isoformat()
    envelope = {"version": 1, "fetched_at": _now_text(), "data": data}
    text = json.dumps(envelope, ensure_ascii=False, separators=(",", ":"))
    paths = (
        os.path.join(DATA_DIR, namespace, "latest", f"{snapshot_id}.json"),
        os.path.join(DATA_DIR, namespace, day, f"{snapshot_id}.json{'.gz' if compress_day else ''}"),
    )[:2 if daily else 1]
    with _LOCK:
        for path in paths:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            temp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
            with (gzip.open if path.endswith(".gz") else open)(temp, "wt", encoding="utf-8") as handle:
                handle.write(text)
            os.replace(temp, path)
    return envelope


def prune_latest(namespace: str, max_age_seconds: float) -> None:
    """Removes latest copies that are older than the given age. For caches, not for intelligence history."""
    folder, oldest = os.path.join(DATA_DIR, namespace, "latest"), time.time() - max_age_seconds
    with _LOCK:
        for entry in os.scandir(folder) if os.path.isdir(folder) else ():
            try:
                if entry.is_file() and entry.stat().st_mtime < oldest:
                    os.remove(entry.path)
            except OSError:
                continue


def load(namespace: str, key: Any) -> Dict[str, Any] | None:
    snapshot_id = _digest(key)
    root = os.path.join(DATA_DIR, namespace)
    candidates = [os.path.join(root, "latest", f"{snapshot_id}.json")]
    if os.path.isdir(root):
        candidates.extend(
            os.path.join(root, day, f"{snapshot_id}.json{ending}")
            for day in sorted((name for name in os.listdir(root) if name != "latest"), reverse=True)
            for ending in ("", ".gz")
        )
    with _LOCK:
        for path in candidates:
            try:
                with (gzip.open if path.endswith(".gz") else open)(path, "rt", encoding="utf-8") as handle:
                    envelope = json.load(handle)
                if isinstance(envelope, dict) and "data" in envelope:
                    return envelope
            except (OSError, EOFError, ValueError, TypeError):
                continue
    return None


def decorate(data: Any, mode: str, envelope: Dict[str, Any] | None = None, message: str = "") -> Any:
    if not isinstance(data, dict):
        return data
    result = dict(data)
    result["_snapshot"] = {
        "mode": mode,
        "snapshot_at": (envelope or {}).get("fetched_at", ""),
        "message": message,
    }
    return result
