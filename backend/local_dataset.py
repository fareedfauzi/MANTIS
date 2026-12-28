"""State of a local dataset, in the same form for every local source of IOC Search.

ready, empty (nothing was ever stored), stale, initializing, partial, unavailable or disabled. Only "ready" makes an empty result a real "no match".
"""
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Any, Dict

COMPLETE = ("ready",)


def iso(value: Any) -> str:
    """A time as ISO 8601 in UTC, from ISO text, an RSS date or seconds. Empty when it is none of these."""
    if value in (None, ""):
        return ""
    try:
        if isinstance(value, (int, float)):
            when = datetime.fromtimestamp(value, timezone.utc)
        else:
            text = str(value).strip()
            when = datetime.fromisoformat(text.replace("Z", "+00:00")) if text[:4].isdigit() else parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError, OSError):
        return ""
    when = when.replace(tzinfo=timezone.utc) if when.tzinfo is None else when.astimezone(timezone.utc)
    return when.replace(microsecond=0).isoformat().replace("+00:00", "Z")


def dataset(updated_at: Any = "", records: Any = None, stale_after_hours: float = 0, state: str = "", **facts: Any) -> Dict[str, Any]:
    """updated_at is the last successful synchronization. A given state always wins."""
    updated = iso(updated_at)
    if not state:
        state = "empty" if not records else "ready"
        if state == "ready" and stale_after_hours and updated:
            age = datetime.now(timezone.utc) - datetime.fromisoformat(updated.replace("Z", "+00:00"))
            state = "stale" if age.total_seconds() > stale_after_hours * 3600 else "ready"
    return {"state": state, "updated_at": updated, "records": records, **{k: v for k, v in facts.items() if v not in (None, "", [], {})}}
