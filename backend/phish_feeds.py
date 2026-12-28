"""OpenPhish Community Feed -> local URL index.

OpenPhish offers no public URL lookup API, so MANTIS downloads the feed and
answers every lookup from this local index. Community feed only: no reporting,
no submissions, no visits to the listed addresses.

`phish_feeds.db` holds the observations and is never emptied. What happened to
the downloads is kept in `phish_feeds.state.json` next to it.
"""
import calendar
import contextlib
import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.parse
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger("mantis.phish")

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = os.path.join(BASE_DIR, "data")
PHISH_DB_PATH = os.path.join(DATA_DIR, "phish_feeds.db")

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_REFRESH_SECONDS = 12 * 3600
OPENPHISH_STALE_SECONDS = 48 * 3600  # the same rule as for the reputation feeds with this interval
AUTHORIZED_ENV = "MANTIS_OPENPHISH_AUTHORIZED"
LICENSE_NOTE = ("The terms of OpenPhish allow personal use of the free feed. They forbid commercial use, including security operations "
                "and threat intelligence, and passing the data on, without written consent from OpenPhish.")

MAX_BYTES = 5 * 1024 * 1024
MAX_RECORDS = 50_000
MAX_URL = 2000
SCAN_LIMIT = 2000  # stored records of one host that a lookup reads

SCHEMA = """
CREATE TABLE IF NOT EXISTS openphish_urls (
    normalized_url TEXT PRIMARY KEY,
    original_url TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL DEFAULT '',
    first_imported TEXT NOT NULL DEFAULT '',
    last_seen_in_feed TEXT NOT NULL DEFAULT '',
    feed_timestamp TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_openphish_domain ON openphish_urls(domain);
"""


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _utc(stamp: Any) -> str:
    """Older rows have no time zone. They were always written in UTC."""
    text = str(stamp or "")[:19]
    return text + "Z" if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", text) else ""


def _age(stamp: Any) -> Optional[float]:
    try:
        return time.time() - calendar.timegm(time.strptime(str(stamp or "")[:19], "%Y-%m-%dT%H:%M:%S"))
    except (ValueError, OverflowError):
        return None


def connect(path: str = "") -> sqlite3.Connection:
    db_path = path or PHISH_DB_PATH
    os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=30)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    except sqlite3.Error:
        pass
    return conn


def init_db(path: str = "") -> str:
    db_path = path or PHISH_DB_PATH
    conn = connect(db_path)
    try:
        conn.executescript(SCHEMA)
        conn.commit()
    finally:
        conn.close()
    return db_path


@contextlib.contextmanager
def _open(conn=None):
    if conn is not None:
        yield conn
        return
    init_db()
    own = connect()
    try:
        yield own
    finally:
        own.close()


# --- Addresses -------------------------------------------------------------

_UNRESERVED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def _escape(match: "re.Match") -> str:
    char = chr(int(match.group(1), 16))
    return char if char in _UNRESERVED else match.group(0).upper()


def _split(url: str):
    url = (url or "").strip()
    if not url:
        return None
    if "://" not in url:
        url = "http://" + url
    try:
        parts = urllib.parse.urlsplit(url)
        host, port = (parts.hostname or "").lower().rstrip("."), parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or "." not in host or re.search(r"[\s\ufffd<>\"\\]", host):
        return None
    netloc = f"{host}:{port}" if port and port != {"http": 80, "https": 443}[parts.scheme] else host
    return parts, netloc


def _joined(parts, netloc: str, path: str) -> str:
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return urllib.parse.urlunsplit((parts.scheme, netloc, path, parts.query, ""))


def normalize_feed_url(url: str) -> str:
    """Canonical form for exact matching. Scheme and host ignore case. Default ports, logins, the fragment and one
    trailing slash are left out. Path, query and port stay, and an escaped character such as %2F stays escaped."""
    found = _split(url)
    return _joined(*found, re.sub(r"%([0-9A-Fa-f]{2})", _escape, found[0].path or "/")) if found else ""


def _older_form(url: str) -> str:
    """The form earlier versions stored. It resolved every escape, so different paths could look the same."""
    found = _split(url)
    return _joined(*found, urllib.parse.unquote(found[0].path or "/")) if found else ""


def safe_url(url: str) -> str:
    from intel_query import _safe_url
    return _safe_url(url)


def storage_key(normalized: str) -> str:
    """The key of an address in the index. An address with values that look like tokens, sessions or personal data is
    stored without them, and a hash of the full address keeps exact matching possible."""
    safe = safe_url(normalized)
    return normalized if safe == normalized else f"{safe}#sha256:{hashlib.sha256(normalized.encode('utf-8', 'surrogatepass')).hexdigest()}"


def feed_domain(normalized_url: str) -> str:
    try:
        return (urllib.parse.urlsplit(normalized_url).hostname or "").lower()
    except ValueError:
        return ""


def is_openphish_url(url: Any) -> bool:
    """The addresses under which OpenPhish publishes the Community Feed."""
    try:
        parts = urllib.parse.urlsplit(str(url or ""))
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    return host in ("openphish.com", "www.openphish.com") or host == "raw.githubusercontent.com" and parts.path.startswith("/openphish/")


# --- Permission ------------------------------------------------------------

def permission() -> Dict[str, Any]:
    """Whether this installation may use the feed. A Team Server needs the confirmation of its administrator,
    because the terms cover personal use only. The switch in Reputation Feeds turns the source off everywhere."""
    from deployment_config import is_server_mode
    if is_server_mode() and os.environ.get(AUTHORIZED_ENV, "").strip().lower() not in ("1", "true", "yes", "on"):
        return {"allowed": False, "reason": "not_authorized",
                "note": f"OpenPhish is off on this Team Server. {LICENSE_NOTE} An administrator with that consent can set {AUTHORIZED_ENV}=true."}
    if not _switched_on():
        return {"allowed": False, "reason": "disabled", "note": "OpenPhish is switched off in Reputation Feeds, so MANTIS did not search it."}
    return {"allowed": True, "reason": "", "note": ""}


def _switched_on() -> bool:
    import feed_intel
    if not os.path.exists(feed_intel.FEED_DB_PATH):
        return True
    try:
        conn = feed_intel.connect()
        try:
            rows = conn.execute("SELECT source_url, enabled FROM feed_sources").fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return True
    return all(r["enabled"] for r in rows if is_openphish_url(r["source_url"]))


# --- Feed state ------------------------------------------------------------

def _state_path() -> str:
    return os.path.splitext(PHISH_DB_PATH)[0] + ".state.json"


def _load_state() -> Dict[str, Any]:
    try:
        with open(_state_path(), encoding="utf-8") as handle:
            state = json.load(handle)
        return state if isinstance(state, dict) else {}
    except (OSError, ValueError):
        return {}


def _save_state(state: Dict[str, Any]) -> None:
    path = _state_path()
    temp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    with open(temp, "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(temp, path)


@contextlib.contextmanager
def _refresh_lock():
    """One download at a time, also across several MANTIS processes on this computer. The lock is a transaction in
    an empty SQLite file, so the operating system releases it when a process ends. Yields False when it is taken."""
    path = os.path.splitext(PHISH_DB_PATH)[0] + ".lock.db"
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path, timeout=0, isolation_level=None)
    try:
        try:
            conn.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError:
            yield False
            return
        yield True
        conn.execute("ROLLBACK")
    finally:
        conn.close()


def _snapshot(conn, state: Dict[str, Any]) -> Dict[str, Any]:
    """The last imported version of the feed. The rows decide, because they are written in one step."""
    row = conn.execute("SELECT COUNT(*) AS n, MAX(feed_timestamp) AS ts FROM openphish_urls").fetchone()
    retained, newest = row["n"] or 0, _utc(row["ts"])
    known = state.get("snapshot") if isinstance(state.get("snapshot"), dict) else {}
    if not state:
        return {"retained": retained, "newest": newest, "id": "", "records": None, "rejected": None}
    if known.get("id") and known["id"] >= newest and (retained or not known.get("records")):
        return {"retained": retained, "newest": newest, "id": known["id"], "records": known.get("records"), "rejected": known.get("rejected") or 0}
    if not retained:
        return {"retained": 0, "newest": "", "id": "", "records": None, "rejected": None}
    # The rows are newer than the note about them: MANTIS stopped between the two steps.
    records = conn.execute("SELECT COUNT(*) FROM openphish_urls WHERE substr(feed_timestamp, 1, 19) = ?", (newest[:19],)).fetchone()[0]
    return {"retained": retained, "newest": newest, "id": newest, "records": records, "rejected": None}


def feed_health(conn=None) -> Dict[str, Any]:
    """What is known about the local copy. How old it is and how the last attempt ended are separate facts."""
    allowed = permission()
    with _open(conn) as db:
        state = _load_state()
        snap = _snapshot(db, state)
    legacy = not state and bool(snap["retained"])
    success = snap["newest"] if legacy else _utc(state.get("last_success")) if snap["id"] else ""
    age = _age(success)
    freshness = "unknown" if age is None else "stale" if age > OPENPHISH_STALE_SECONDS or age < -3600 else "fresh"
    outcome = "unknown" if legacy else str(state.get("outcome") or "none")
    if not allowed["allowed"]:
        name = allowed["reason"]
    elif legacy:
        name = "legacy"
    elif outcome in ("failed", "invalid"):
        name = "failed" if outcome == "failed" else "invalid"
    elif not snap["id"]:
        name = "not_initialized"
    elif freshness != "fresh":
        name = "stale"
    else:
        name = "empty" if snap["records"] == 0 else "partial" if snap["rejected"] else "fresh"
    return {"state": name, "freshness": freshness, "outcome": outcome, "reason": str(state.get("reason") or "")[:300],
            "last_attempt": _utc(state.get("last_attempt")), "last_success": success, "snapshot_id": snap["id"], "snapshot_records": snap["records"],
            "rejected_records": snap["rejected"], "retained_records": snap["retained"], "refresh_hours": OPENPHISH_REFRESH_SECONDS // 3600,
            "stale_after_hours": OPENPHISH_STALE_SECONDS // 3600, "note": allowed["note"], "license": LICENSE_NOTE}


def feed_status(conn=None) -> dict:
    """Short form for the status route and the result of a refresh."""
    health = feed_health(conn)
    age = _age(health["last_success"])
    return {"count": health["retained_records"], "feed_timestamp": health["last_success"], "stale": health["freshness"] != "fresh" or not health["retained_records"],
            "age_s": int(age) if age is not None else -1, "health": health}


# --- Download --------------------------------------------------------------

class _Rejected(Exception):
    """The answer is not a usable copy of the feed."""


def _download(headers: Dict[str, str]) -> Any:
    """One download. A redirect is followed only to an address where OpenPhish publishes the feed."""
    from intel_query import _bounded_get
    url, end = OPENPHISH_FEED_URL, time.monotonic() + 45
    for _ in range(4):
        resp = _bounded_get(url, MAX_BYTES, max(1.0, end - time.monotonic()), headers=headers)
        if resp.status_code not in (301, 302, 303, 307, 308):
            return resp
        url = urllib.parse.urljoin(url, str(resp.headers.get("Location") or ""))
        if not url.startswith("https://") or not is_openphish_url(url):
            raise _Rejected("The feed address redirected to another service")
    raise _Rejected("The feed address redirected too often")


def _read(resp: Any) -> tuple:
    """The addresses of a downloaded copy as {key: (safe address, host)}, and the number of unreadable lines."""
    data = resp._data
    size = str(resp.headers.get("Content-Length") or "")
    if size.isdigit() and not resp.headers.get("Content-Encoding") and int(size) != len(data):
        raise _Rejected("The download was incomplete")
    text = data.decode("utf-8-sig", "replace")
    kind = str(resp.headers.get("Content-Type") or "").lower()
    if "html" in kind or "json" in kind or text.lstrip()[:1] in ("<", "{"):
        raise _Rejected("The answer was a web page or a message, not the feed")
    lines = [line.strip() for line in text.splitlines()]
    lines = [line for line in lines if line and not line.startswith("#")]
    if len(lines) > MAX_RECORDS:
        raise _Rejected(f"The answer had more than {MAX_RECORDS:,} records")
    found, rejected = {}, 0
    for line in lines:
        norm = normalize_feed_url(line) if len(line) <= MAX_URL and "\ufffd" not in line and "://" in line and not re.search(r"\s", line) else ""
        if norm:
            found[storage_key(norm)] = (safe_url(line), feed_domain(norm))
        else:
            rejected += 1
    if rejected * 2 > len(lines):
        raise _Rejected(f"{rejected:,} of {len(lines):,} records were not web addresses")
    return found, rejected


def _store(conn, found: Dict[str, tuple], stamp: str) -> int:
    """Adds one version of the feed in one step. Nothing is removed: what left the feed stays as history."""
    known = {row[0] for row in conn.execute("SELECT normalized_url FROM openphish_urls")}
    try:
        conn.executemany(
            "INSERT INTO openphish_urls (normalized_url, original_url, domain, first_imported, last_seen_in_feed, feed_timestamp)"
            " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(normalized_url) DO UPDATE SET original_url = excluded.original_url,"
            " last_seen_in_feed = excluded.last_seen_in_feed, feed_timestamp = excluded.feed_timestamp",
            [(key, url, host, stamp, stamp, stamp) for key, (url, host) in found.items()])
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    return len(found.keys() - known)


def _waiting(state: Dict[str, Any], conn, force: bool) -> str:
    """Why no download is needed now, or nothing."""
    pause = _age(state.get("retry_at"))
    if pause is not None and -86400 < pause < 0:
        return "OpenPhish asked to wait"
    if force:
        return ""
    last = _age(state.get("last_attempt") or (_snapshot(conn, state)["newest"] if not state else ""))
    return "fresh" if last is not None and 0 <= last < OPENPHISH_REFRESH_SECONDS else ""


def _retry_at(resp: Any) -> str:
    from email.utils import parsedate_to_datetime
    value = str(resp.headers.get("Retry-After") or "").strip()
    try:
        wait = int(value) if value.isdigit() else parsedate_to_datetime(value).timestamp() - time.time()
    except (TypeError, ValueError, OverflowError):
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + min(wait, 86400))) if wait > 0 else ""


def refresh_openphish(force: bool = False) -> dict:
    """Downloads the feed when it is due. At most one request, never repeated, and only by one process at a time."""
    allowed = permission()
    if not allowed["allowed"]:
        return {"ok": True, "refreshed": False, "outcome": "skipped", "reason": allowed["reason"]}
    with _open() as conn:
        before = _load_state()
        wait = _waiting(before, conn, force)
        if wait:
            return {"ok": True, "refreshed": False, "outcome": "skipped", "reason": wait, **feed_status(conn)}
        with _refresh_lock() as mine:
            if not mine:
                return {"ok": True, "refreshed": False, "outcome": "skipped", "reason": "another update is running", **feed_status(conn)}
            state = _load_state()
            wait = _waiting(state, conn, force)
            if not wait and state.get("last_attempt") != before.get("last_attempt"):
                wait = "another process just updated the feed"
            if wait:
                return {"ok": True, "refreshed": False, "outcome": "skipped", "reason": wait, **feed_status(conn)}
            return _refresh(conn, state)


def _refresh(conn, state: Dict[str, Any]) -> dict:
    snap = _snapshot(conn, state)
    headers = {"User-Agent": "MANTIS-Threat-Intel/1.0", "Accept": "text/plain"}
    # Ask for changes only while the rows of the last version are really here.
    if snap["id"] and snap["id"] == (state.get("snapshot") or {}).get("id"):
        headers.update({name: state[key] for name, key in (("If-None-Match", "etag"), ("If-Modified-Since", "last_modified")) if state.get(key)})
    # Written first, so an update that MANTIS could not finish also counts as an attempt.
    state = {**state, "last_attempt": now_iso(), "outcome": "failed", "reason": "The last update did not finish", "retry_at": ""}
    _save_state(state)
    more: Dict[str, Any] = {}
    try:
        resp = _download(headers)
        if resp.status_code == 304 and len(headers) > 2:
            state.update(outcome="not_modified", reason="", last_success=now_iso())
        elif resp.status_code != 200:
            state.update(retry_at=_retry_at(resp), reason={403: "OpenPhish denied access", 404: "The feed no longer exists at this address", 429: "OpenPhish limited the requests"}.get(resp.status_code, "OpenPhish could not answer") + f" (HTTP {resp.status_code})")
        else:
            found, rejected = _read(resp)
            if found and (snap["records"] or 0) >= 100 and len(found) * 10 < snap["records"]:
                raise _Rejected(f"The new copy was much smaller ({snap['records']:,} to {len(found):,} records)")
            stamp = now_iso()
            more = {"seen": len(found), "added": _store(conn, found, stamp), "rejected": rejected}
            clean = lambda name: value if len(value := str(resp.headers.get(name) or "")) <= 200 and value.isprintable() else ""
            state.update(outcome="ok", reason="", last_success=stamp, etag=clean("ETag"), last_modified=clean("Last-Modified"),
                         snapshot={"id": stamp, "records": len(found), "rejected": rejected})
    except _Rejected as exc:
        state.update(outcome="invalid", reason=str(exc))
    except requests.exceptions.Timeout:
        state.update(reason="OpenPhish did not answer in time")
    except requests.exceptions.RequestException:
        state.update(reason="OpenPhish could not be reached")
    except Exception as exc:
        too_large = type(exc).__name__ == "_TooLarge"
        state.update(outcome="invalid" if too_large else "failed", reason="The answer was larger than MANTIS accepts" if too_large else f"The update failed ({type(exc).__name__})")
        if not too_large:
            logger.exception("OpenPhish refresh failed")
    _save_state(state)
    ok = state["outcome"] in ("ok", "not_modified")
    return {"ok": ok, "refreshed": state["outcome"] == "ok", "outcome": state["outcome"], "reason": state["reason"] or state["outcome"], **more, **feed_status(conn)}


def snapshot_records(conn=None) -> List[Dict[str, str]]:
    """The records of the last imported version, for the reputation feeds."""
    with _open(conn) as db:
        snap = _snapshot(db, _load_state())
        rows = db.execute("SELECT normalized_url, original_url FROM openphish_urls WHERE feed_timestamp = ?", (snap["id"],)).fetchall() if snap["id"] else []
    return [{"key": r["normalized_url"], "url": r["original_url"]} for r in rows]


# --- Lookup ----------------------------------------------------------------

def _record(row: Any, match: str, snapshot_id: str) -> Dict[str, Any]:
    stamp = _utc(row["feed_timestamp"])
    return {"url": safe_url(row["original_url"]) or safe_url(row["normalized_url"].split("#", 1)[0]), "domain": row["domain"], "match": match,
            "first_seen": _utc(row["first_imported"]), "last_seen": _utc(row["last_seen_in_feed"]), "feed_timestamp": stamp,
            "presence": "unknown" if not snapshot_id else "latest" if stamp == snapshot_id else "historical"}


def _key_of(row: Any) -> str:
    """The present key of a stored row, also of one that an earlier version wrote."""
    if "#sha256:" in row["normalized_url"]:
        return row["normalized_url"]
    norm = normalize_feed_url(row["original_url"]) if len(row["original_url"]) < 500 else ""
    return storage_key(norm or row["normalized_url"])


def _merged(rows: Any, match: str, snapshot_id: str) -> List[Dict[str, Any]]:
    """Each address once. An address that two versions of MANTIS stored differently keeps its earliest and latest dates."""
    found: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        new, old = _record(row, match, snapshot_id), found.get(_key_of(row))
        if old:
            newer = max(old, new, key=lambda r: r["feed_timestamp"])
            new = {**newer, "first_seen": min(filter(None, (old["first_seen"], new["first_seen"])), default="")}
        found[_key_of(row)] = new
    return sorted(found.values(), key=lambda r: (r["feed_timestamp"], r["last_seen"]), reverse=True)


def _answer(kind: str, scope: str, records: List[Dict[str, Any]], limit: int, health: Dict[str, Any], more: bool = False) -> Dict[str, Any]:
    shown = records[:limit]
    count = lambda presence: sum(r["presence"] == presence for r in records)
    out = {"source": "OpenPhish", "match": {"url": "exact", "domain": "domain"}[kind] if records else "none", "results": shown, "feed": health,
           "summary": {"query_kind": kind, "scope": scope, "loaded": len(shown), "total": len(records), "more_stored": more, "latest": count("latest"), "historical": count("historical"), "unknown": count("unknown")},
           "tier": "Community Feed", "collected_at": now_iso()}
    if records:
        out["note"] = "Observed in the OpenPhish Community Feed" if kind == "url" else "One reported address does not make every address of this host phishing"
        return out
    what = "address" if kind == "url" else "host"
    status, note = _no_match(health, what)
    return {**out, "lookup_status": status, "note": note}


def _no_match(health: Dict[str, Any], what: str) -> tuple:
    """A missing record means something only when the local copy is usable and recent."""
    state, kept, when = health["state"], health["retained_records"], health["last_success"][:16].replace("T", " ")
    if state in ("not_authorized", "disabled"):
        return "not_applicable", health["note"]
    why = f" Last problem: {health['reason']}." if health["reason"] else ""
    if not health["last_success"]:
        return "unavailable", f"OpenPhish has no local feed data yet, so this {what} was not checked.{why}"
    if health["freshness"] != "fresh":
        return "unavailable", f"OpenPhish data is out of date: the last update was at {when} UTC. This {what} is not among {kept:,} stored records, but newer reports were not checked.{why}"
    note = f"OpenPhish has no record of this {what} among {kept:,} stored records, updated at {when} UTC."
    if state in ("failed", "invalid"):
        note += f" The latest update did not work.{why}"
    elif state == "empty":
        note += " The latest version of the feed was empty."
    elif state == "legacy":
        note += " An earlier version of MANTIS stored them and did not note how the update ended."
    elif health["rejected_records"]:
        note += f" {health['rejected_records']:,} records of the feed could not be read."
    return "no_records", note + " No match does not mean safe."


def query_openphish_url(url: str, conn=None) -> dict:
    """The same address only. The host of the address is not searched."""
    norm, scope = normalize_feed_url(url or ""), "This exact address. Other addresses of the same host were not searched."
    with _open(conn) as db:
        health = feed_health(db)
        rows = []
        if norm and health["state"] not in ("not_authorized", "disabled"):
            key, older = storage_key(norm), _older_form(url)
            rows = [r for r in db.execute("SELECT * FROM openphish_urls WHERE normalized_url IN (?, ?, ?)", (key, norm, older)).fetchall()
                    if _key_of(r) == key or len(r["original_url"]) >= 500 and r["normalized_url"] == older]
    if not norm:
        return {**_answer("url", scope, [], 1, health), "lookup_status": "not_applicable", "note": "OpenPhish lists only http and https addresses."}
    records = _merged(rows, "url", health["snapshot_id"])
    return _answer("url", scope, records, 5, health)


def query_openphish_domain(domain: str, limit: int = 50, conn=None) -> dict:
    """Reported addresses on exactly this host. Not a verdict about the host."""
    host, scope = (domain or "").strip().lower().rstrip("."), "Addresses on exactly this host name. Subdomains were not searched."
    limit = max(1, min(int(limit or 50), 200))
    with _open(conn) as db:
        health = feed_health(db)
        rows = db.execute("SELECT * FROM openphish_urls WHERE domain = ? ORDER BY feed_timestamp DESC, normalized_url LIMIT ?", (host, SCAN_LIMIT + 1)).fetchall() \
            if host and health["state"] not in ("not_authorized", "disabled") else []
    return _answer("domain", scope, _merged(rows[:SCAN_LIMIT], "host", health["snapshot_id"]), limit, health, more=len(rows) > SCAN_LIMIT)
