"""Evidence Collection of OpenDir Hunt: files from sources that a person approved, stored for that person only.

What it never does: it contacts no server, follows no link, unpacks no archive, opens or runs no file and sends nothing
to a provider or an AI service. A source is a folder on this computer, an upload, the Malware Repository, or a listing
that OpenDir Hunt already saved (names only).

How it works: `plan` turns the approved scope into rows with the status `pending`. Then each row is processed alone, in
the background for folders or with one request for each uploaded file. So a collection can be paused, cancelled and
resumed, and the limits hold for every file. Bytes are saved under their SHA-256, without the original name.

A stored object can belong to several analysts. Nobody learns this: duplicates are only reported within own collections.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import stat
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Dict, Iterable, Iterator, List, Optional, Tuple

import deployment_config
import malware_db

logger = logging.getLogger("mantis.evidence")

DATA_DIR = Path(__file__).resolve().parent / "data"
DB_PATH = os.environ.get("MANTIS_EVIDENCE_DB") or str(DATA_DIR / "evidence_collections.db")
STORE = Path(os.environ.get("MANTIS_EVIDENCE_DIR") or DATA_DIR / "evidence")

MB, GB = 1024 ** 2, 1024 ** 3
DEFAULTS = {"max_total": 1 * GB, "max_file": 100 * MB, "max_files": 1000}
MAXIMUM = {"max_total": 20 * GB, "max_file": 512 * MB, "max_files": 10_000}
QUOTA = 50 * GB          # stored bytes for each analyst, over all collections
RESERVE = 1 * GB         # free disk space that a collection never uses
MAX_VISITED = 200_000    # folder entries that one plan looks at
MAX_DEPTH = 40
MAX_ACTIVE = 2           # collections that one analyst can run at the same time
CHUNK = 1024 * 1024

MODES = {"selected": "Selected files", "folder": "Entire folder", "metadata": "Metadata only", "automatic": "Automatic collection"}
KINDS = {"local": "Local evidence folder", "share": "Mounted evidence share", "repository": "Controlled research repository"}
UPLOAD, REPOSITORY, LISTING = "upload", "malware_repository", "opendir"
CLASSES = {"unknown": "Unknown file", "evidence": "Ordinary evidence", "malware": "Confirmed malware"}
CASE_SOURCE = "Evidence Collection"

ACTIVE = ("queued", "running", "receiving")
RESUMABLE = ("paused", "interrupted")

_lock = threading.RLock()        # one writer for objects and their references
_ready = False
_stop: Dict[str, str] = {}       # collection -> "paused" or "cancelled", asked by the analyst
_busy: set = set()               # files whose upload is running
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="evidence")


class Refused(ValueError):
    """The request is not allowed or not possible. The text is safe to show."""


class NotFound(LookupError):
    pass


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---- Database ----

_SCHEMA = """
CREATE TABLE IF NOT EXISTS sources (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, path TEXT NOT NULL,
    team INTEGER NOT NULL DEFAULT 0, restricted INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL, approved_name TEXT NOT NULL, approved_at TEXT NOT NULL, revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS collections (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, owner_id TEXT NOT NULL, owner_name TEXT NOT NULL,
    source_id TEXT NOT NULL, source_name TEXT NOT NULL, source_kind TEXT NOT NULL, mode TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '{}', settings TEXT NOT NULL DEFAULT '{}',
    restricted INTEGER NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL, error TEXT NOT NULL DEFAULT '', limitations TEXT NOT NULL DEFAULT '[]',
    unchanged INTEGER NOT NULL DEFAULT 0, case_id INTEGER,
    created_at TEXT NOT NULL, started_at TEXT, finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_collections_owner ON collections(owner_id, created_at DESC);
CREATE TABLE IF NOT EXISTS files (
    id INTEGER PRIMARY KEY, collection_id TEXT NOT NULL REFERENCES collections(id) ON DELETE CASCADE,
    path TEXT NOT NULL, name TEXT NOT NULL, ref TEXT NOT NULL DEFAULT '', size INTEGER, modified TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL, reason TEXT NOT NULL DEFAULT '', collected_at TEXT,
    sha256 TEXT, sha1 TEXT, md5 TEXT, file_type TEXT NOT NULL DEFAULT '', stored INTEGER NOT NULL DEFAULT 0,
    duplicate_of INTEGER, classification TEXT NOT NULL DEFAULT 'unknown', triage TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_files_collection ON files(collection_id, status);
CREATE INDEX IF NOT EXISTS idx_files_sha ON files(sha256, stored);
"""


def _connect() -> sqlite3.Connection:
    global _ready
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA synchronous = NORMAL")
    if not _ready:
        with _lock:
            if not _ready:
                conn.execute("PRAGMA journal_mode = WAL")
                conn.executescript(_SCHEMA)
                # Nothing runs yet in a new process. The files that are done stay, and the rest can be resumed.
                conn.execute("UPDATE collections SET status='interrupted', error='MANTIS was restarted while the collection was running.' WHERE status IN ('queued','running','receiving')")
                conn.commit()
                for left in (STORE / "incoming").glob("*"):  # parts of files that were never registered
                    left.unlink(missing_ok=True)
                _ready = True
    return conn


@contextmanager
def _db() -> Iterator[sqlite3.Connection]:
    with closing(_connect()) as conn, conn:
        yield conn


# ---- Paths ----

def clean_relative(value: Any) -> str:
    """A relative path with `/`. Raises Refused for everything that could leave the source."""
    text = str(value or "").replace("\\", "/")
    if text.startswith("/") or re.match(r"[A-Za-z]:", text):
        raise Refused("The path is absolute")
    parts = [p for p in text.split("/") if p not in ("", ".")]
    if ".." in parts:
        raise Refused("The path leaves the source")
    if any(ord(c) < 32 or ord(c) == 127 for c in text):
        raise Refused("The path contains control characters")
    if any(len(p.encode("utf-8", "surrogatepass")) > 1024 for p in parts) or len(text) > 4096 or len(parts) > MAX_DEPTH:
        raise Refused("The path is too long")
    return "/".join(parts)


def _shown(value: Any) -> str:
    """A name that the database and a browser can take. Used for display only, never to open a file."""
    text = str(value).encode("utf-8", "backslashreplace").decode()
    return re.sub(r"[\x00-\x1f\x7f]", "\ufffd", text)[:4096]


def visible(name: Any) -> str:
    """The same name for a title or a case, with marks that change the reading direction written out."""
    return re.sub(r"[\u200e\u200f\u202a-\u202e\u2066-\u2069]", lambda m: f"[U+{ord(m[0]):04X}]", str(name))


def _long(path: str) -> str:
    """Windows opens paths over 260 characters only in this form."""
    if os.name != "nt" or len(path) < 240 or path.startswith("\\\\?\\"):
        return path
    return "\\\\?\\UNC\\" + path[2:] if path.startswith("\\\\") else "\\\\?\\" + path


def _real(path: str) -> str:
    real = os.path.realpath(path)
    if real.startswith("\\\\?\\UNC\\"):
        return "\\\\" + real[8:]
    return real[4:] if real.startswith("\\\\?\\") else real


def _inside(path: str, root: str) -> bool:
    path, root = os.path.normcase(path), os.path.normcase(root)
    return path == root or path.startswith(root.rstrip(os.sep) + os.sep)


def _is_link(info: os.stat_result) -> bool:
    """A symbolic link, a junction or a mount point. Other reparse points, for example of OneDrive, are ordinary files."""
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_reparse_tag", 0) & 0x20000000)


def _system_folders() -> List[str]:
    if os.name == "nt":
        names = [os.environ.get(n) for n in ("SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData")]
    else:
        names = ["/bin", "/boot", "/dev", "/etc", "/lib", "/proc", "/run", "/sbin", "/sys", "/usr"]
    return [_real(n) for n in names if n]


def check_folder(value: str) -> str:
    """The real location of a folder that may become a source."""
    text = str(value or "").strip().strip('"')
    if not text or "\x00" in text:
        raise Refused("Enter the full path of the folder.")
    if text.startswith(("\\\\", "//")):
        raise Refused("Network addresses are not opened. Mount the share first, then approve its local folder or drive.")
    if not os.path.isabs(text):
        raise Refused("Enter the full path of the folder, not a relative one.")
    if not os.path.isdir(text):
        raise Refused("This folder does not exist, or MANTIS cannot read it.")
    root = _real(text)
    # The root of a mapped drive is a share, so on Windows only the root of a local drive is too wide.
    if os.path.dirname(root) == root and not root.startswith("\\\\"):
        raise Refused("A whole drive is too wide. Choose the folder that holds the evidence.")
    if os.path.normcase(root) == os.path.normcase(_real(os.path.expanduser("~"))):
        raise Refused("A whole home folder is too wide. Choose the folder that holds the evidence.")
    for own in (deployment_config.ROOT_DIR, str(STORE), os.path.dirname(DB_PATH)):
        if _inside(root, _real(own)) or _inside(_real(own), root):
            raise Refused("This folder holds MANTIS itself, with its settings and data. Choose another folder.")
    if any(_inside(root, folder) or _inside(folder, root) for folder in _system_folders()):
        raise Refused("This folder belongs to the operating system. Choose another folder.")
    return root


def _locate(root: str, relative: str) -> str:
    """The real path of an entry of the source. No part of the way may be a link, and the end must be in the source."""
    path = root
    for part in relative.split("/") if relative else []:
        if os.name == "nt" and re.search(r'[:*?"<>|]|[. ]$', part):  # streams and device names of Windows
            raise Refused("The name is not a valid file name")
        path = os.path.join(path, part)
        if _is_link(os.lstat(_long(path))):
            raise Refused("Links are not followed")
    if not _inside(_real(_long(path)), root):
        raise Refused("The path leaves the source")
    return path


@contextmanager
def _open_inside(root: str, relative: str) -> Iterator[BinaryIO]:
    """Opens a regular file of the source, and checks after opening that it is still the one that was checked."""
    path = _locate(root, relative)
    before = os.lstat(_long(path))
    if not stat.S_ISREG(before.st_mode):
        raise Refused("Not a regular file")
    if getattr(before, "st_file_attributes", 0) & 0x400000:
        raise Refused("The content is only in the cloud, and MANTIS does not download it")
    handle = os.fdopen(os.open(_long(path), os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)), "rb")
    with handle:
        after = os.fstat(handle.fileno())
        if (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev) or not _inside(_real(_long(path)), root):
            raise Refused("The file was replaced while it was opened")
        yield handle


# ---- Sources ----

def _source_view(row: sqlite3.Row, show_path: bool) -> Dict[str, Any]:
    return {"id": row["id"], "name": row["name"], "kind": row["kind"], "kind_label": KINDS[row["kind"]], "path": row["path"] if show_path else "",
            "team": bool(row["team"]), "restricted": bool(row["restricted"]), "note": row["note"], "approved_by": row["approved_name"], "approved_at": row["approved_at"],
            "available": os.path.isdir(row["path"])}


def list_sources(owner: str, *, admin: bool, shared: bool) -> List[Dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute("SELECT * FROM sources WHERE revoked_at IS NULL AND (approved_by=? OR team=1 OR ?) ORDER BY name COLLATE NOCASE", (owner, not shared)).fetchall()
    return [_source_view(r, admin or not shared) for r in rows]


def add_source(owner: str, owner_name: str, *, name: str, path: str, kind: str, team: bool, restricted: bool, note: str) -> Dict[str, Any]:
    if kind not in KINDS:
        raise Refused("Unknown kind of source.")
    root = check_folder(path)
    name = name.strip() or os.path.basename(root) or root
    with _db() as conn:
        if conn.execute("SELECT 1 FROM sources WHERE revoked_at IS NULL AND lower(path)=lower(?) AND (approved_by=? OR team=1)", (root, owner)).fetchone():
            raise Refused("This folder is already approved.")
        source_id = f"src_{uuid.uuid4().hex[:12]}"
        conn.execute("INSERT INTO sources(id,name,kind,path,team,restricted,note,approved_by,approved_name,approved_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (source_id, _shown(name)[:120], kind, root, int(team), int(restricted), note.strip()[:1000], owner, owner_name, now()))
        return _source_view(conn.execute("SELECT * FROM sources WHERE id=?", (source_id,)).fetchone(), True)


def revoke_source(source_id: str, owner: str, *, admin: bool, shared: bool) -> None:
    """Ends the approval. Running collections stop before their next file. Collected files stay."""
    with _db() as conn:
        done = conn.execute("UPDATE sources SET revoked_at=? WHERE id=? AND revoked_at IS NULL AND (approved_by=? OR ? OR (team=1 AND ?))", (now(), source_id, owner, not shared, admin))
        if not done.rowcount:
            raise NotFound("Source not found.")


def _approved(conn: sqlite3.Connection, source_id: str, owner: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM sources WHERE id=? AND revoked_at IS NULL AND (approved_by=? OR team=1 OR ?)", (source_id, owner, not deployment_config.is_server_mode())).fetchone()
    if not row:
        raise NotFound("This source is not approved, or its approval ended.")
    # The folder may have been replaced by a link since the approval.
    if not os.path.isdir(row["path"]) or os.path.normcase(_real(row["path"])) != os.path.normcase(row["path"]):
        raise Refused("The folder of this source is not available, or it was replaced. Check it, then approve it again.")
    return row


def browse(source_id: str, owner: str, relative: str) -> Dict[str, Any]:
    """One level of an approved folder. Names and sizes only."""
    with _db() as conn:
        root = _approved(conn, source_id, owner)["path"]
    relative = clean_relative(relative)
    try:
        folder, items, more = _locate(root, relative), [], False
        with os.scandir(_long(folder)) as entries:
            for entry in entries:
                if len(items) >= 2000:
                    more = True
                    break
                try:
                    info = os.lstat(entry.path)
                    link = _is_link(info)
                    clean_relative(entry.name)
                    entry.name.encode("utf-8")
                except (OSError, ValueError):
                    continue
                folder_entry = stat.S_ISDIR(info.st_mode) and not link
                if link or folder_entry or stat.S_ISREG(info.st_mode):
                    items.append({"name": entry.name, "path": f"{relative}/{entry.name}".lstrip("/"), "folder": folder_entry, "link": link, "size": None if folder_entry or link else info.st_size})
    except OSError:
        raise Refused("This folder cannot be read.")
    items.sort(key=lambda i: (not i["folder"], i["name"].casefold()))
    return {"path": relative, "items": items, "more": more}


# ---- Plan ----

def settings_of(given: Dict[str, Any], mode: str) -> Dict[str, Any]:
    out: Dict[str, Any] = {}
    for key, default in DEFAULTS.items():
        value = given.get(key)
        value = default if value is None else int(value)
        if not 1 <= value <= MAXIMUM[key]:
            raise Refused(f"The limit {key.replace('_', ' ')} is outside the allowed range.")
        out[key] = value
    out["skip_duplicates"] = given.get("skip_duplicates") is not False
    out["keep_structure"] = given.get("keep_structure") is not False
    # Stored content is always hashed, because the hash is its address.
    out["sha256"] = mode != "metadata" or given.get("sha256") is not False
    out["triage"] = mode != "metadata" and bool(given.get("triage"))
    return out


def _stamp(seconds: float) -> str:
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return ""


def _row(path: str, size: Optional[int], *, modified: str = "", ref: str = "", status: str = "pending", reason: str = "", file_type: str = "") -> Dict[str, Any]:
    return {"path": path, "name": path.rstrip("/").rsplit("/", 1)[-1], "size": size, "modified": modified, "ref": ref, "status": status, "reason": reason, "file_type": file_type}


def _walk(root: str, start: str, notes: List[str]) -> Iterator[Dict[str, Any]]:
    """All entries below an approved folder. Links are reported and not followed."""
    folders, visited = [start], 0
    while folders:
        relative = folders.pop()
        try:
            with os.scandir(_long(_locate(root, relative))) as found:
                entries = sorted(found, key=lambda e: e.name)
        except (OSError, Refused):
            yield _row(_shown(relative) or ".", None, status="failed", reason="The folder cannot be read")
            continue
        if not entries and relative:
            yield _row(relative + "/", None, status="skipped", reason="Empty folder")
        below = []
        for entry in entries:
            visited += 1
            if visited > MAX_VISITED:
                notes.append(f"The folder has more than {MAX_VISITED:,} entries. The rest was not looked at.")
                return
            path = f"{relative}/{entry.name}".lstrip("/")
            try:
                clean_relative(path)
                path.encode("utf-8")
                info = os.lstat(_long(os.path.join(root, *path.split("/"))))
            except (Refused, UnicodeEncodeError) as exc:
                yield _row(_shown(path), None, status="skipped", reason=str(exc) if isinstance(exc, Refused) else "The name cannot be read as text")
                continue
            except OSError:
                yield _row(_shown(path), None, status="failed", reason="The file cannot be read")
                continue
            if _is_link(info):
                yield _row(path, None, status="skipped", reason="Links are not followed")
            elif stat.S_ISDIR(info.st_mode):
                below.append(path)
            elif stat.S_ISREG(info.st_mode):
                yield _row(path, info.st_size, modified=_stamp(info.st_mtime))
            else:
                yield _row(path, None, status="skipped", reason="Not a regular file")
        folders.extend(reversed(below))


def _plan_selected(root: str, paths: Iterable[str]) -> Iterator[Dict[str, Any]]:
    for path in paths:
        try:
            path = clean_relative(path)
            info = os.lstat(_long(_locate(root, path)))
            yield _row(path, info.st_size, modified=_stamp(info.st_mtime)) if stat.S_ISREG(info.st_mode) else _row(path, None, status="skipped", reason="Not a regular file")
        except Refused as exc:
            yield _row(_shown(path), None, status="skipped", reason=str(exc))
        except (OSError, ValueError):
            yield _row(_shown(path), None, status="failed", reason="The file cannot be read")


def _plan_upload(entries: Iterable[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
    for entry in entries:
        try:
            path = clean_relative(entry["path"])
            path.encode("utf-8")
            if not path:
                raise Refused("The name is empty")
            yield _row(path, int(entry["size"]), modified=str(entry.get("modified") or "")[:40])
        except (Refused, UnicodeEncodeError) as exc:
            yield _row(_shown(entry["path"]), None, status="skipped", reason=str(exc) if isinstance(exc, Refused) else "The name cannot be read as text")


def _plan_repository(hashes: Iterable[str]) -> Iterator[Dict[str, Any]]:
    for value in hashes:
        sample = malware_db.get_sample(str(value)) if re.fullmatch(r"[0-9a-fA-F]{64}", str(value)) else None
        if not sample:
            yield _row(_shown(value)[:80], None, status="failed", reason="Not in the Malware Repository")
        else:
            name = clean_name(sample["original_filename"])
            yield _row(name, sample["file_size"], ref=sample["sha256"])


def clean_name(value: Any) -> str:
    """A file name that is safe on every system. For archives and copies, not for the record of the original name."""
    name = re.sub(r'[<>:"/\\|?*\x00-\x1f\x7f\u200e\u200f\u202a-\u202e\u2066-\u2069]', "_", str(value or "")).strip(". ")[:180]
    return f"_{name}" if re.match(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\.|$)", name) else name or "file"


def _limited(rows: Iterable[Dict[str, Any]], settings: Dict[str, Any], mode: str, notes: List[str]) -> List[Dict[str, Any]]:
    """Applies the limits to what is known before a file is read. They are applied again while reading."""
    out: List[Dict[str, Any]] = []
    total, listed, seen = 0, 0, set()
    reading = mode != "metadata" or settings["sha256"]
    for row in rows:
        if listed >= settings["max_files"]:
            notes.append(f"The limit of {settings['max_files']:,} files was reached. More entries exist and are not listed here.")
            break
        if row["path"] in seen:
            continue
        seen.add(row["path"])
        listed += 1
        if row["status"] == "pending":
            size = row["size"] or 0
            if reading and size > settings["max_file"]:
                row.update(status="skipped", reason="Larger than the limit for one file")
            elif reading and total + size > settings["max_total"]:
                row.update(status="skipped", reason="The size limit of the collection is reached")
            elif not size:
                row.update(status="metadata", collected=now()) if mode == "metadata" else row.update(status="skipped", reason="Empty file")
            else:
                total += size
        out.append(row)
    return out


def _case_exists(case_id: Optional[int]) -> None:
    if case_id is None:
        return
    import ti_cases
    with ti_cases.connect() as conn:
        if not conn.execute("SELECT 1 FROM cases WHERE id=?", (case_id,)).fetchone():
            raise NotFound("The case does not exist.")


def create(owner: str, owner_name: str, *, name: str, source_id: str, mode: str, scope: Dict[str, Any], settings: Dict[str, Any], case_id: Optional[int] = None,
           listing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Plans a collection and starts it. For an upload it returns the files that the browser has to send."""
    if mode not in MODES:
        raise Refused("Unknown collection mode.")
    settings, notes = settings_of(settings, mode), []
    _case_exists(case_id)
    with _db() as conn:
        if conn.execute("SELECT COUNT(*) FROM collections WHERE owner_id=? AND status IN ('queued','running','receiving')", (owner,)).fetchone()[0] >= MAX_ACTIVE:
            raise Refused("Two collections are already running. Wait until one ends, or cancel it.")
    folder, restricted, note, root = "", False, "", ""
    if source_id == UPLOAD:
        if mode == "automatic":
            raise Refused("Automatic collection needs an approved folder.")
        source_name, kind, rows = "Analyst upload", UPLOAD, _plan_upload(scope.get("files") or [])
    elif source_id == REPOSITORY:
        if mode != "selected":
            raise Refused("Select samples of the Malware Repository.")
        source_name, kind, rows = "Malware Repository", REPOSITORY, _plan_repository(scope.get("paths") or [])
    elif source_id == LISTING:
        if mode != "metadata" or not listing:
            raise Refused("From a saved directory only names and metadata can be collected.")
        source_name, kind, restricted, note = listing["name"], LISTING, listing["restricted"], listing["note"]
        settings.update(sha256=False)
        rows = (_row(_shown(f["name"]), f["size"], modified=f.get("modified") or "", ref=f.get("reported_hash") or "", file_type=f.get("type") or "") for f in listing["files"])
        notes.append("Names and metadata from a listing that OpenDir Hunt saved. MANTIS did not contact the server, and it did not read or download a file.")
    else:
        with _db() as conn:
            source = _approved(conn, source_id, owner)
        root, source_name, kind, restricted, note = source["path"], source["name"], source["kind"], bool(source["restricted"]), source["note"]
        if mode == "selected" or mode == "metadata" and scope.get("paths"):
            rows = _plan_selected(root, scope.get("paths") or [])
        else:
            folder = "" if mode == "automatic" else clean_relative(scope.get("folder"))
            try:
                if not os.path.isdir(_long(_locate(root, folder))):
                    raise Refused("This folder does not exist in the source.")
            except OSError:
                raise Refused("This folder does not exist in the source.")
            rows = _walk(root, folder, notes)
    unchanged = 0
    if mode == "automatic":
        with _db() as conn:
            known = {(r["path"], r["size"], r["modified"]) for r in conn.execute("SELECT f.path,f.size,f.modified FROM files f JOIN collections c ON c.id=f.collection_id WHERE c.owner_id=? AND c.source_id=? AND f.stored=1", (owner, source_id))}
        fresh = []
        for row in rows:
            if (row["path"], row["size"], row["modified"]) in known:
                unchanged += 1
            else:
                fresh.append(row)
                if len(fresh) > settings["max_files"]:
                    break
        rows = fresh
    planned = _limited(rows, settings, mode, notes)
    if mode == "metadata" and (not settings["sha256"] or kind == UPLOAD):
        stamp = now()
        if kind == UPLOAD and settings["sha256"]:
            settings["sha256"] = False
            notes.append("The files stayed on the computer of the analyst, so no hash was calculated.")
        for row in planned:
            if row["status"] == "pending":
                row.update(status="metadata", collected=stamp)
    if not planned and not unchanged:
        raise Refused("The selection is empty. Select at least one file." if mode == "selected" or kind in (UPLOAD, REPOSITORY) else "There are no files here.")
    waiting = any(r["status"] == "pending" for r in planned)
    status = "completed" if not waiting else "receiving" if kind == UPLOAD else "queued"
    collection_id, stamp = f"ec_{uuid.uuid4().hex[:16]}", now()
    title = _shown(name.strip())[:200] or f"{source_name}, {stamp[:16].replace('T', ' ')}"
    scope_kept = {"folder": folder, "selected": len(planned) if mode == "selected" else 0, "listing_id": (listing or {}).get("id")}
    with _db() as conn:
        conn.execute("""INSERT INTO collections(id,name,owner_id,owner_name,source_id,source_name,source_kind,mode,scope,settings,restricted,note,status,limitations,unchanged,case_id,created_at,started_at,finished_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (collection_id, title, owner, owner_name, source_id, source_name, kind, mode, json.dumps(scope_kept), json.dumps(settings), int(restricted), note,
                     status if waiting else "running", json.dumps(notes), unchanged, case_id, stamp, stamp, None))
        conn.executemany("INSERT INTO files(collection_id,path,name,ref,size,modified,status,reason,file_type,collected_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                         [(collection_id, r["path"], r["name"], r["ref"], r["size"], r["modified"], r["status"], r["reason"], r["file_type"], r.get("collected")) for r in planned])
        pending = [dict(r) for r in conn.execute("SELECT id, path FROM files WHERE collection_id=? AND status='pending' ORDER BY id", (collection_id,))] if status == "receiving" else []
    if status == "completed":
        _finish(collection_id, status)
    elif status == "queued":
        _pool.submit(_run, collection_id)
    return {"id": collection_id, "status": status, "upload": pending}


# ---- Content ----

def _object(sha256: str) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", sha256 or ""):
        raise Refused("Invalid hash.")
    return STORE / "objects" / sha256[:2] / sha256


class _Stopped(Exception):
    pass


class _Intake:
    """Reads one file, with hashes and limits. `keep` writes the bytes to a part that has no name of the source."""

    def __init__(self, limit: int, keep: bool):
        self.limit, self.size, self.head = limit, 0, b""
        self.hashes = hashlib.sha256(), hashlib.sha1(), hashlib.md5()
        self.part = STORE / "incoming" / uuid.uuid4().hex if keep else None
        self.handle: Any = None
        if self.part:
            self.part.parent.mkdir(parents=True, exist_ok=True)
            self.handle = open(self.part, "xb")

    def write(self, data: bytes) -> None:
        self.size += len(data)
        if self.size > self.limit:
            raise Refused("Larger than the limit, or it grew while it was read")
        if len(self.head) < 65536:
            self.head += data[:65536 - len(self.head)]
        for digest in self.hashes:
            digest.update(data)
        if self.handle:
            self.handle.write(data)

    def close(self) -> Dict[str, Any]:
        if self.handle:
            self.handle.flush()
            self.handle.close()
        sha256, sha1, md5 = (d.hexdigest() for d in self.hashes)
        return {"sha256": sha256, "sha1": sha1, "md5": md5, "size": self.size, "file_type": malware_db.compute_file_metrics(self.head)["file_type"]}

    def discard(self) -> None:
        if self.handle and not self.handle.closed:
            self.handle.close()
        if self.part:
            self.part.unlink(missing_ok=True)


def _room(conn: sqlite3.Connection, collection: sqlite3.Row, size: int) -> int:
    """How many bytes this file may have now. Counts what the collection and the analyst already use."""
    settings = json.loads(collection["settings"])
    used = conn.execute("SELECT COALESCE(SUM(size),0) FROM files WHERE collection_id=? AND status IN ('collected','duplicate')", (collection["id"],)).fetchone()[0]
    owned = conn.execute("SELECT COALESCE(SUM(size),0) FROM (SELECT DISTINCT f.sha256, f.size FROM files f JOIN collections c ON c.id=f.collection_id WHERE c.owner_id=? AND f.stored=1)", (collection["owner_id"],)).fetchone()[0]
    room = min(settings["max_file"], settings["max_total"] - used)
    if size > room:
        raise Refused("The size limit of the collection is reached" if size <= settings["max_file"] else "Larger than the limit for one file")
    if collection["mode"] != "metadata":
        STORE.mkdir(parents=True, exist_ok=True)
        if owned + size > QUOTA:
            raise Refused(f"Your evidence storage of {QUOTA // GB} GB is full")
        if shutil.disk_usage(STORE).free < size + RESERVE:
            raise Refused("The disk of MANTIS has too little free space")
    return room


def _link(source: Any, target: Any) -> bool:
    """One physical file for both stores. Both only ever add and delete whole files, so they do not disturb each other."""
    try:
        os.link(source, target)
        return True
    except OSError:  # exists already, another disk, or a file system without hard links
        return False


def _register(conn: sqlite3.Connection, collection: sqlite3.Row, file_id: int, facts: Dict[str, Any], part: Optional[Path]) -> None:
    """Moves a complete part to its address and records the file, in one step for all writers."""
    settings, first = json.loads(collection["settings"]), None
    if part:
        target = _object(facts["sha256"])
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists() and target.stat().st_size == facts["size"]:
            part.unlink(missing_ok=True)
        elif collection["source_kind"] == REPOSITORY and _link(os.path.join(malware_db.SAMPLES_DIR, facts["sha256"]), target):
            part.unlink(missing_ok=True)
        else:
            os.replace(part, target)
        if not target.exists():
            raise OSError("The stored file is gone")
        first = conn.execute("SELECT f.id FROM files f JOIN collections c ON c.id=f.collection_id WHERE f.sha256=? AND f.stored=1 AND c.owner_id=? AND f.id<>? ORDER BY f.id LIMIT 1", (facts["sha256"], collection["owner_id"], file_id)).fetchone()
    status = "metadata" if not part else "duplicate" if first and settings["skip_duplicates"] else "collected"
    conn.execute("UPDATE files SET status=?,reason='',size=?,sha256=?,sha1=?,md5=?,file_type=?,stored=?,duplicate_of=?,collected_at=? WHERE id=?",
                 (status, facts["size"], facts["sha256"], facts["sha1"], facts["md5"], facts["file_type"], int(bool(part)), first["id"] if first else None, now(), file_id))


def _outcome(file_id: int, status: str, reason: str) -> None:
    with _lock, _db() as conn:
        conn.execute("UPDATE files SET status=?,reason=?,collected_at=? WHERE id=? AND status='pending'", (status, reason[:300], now(), file_id))


def _take(collection: sqlite3.Row, row: sqlite3.Row, chunks: Iterable[bytes]) -> None:
    """Stores or hashes one file from its chunks. An error affects only this file."""
    with _db() as conn:
        room = _room(conn, collection, row["size"] or 0)
    intake = _Intake(room, collection["mode"] != "metadata")
    try:
        for data in chunks:
            if _stop.get(collection["id"]):
                raise _Stopped
            intake.write(data)
        facts = intake.close()
        if not facts["size"]:
            raise Refused("Empty file")
        if collection["source_kind"] == UPLOAD and facts["size"] != row["size"]:
            raise Refused("The size differs from the size that the browser announced")
        if row["ref"] and row["ref"] != facts["sha256"]:
            raise Refused("The stored sample no longer matches its recorded SHA-256")
        with _lock, _db() as conn:
            if not conn.execute("SELECT 1 FROM collections WHERE id=?", (collection["id"],)).fetchone():
                raise _Stopped
            _register(conn, collection, row["id"], facts, intake.part)
    finally:
        intake.discard()
    if json.loads(collection["settings"])["triage"]:
        _triage_note(row["id"], facts["sha256"])


def _triage_note(file_id: int, sha256: str) -> None:
    import static_triage
    try:
        found = static_triage.analyse_file(_object(sha256), sha256)
        note = {"format": found["format"], "entropy": found["entropy"], "sections": len(found["sections"]), "imports": found["import_count"], "notes": [n.get("text") or n.get("title") or "" for n in found["notes"]][:5], "error": found["error"]}
    except (OSError, ValueError) as exc:
        note = {"error": str(exc)[:200] if isinstance(exc, ValueError) else "The file cannot be read"}
    with _db() as conn:
        conn.execute("UPDATE files SET triage=? WHERE id=?", (json.dumps(note), file_id))


def _chunks(handle: BinaryIO) -> Iterator[bytes]:
    while data := handle.read(CHUNK):
        yield data


def _run(collection_id: str) -> None:
    """Processes the pending files of a folder or of the Malware Repository."""
    with closing(_connect()):  # while it is open, SQLite does not merge its log after every file
        _process(collection_id)


def _process(collection_id: str) -> None:
    try:
        with _db() as conn:
            if not conn.execute("UPDATE collections SET status='running',error='' WHERE id=? AND status='queued'", (collection_id,)).rowcount:
                return
            collection = conn.execute("SELECT * FROM collections WHERE id=?", (collection_id,)).fetchone()
        while not _stop.get(collection_id):
            with _db() as conn:
                row = conn.execute("SELECT * FROM files WHERE collection_id=? AND status='pending' ORDER BY id LIMIT 1", (collection_id,)).fetchone()
                if row is None:
                    break
                # The approval can end while the collection runs, so it is read for every file.
                root = None if collection["source_kind"] == REPOSITORY else _approved(conn, collection["source_id"], collection["owner_id"])["path"]
            try:
                if root is None:
                    sample = malware_db.get_sample(row["ref"])
                    if not sample:
                        raise Refused("Not in the Malware Repository")
                    with open(sample["file_path"], "rb") as handle:
                        _take(collection, row, _chunks(handle))
                else:
                    with _open_inside(root, row["path"]) as handle:
                        _take(collection, row, _chunks(handle))
            except _Stopped:
                break
            except Refused as exc:
                _outcome(row["id"], "skipped", str(exc))
            except OSError:
                _outcome(row["id"], "failed", "The file cannot be read or stored")
        _finish(collection_id, _stop.get(collection_id) or "completed")
    except (Refused, NotFound) as exc:
        _finish(collection_id, "paused", str(exc))
    except Exception as exc:
        logger.exception("An evidence collection stopped (%s)", type(exc).__name__)
        _finish(collection_id, "failed", "The collection stopped because of an internal error. See the server log.")


def _finish(collection_id: str, status: str, error: str = "") -> None:
    if status in ("cancelled", "completed", "failed"):
        with _lock, _db() as conn:
            conn.execute("UPDATE files SET status='skipped',reason=? WHERE collection_id=? AND status='pending'", ("Cancelled before this file" if status == "cancelled" else "Not received", collection_id))
        # Before the end is visible: a collection that looks finished already shows its case and cannot be deleted.
        error = error or _link_case(collection_id, status)
    with _lock, _db() as conn:
        conn.execute("UPDATE collections SET status=?,error=?,finished_at=? WHERE id=? AND status IN ('queued','running','receiving','paused','interrupted')", (status, error, None if status == "paused" else now(), collection_id))
        _stop.pop(collection_id, None)


def receive(collection_id: str, file_id: int, access: Tuple[str, List[Any]], chunks: Iterable[bytes]) -> Dict[str, Any]:
    """The content of one planned file of an upload."""
    with _db() as conn:
        collection = _own(conn, collection_id, access)
        if collection["status"] != "receiving":
            raise Refused("This collection takes no more files.")
        row = conn.execute("SELECT * FROM files WHERE id=? AND collection_id=? AND status='pending'", (file_id, collection_id)).fetchone()
    if not row:
        raise NotFound("This file is not part of the collection, or it was already received.")
    with _lock:
        if collection_id in _busy:  # one after the other, so that the limits count every file
            raise Refused("Another file of this collection is being received.")
        _busy.add(collection_id)
    try:
        _take(collection, row, chunks)
    except _Stopped:
        pass
    except Refused as exc:
        _outcome(file_id, "skipped", str(exc))
    except OSError:
        _outcome(file_id, "failed", "The file cannot be stored")
    finally:
        _busy.discard(collection_id)
        if asked := _stop.get(collection_id):
            _finish(collection_id, asked)
    with _db() as conn:
        done = conn.execute("SELECT status, reason FROM files WHERE id=?", (file_id,)).fetchone()
        return {"file": dict(done) if done else None, "collection": conn.execute("SELECT status FROM collections WHERE id=?", (collection_id,)).fetchone()["status"]}


def control(collection_id: str, access: Tuple[str, List[Any]], action: str) -> Dict[str, Any]:
    """pause, cancel, resume, or finish (an upload in which the browser sends nothing more)."""
    with _lock, _db() as conn:
        row = _own(conn, collection_id, access)
        status = row["status"]
        upload = row["source_kind"] == UPLOAD
        if action == "resume":
            if status not in RESUMABLE:
                raise Refused("Only a paused or interrupted collection can be resumed.")
            if upload:
                pending = [dict(r) for r in conn.execute("SELECT id, path, size FROM files WHERE collection_id=? AND status='pending' ORDER BY id", (collection_id,))]
                conn.execute("UPDATE collections SET status='receiving',error='',finished_at=NULL WHERE id=?", (collection_id,))
                return {"id": collection_id, "status": "receiving", "upload": pending}
            _approved(conn, row["source_id"], row["owner_id"]) if row["source_kind"] in KINDS else None
            conn.execute("UPDATE collections SET status='queued',error='',finished_at=NULL WHERE id=?", (collection_id,))
        elif status not in ACTIVE + RESUMABLE:
            raise Refused("This collection has already ended.")
        elif action == "pause" and status not in ACTIVE:
            raise Refused("This collection is not running.")
        elif action == "finish" and not upload:
            raise Refused("Only an upload can be finished.")
        elif status == "running" or upload and collection_id in _busy:
            _stop[collection_id] = {"pause": "paused", "cancel": "cancelled", "finish": "completed"}[action]
            return {"id": collection_id, "status": "stopping"}
    if action == "resume":
        _pool.submit(_run, collection_id)
        return {"id": collection_id, "status": "queued"}
    _finish(collection_id, {"pause": "paused", "cancel": "cancelled", "finish": "completed"}[action])
    return {"id": collection_id, "status": {"pause": "paused", "cancel": "cancelled", "finish": "completed"}[action]}


# ---- Reading ----

def _own(conn: sqlite3.Connection, collection_id: str, access: Tuple[str, List[Any]]) -> sqlite3.Row:
    """A collection of another analyst looks like one that does not exist."""
    row = conn.execute(f"SELECT * FROM collections WHERE id=? AND {access[0]}", [collection_id, *access[1]]).fetchone()
    if not row:
        raise NotFound("Collection not found.")
    return row


def _numbers(conn: sqlite3.Connection, ids: List[str]) -> Dict[str, Dict[str, int]]:
    out: Dict[str, Dict[str, int]] = {}
    for at in range(0, len(ids), 500):
        part = ids[at:at + 500]
        for r in conn.execute(f"SELECT collection_id, status, COUNT(*) n, COALESCE(SUM(size),0) bytes FROM files WHERE collection_id IN ({','.join('?' * len(part))}) AND path NOT LIKE '%/' GROUP BY collection_id, status", part):  # an empty folder is listed, but it is not a file
            out.setdefault(r["collection_id"], {})[r["status"]] = r["n"]
            out[r["collection_id"]][f"{r['status']}_bytes"] = r["bytes"]
    return out


def _view(row: sqlite3.Row, n: Dict[str, int]) -> Dict[str, Any]:
    states = ("pending", "collected", "duplicate", "metadata", "skipped", "failed")
    total = sum(n.get(s, 0) for s in states)
    return {"id": row["id"], "name": row["name"], "owner": row["owner_name"], "source": {"id": row["source_id"], "name": row["source_name"], "kind": row["source_kind"], "label": KINDS.get(row["source_kind"]) or {UPLOAD: "Upload", REPOSITORY: "Malware Repository", LISTING: "Saved directory listing"}[row["source_kind"]]},
            "mode": row["mode"], "mode_label": MODES[row["mode"]], "scope": json.loads(row["scope"]), "settings": json.loads(row["settings"]), "restricted": bool(row["restricted"]), "note": row["note"],
            "status": "stopping" if _stop.get(row["id"]) and row["status"] in ACTIVE else row["status"], "error": row["error"], "limitations": json.loads(row["limitations"]), "unchanged": row["unchanged"],
            "created_at": row["created_at"], "finished_at": row["finished_at"],
            "counts": {"total": total, "processed": total - n.get("pending", 0), **{s: n.get(s, 0) for s in states}, "bytes": n.get("collected_bytes", 0) + n.get("duplicate_bytes", 0) + n.get("metadata_bytes", 0),
                       "pending_bytes": n.get("pending_bytes", 0), "new_bytes": n.get("collected_bytes", 0)}}


def _case_index(collection_id: str = "", actor: str = "", is_admin: bool = True) -> Dict[str, List[Dict[str, Any]]]:
    """Cases that refer to a collection or to one of its files. The case database is the only record of this."""
    import ti_cases
    with ti_cases.connect() as conn:
        rows = conn.execute("SELECT c.id, c.name, c.visibility, c.created_by, e.record_id FROM case_evidence e JOIN cases c ON c.id=e.case_id WHERE e.source=? AND e.kind='observation' AND (?='' OR e.record_id=? OR e.record_id LIKE ?) ORDER BY c.id",
                            (CASE_SOURCE, collection_id, collection_id, f"{collection_id}/%")).fetchall()
    out: Dict[str, Dict[int, Dict[str, Any]]] = {}
    for r in rows:
        if not ti_cases._can_access_row(r, actor, is_admin):
            continue
        collection, _, single = r["record_id"].partition("/")
        case = out.setdefault(collection, {}).setdefault(r["id"], {"id": r["id"], "case_id": f"TI-{r['id']:06d}", "name": r["name"], "whole": False, "files": 0})
        case["files"] += bool(single)
        case["whole"] = case["whole"] or not single
    return {key: list(cases.values()) for key, cases in out.items()}


def _cases_of(collection_id: str) -> List[Dict[str, Any]]:
    return _case_index(collection_id).get(collection_id, [])


def history(access: Tuple[str, List[Any]], *, actor: str = "", is_admin: bool = True) -> List[Dict[str, Any]]:
    with _db() as conn:
        rows = conn.execute(f"SELECT * FROM collections WHERE {access[0]} ORDER BY created_at DESC, rowid DESC LIMIT 1000", access[1]).fetchall()
        numbers = _numbers(conn, [r["id"] for r in rows])
    cases = _case_index(actor=actor, is_admin=is_admin)
    return [{**_view(r, numbers.get(r["id"], {})), "cases": cases.get(r["id"], [])} for r in rows]


_FILE = "id, path, name, size, modified, status, reason, collected_at, sha256, sha1, md5, file_type, stored, duplicate_of, classification, triage, ref"


def _file_view(row: sqlite3.Row, restricted: bool) -> Dict[str, Any]:
    out = {k: row[k] for k in ("id", "path", "name", "size", "modified", "status", "reason", "collected_at", "sha256", "sha1", "md5", "file_type", "classification", "duplicate_of")}
    return {**out, "stored": bool(row["stored"]), "reference": row["ref"], "triage": json.loads(row["triage"]) if row["triage"] else None, "restricted": restricted}


def unlink_case(case_id: int) -> Dict[str, Any]:
    """Clear case_id references in evidence_collections.db without deleting any collections or stored objects."""
    if not os.path.isfile(DB_PATH):
        return {"unlinked": 0}
    with _db() as conn:
        cur = conn.execute("UPDATE collections SET case_id = NULL WHERE case_id = ?", (int(case_id),))
        return {"unlinked": int(cur.rowcount or 0)}


def _retention_cue(note: str, created_at: str) -> Optional[Dict[str, Any]]:
    """Passive informational cue when a collection handling note specifies a past retention date or age (never deletes)."""
    from datetime import datetime, timezone
    text = str(note or "")
    if not text:
        return None
    today = datetime.now(timezone.utc).date()
    m_date = re.search(r"\b(20\d{2}-\d{2}-\d{2})\b", text)
    if m_date:
        try:
            target = datetime.strptime(m_date.group(1), "%Y-%m-%d").date()
            if today > target:
                return {"past_due": True, "target_date": m_date.group(1), "message": f"Handling note mentions {m_date.group(1)} (past due). Review retention policy manually; MANTIS never auto-deletes."}
            return {"past_due": False, "target_date": m_date.group(1), "message": f"Handling note mentions {m_date.group(1)}."}
        except ValueError:
            pass
    m_days = re.search(r"\b(?:retain|keep|retention)\s+(?:for\s+)?(\d{1,4})\s+days?\b", text, re.I)
    if m_days and created_at:
        try:
            days = int(m_days.group(1))
            started = datetime.fromisoformat(str(created_at).replace("Z", "+00:00")).date()
            age = (today - started).days
            if age > days:
                return {"past_due": True, "age_days": age, "limit_days": days, "message": f"Collection is {age} days old (handling note specifies {days} days). Review retention manually; MANTIS never auto-deletes."}
        except Exception:
            pass
    return None


def detail(collection_id: str, access: Tuple[str, List[Any]], files: bool = True, *, actor: str = "", is_admin: bool = True) -> Dict[str, Any]:
    with _db() as conn:
        row = _own(conn, collection_id, access)
        view = _view(row, _numbers(conn, [collection_id]).get(collection_id, {}))
        if files:
            view["files"] = [_file_view(r, bool(row["restricted"])) for r in conn.execute(f"SELECT {_FILE} FROM files WHERE collection_id=? ORDER BY id", (collection_id,))]
    cue = _retention_cue(view.get("note", ""), view.get("created_at", ""))
    return {**view, "cases": _case_index(collection_id, actor, is_admin).get(collection_id, []), "retention_cue": cue}


def search_files(
    access: Tuple[str, List[Any]],
    q: str = "",
    file_type: str = "",
    classification: str = "",
    min_bytes: Optional[int] = None,
    max_bytes: Optional[int] = None,
    date_from: str = "",
    date_to: str = "",
    limit: int = 50,
    offset: int = 0,
) -> Dict[str, Any]:
    """Owner-scoped cross-collection file and hash search preserving restricted-source boundaries."""
    limit = max(1, min(int(limit), 200))
    offset = max(0, int(offset))
    clauses = [re.sub(r"\bowner_id\b", "c.owner_id", access[0])]  # the condition can be wrapped, such as COALESCE(owner_id, '')
    args: List[Any] = list(access[1])
    q_clean = (q or "").strip().lower()
    if q_clean:
        clauses.append("(instr(lower(f.name), ?) > 0 OR instr(lower(f.path), ?) > 0 OR (c.restricted = 0 AND (lower(f.sha256) LIKE ? OR lower(f.sha1) LIKE ? OR lower(f.md5) LIKE ?)))")
        args.extend([q_clean, q_clean, f"%{q_clean}%", f"%{q_clean}%", f"%{q_clean}%"])
    if file_type:
        clauses.append("lower(f.file_type) = ?")
        args.append(file_type.strip().lower())
    if classification and classification in CLASSES:
        clauses.append("f.classification = ?")
        args.append(classification)
    if min_bytes is not None:
        clauses.append("f.size >= ?")
        args.append(max(0, int(min_bytes)))
    if max_bytes is not None:
        clauses.append("f.size <= ?")
        args.append(max(0, int(max_bytes)))
    if date_from:
        clauses.append("COALESCE(NULLIF(f.collected_at, ''), c.created_at) >= ?")
        args.append(date_from.strip())
    if date_to:
        clauses.append("COALESCE(NULLIF(f.collected_at, ''), c.created_at) <= ?")
        args.append(date_to.strip() + ("T23:59:59Z" if len(date_to.strip()) == 10 else ""))
    where = " AND ".join(clauses)
    with _db() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM files f JOIN collections c ON c.id = f.collection_id WHERE {where}", args).fetchone()[0]
        rows = conn.execute(
            f"SELECT f.*, c.name AS collection_name, c.restricted AS col_restricted, c.source_name AS source_name, c.created_at AS collection_created_at "
            f"FROM files f JOIN collections c ON c.id = f.collection_id WHERE {where} ORDER BY f.id DESC LIMIT ? OFFSET ?",
            args + [limit, offset],
        ).fetchall()
    items = []
    for r in rows:
        restricted = bool(r["col_restricted"])
        fv = _file_view(r, restricted)
        if restricted:
            fv["sha256"] = ""
            fv["sha1"] = ""
            fv["md5"] = ""
        items.append({
            **fv,
            "collection_id": r["collection_id"],
            "collection_name": r["collection_name"],
            "source_name": r["source_name"],
            "collection_created_at": r["collection_created_at"],
        })
    return {"total": int(total or 0), "limit": limit, "offset": offset, "items": items}


def verify_collection_integrity(collection_id: str, access: Tuple[str, List[Any]]) -> Dict[str, Any]:
    """Non-destructive on-demand SHA-256 re-verification of stored objects in a collection."""
    with _db() as conn:
        row = _own(conn, collection_id, access)
        stored_rows = conn.execute(
            "SELECT id, path, sha256 FROM files WHERE collection_id = ? AND stored = 1 AND sha256 != ''",
            (collection_id,),
        ).fetchall()
    verified = 0
    missing = 0
    mismatch = 0
    issues: List[Dict[str, Any]] = []
    seen_hashes: Dict[str, str] = {}
    for r in stored_rows:
        expected = str(r["sha256"]).lower()
        if expected in seen_hashes:
            status = seen_hashes[expected]
        else:
            obj_path = _object(expected)
            if not obj_path.is_file():
                status = "missing"
            else:
                h = hashlib.sha256()
                try:
                    with open(obj_path, "rb") as fh:
                        for chunk in iter(lambda: fh.read(65536), b""):
                            h.update(chunk)
                    status = "verified" if h.hexdigest().lower() == expected else "mismatch"
                except OSError:
                    status = "missing"
            seen_hashes[expected] = status
        if status == "verified":
            verified += 1
        elif status == "missing":
            missing += 1
            if len(issues) < 50:
                issues.append({"file_id": r["id"], "path": visible(r["path"]), "status": "missing"})
        else:
            mismatch += 1
            if len(issues) < 50:
                issues.append({"file_id": r["id"], "path": visible(r["path"]), "status": "mismatch"})
    return {
        "collection_id": collection_id,
        "checked_at": now(),
        "total_stored": len(stored_rows),
        "verified": verified,
        "missing": missing,
        "mismatch": mismatch,
        "issues": issues,
    }


def manifest(collection_id: str, access: Tuple[str, List[Any]], *, actor: str = "", is_admin: bool = True) -> Dict[str, Any]:
    view = detail(collection_id, access, actor=actor, is_admin=is_admin)
    if view["restricted"]:
        raise Refused("The source is marked as restricted, so its manifest cannot be exported.")
    keep = ("path", "size", "modified", "status", "reason", "collected_at", "sha256", "sha1", "md5", "file_type", "classification")
    counts = {k: v for k, v in view["counts"].items() if k not in ("pending_bytes", "new_bytes")}
    return {"format": "mantis-evidence-manifest-1", "generated_at": now(), "collection": {"id": view["id"], "name": view["name"], "owner": view["owner"], "source": {k: view["source"][k] for k in ("name", "label")}, "mode": view["mode_label"],
            "scope": view["scope"], "settings": view["settings"], "status": view["status"], "started_at": view["created_at"], "finished_at": view["finished_at"], "error": view["error"], "limitations": view["limitations"],
            "unchanged_files_left_out": view["unchanged"], "handling_note": view["note"], "cases": [c["case_id"] for c in view["cases"]], "counts": counts},
            "files": [{k: f[k] for k in keep} for f in view["files"]]}


# ---- One file ----

def one_file(file_id: int, access: Tuple[str, List[Any]], *, content: bool = False, leaves: str = "") -> Dict[str, Any]:
    """A file of an own collection. `leaves` names an action that hands the file to others, which a restricted source forbids."""
    with _db() as conn:
        row = conn.execute(f"SELECT f.*, c.name collection_name, c.restricted, c.source_name FROM files f JOIN collections c ON c.id=f.collection_id WHERE f.id=? AND {access[0]}", [file_id, *access[1]]).fetchone()
    if not row:
        raise NotFound("File not found.")
    if leaves and row["restricted"]:
        raise Refused(f"The source is marked as restricted, so {leaves}")
    out = {**_file_view(row, bool(row["restricted"])), "collection_id": row["collection_id"], "collection_name": row["collection_name"], "source_name": row["source_name"]}
    if content:
        if not row["stored"]:
            raise Refused("The content of this file was not collected.")
        out["object"] = _object(row["sha256"])
        if not out["object"].is_file():
            raise Refused("The stored file is missing from the disk. Security software may have removed it.")
    return out


def classify(file_id: int, access: Tuple[str, List[Any]], value: str) -> Dict[str, Any]:
    if value not in CLASSES:
        raise Refused("Unknown classification.")
    one_file(file_id, access)
    with _db() as conn:
        conn.execute("UPDATE files SET classification=? WHERE id=?", (value, file_id))
    return one_file(file_id, access)


TRIAGE_TIMEOUT_S = max(5, int(os.environ.get("MANTIS_EVIDENCE_TRIAGE_TIMEOUT_S", "30")))
_TRIAGE_SLOT = threading.BoundedSemaphore(1)


def triage(file_id: int, access: Tuple[str, List[Any]], timeout_s: Optional[int] = None) -> Dict[str, Any]:
    import static_triage

    found = one_file(file_id, access, content=True)
    limit = TRIAGE_TIMEOUT_S if timeout_s is None else max(1, int(timeout_s))
    if not _TRIAGE_SLOT.acquire(blocking=False):
        raise Refused("Static triage is busy. Try again shortly.")
    try:
        result = static_triage.analyse_file_bounded(found["object"], found["sha256"], timeout_s=limit)
        return {"name": visible(found["name"]), **result}
    except (TimeoutError, ValueError) as exc:
        raise Refused(str(exc)) from exc
    except OSError as exc:
        raise Refused("Static triage could not read the stored file.") from exc
    finally:
        _TRIAGE_SLOT.release()


def protected_zip(file_id: int, access: Tuple[str, List[Any]]) -> Tuple[bytes, str]:
    found = one_file(file_id, access, content=True, leaves="its files cannot be downloaded.")
    name = clean_name(found["name"])
    return malware_db.protected_archive(name, found["object"].read_bytes()), f"{os.path.splitext(name)[0]}_{found['sha256'][:8]}.zip"


def to_repository(file_id: int, access: Tuple[str, List[Any]], user_name: str) -> Dict[str, Any]:
    """Adds one file to the Malware Repository, which every analyst of a Team Server can read."""
    found = one_file(file_id, access, content=True, leaves="its files cannot be added to the Malware Repository.")
    confirmed = found["classification"] == "malware"
    text = f"From evidence collection {found['collection_id']} ({found['collection_name']}), source {found['source_name']}, path {visible(found['path'])}. " + ("An analyst confirmed it as malware." if confirmed else "Not confirmed as malware.")
    stored = os.path.join(malware_db.SAMPLES_DIR, found["sha256"])
    if not os.path.exists(stored):
        _link(found["object"], stored)
    saved = malware_db.add_sample(found["object"].read_bytes(), clean_name(found["name"]), tags=["evidence-collection", "confirmed-malware" if confirmed else "unconfirmed"], description=text, uploaded_by=user_name)
    if saved["sha256"] != found["sha256"]:
        raise Refused("The stored file no longer matches its recorded SHA-256.")
    return {"sha256": saved["sha256"], "duplicate": bool(saved["duplicate"])}


def lab_copy(file_id: int, access: Tuple[str, List[Any]], folder: Path) -> Path:
    """A private copy for Binary Lab. Tools may write next to their input, so they never get the stored evidence itself."""
    found = one_file(file_id, access, content=True, leaves="its files cannot be handed to Binary Lab, which can use an AI service.")
    folder.mkdir(parents=True, exist_ok=False)
    target = folder / clean_name(found["name"])
    shutil.copyfile(found["object"], target)
    return target


# ---- Cases ----

def _case_records(view: Dict[str, Any], file_ids: Optional[List[int]]) -> List[Dict[str, Any]]:
    common = {"kind": "observation", "source": CASE_SOURCE, "collected_at": view["created_at"]}
    if file_ids is None:
        snapshot = {"record_type": "evidence collection", "collection_id": view["id"], "source": view["source"]["name"], "mode": view["mode_label"], "status": view["status"], "files": view["counts"]["total"],
                    "stored": view["counts"]["collected"] + view["counts"]["duplicate"], "failed": view["counts"]["failed"], "skipped": view["counts"]["skipped"], "owner": view["owner"], "handling_note": view["note"]}
        title = f"Evidence collection {view['id'] if view['restricted'] else view['name']}"
        return [{**common, "title": title[:300], "record_id": view["id"], "snapshot": {k: snapshot[k] for k in ("record_type", "collection_id", "status", "owner", "handling_note")} if view["restricted"] else snapshot}]
    if view["restricted"]:
        raise Refused("The source is marked as restricted, so names and hashes of its files stay out of cases. Add the whole collection as a reference.")
    files = {f["id"]: f for f in view["files"]}
    if any(i not in files for i in file_ids):
        raise NotFound("File not found.")
    return [{**common, "title": f"Evidence file {visible(files[i]['name'])[:200]}", "record_id": f"{view['id']}/{i}", "collected_at": files[i]["collected_at"] or view["created_at"],
             "snapshot": {"record_type": "evidence file", "collection_id": view["id"], "collection": view["name"], "path": visible(files[i]["path"])[:2000], "size": files[i]["size"], "sha256": files[i]["sha256"] or "Not calculated", "md5": files[i]["md5"] or "", "sha1": files[i]["sha1"] or "",
                          "file_type": files[i]["file_type"] or "Unknown", "classification": CLASSES[files[i]["classification"]], "collection_status": files[i]["status"], "owner": view["owner"], "handling_note": view["note"]}} for i in file_ids]


def add_to_case(collection_id: str, access: Tuple[str, List[Any]], actor: str, target: Dict[str, Any], note: str, file_ids: Optional[List[int]], *, is_admin: bool = True) -> Dict[str, Any]:
    """Links the collection or single files. A case gets references with metadata, and the files stay in the store of their owner."""
    import ti_cases
    return ti_cases.add_to_case(target, actor, note, evidence=_case_records(detail(collection_id, access), file_ids), is_admin=is_admin)


def _link_case(collection_id: str, status: str) -> str:
    """Links the case that was chosen at the start, when the numbers are final. Returns the text of a problem."""
    access = ("1=1", [])
    with _db() as conn:
        row = conn.execute("SELECT case_id, owner_name, status FROM collections WHERE id=?", (collection_id,)).fetchone()
        if status == "failed" or not row or row["case_id"] is None or row["status"] not in ACTIVE + RESUMABLE:
            return ""
        stored = conn.execute("SELECT 1 FROM files WHERE collection_id=? AND status IN ('collected','duplicate','metadata') LIMIT 1", (collection_id,)).fetchone()
    if status == "cancelled" and not stored:
        return ""
    try:
        import ti_cases
        ti_cases.add_to_case({"case_id": row["case_id"]}, row["owner_name"], "", evidence=_case_records({**detail(collection_id, access), "status": status}, None), is_admin=False)
    except (KeyError, ValueError, LookupError, sqlite3.Error):
        return "The collection could not be added to the selected case. Add it again."
    return ""


# ---- Deletion ----

def delete(collection_id: str, access: Tuple[str, List[Any]], *, actor: str = "", is_admin: bool = True) -> Dict[str, Any]:
    """Deletes a collection, and stored files that no other collection uses. A case that refers to it blocks the deletion."""
    with _lock:
        with _db() as conn:
            row = _own(conn, collection_id, access)
            if row["status"] in ACTIVE:
                raise Refused("Cancel the collection first.")
            if _cases_of(collection_id):
                visible = _case_index(collection_id, actor, is_admin).get(collection_id, [])
                names = ", ".join(case["case_id"] for case in visible[:5])
                raise Refused(f"A case refers to this evidence{f' ({names})' if names else ''}. Remove the case reference before deleting it.")
            hashes = [r["sha256"] for r in conn.execute("SELECT DISTINCT sha256 FROM files WHERE collection_id=? AND stored=1", (collection_id,))]
            conn.execute("DELETE FROM collections WHERE id=?", (collection_id,))
            for sha256 in hashes:  # the oldest remaining file of this analyst takes the place of the first one
                left = [r["id"] for r in conn.execute("SELECT f.id FROM files f JOIN collections c ON c.id=f.collection_id WHERE f.sha256=? AND f.stored=1 AND c.owner_id=? ORDER BY f.id", (sha256, row["owner_id"]))]
                if left:
                    conn.execute("UPDATE files SET duplicate_of=NULL,status='collected' WHERE id=?", (left[0],))
                    conn.executemany("UPDATE files SET duplicate_of=? WHERE id=?", [(left[0], i) for i in left[1:]])
            unused = [h for h in hashes if not conn.execute("SELECT 1 FROM files WHERE sha256=? AND stored=1 LIMIT 1", (h,)).fetchone()]
        removed = 0
        for sha256 in unused:  # after the commit, so a failure leaves an unused file and never a missing one
            try:
                _object(sha256).unlink(missing_ok=True)
                removed += 1
            except OSError:
                logger.warning("A stored evidence file could not be deleted.")
    return {"deleted": collection_id, "files_removed": removed, "files_kept": len(hashes) - len(unused)}
