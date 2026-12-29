"""Lightweight persistence store for MANTIS Visualization Tools.

Follows the same SQLite + WAL + owner-isolation pattern as ti_cases.py so both
Workstation and Team Server deployments persist diagrams, flow charts, mindmaps,
map charts, Mermaid diagrams, charts, and Markdown documents safely with
optional Case Manager links.
"""
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

DATA_DIR = Path(__file__).resolve().parent / "data"
DATA_DIR.mkdir(exist_ok=True)

VALID_TOOL_TYPES = frozenset({
    "diagram",
    "flowchart",
    "mindmap",
    "mapchart",
    "mermaid",
    "chart",
    "markdown",
})
MAX_PAYLOAD_BYTES = 2 * 1024 * 1024  # 2 MB per visualization document


class ConflictError(Exception):
    """Raised when an optimistic-concurrency update sees a stale updated_at."""


def _db_path() -> Path:
    override = os.environ.get("MANTIS_VISUALIZATIONS_DB", "").strip()
    return Path(override) if override else (DATA_DIR / "visualizations.db")


@contextmanager
def connect():
    path = _db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA busy_timeout=5000")
    try:
        with db:
            yield db
    finally:
        db.close()


def init() -> None:
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS visualizations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id TEXT NOT NULL,
            case_id INTEGER,
            tool_type TEXT NOT NULL,
            title TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_viz_owner_tool ON visualizations(owner_id, tool_type, updated_at DESC);
        CREATE INDEX IF NOT EXISTS idx_viz_case ON visualizations(case_id, updated_at DESC);
        """)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _validate_tool_type(tool_type: str) -> str:
    t = str(tool_type or "").strip().lower()
    if t not in VALID_TOOL_TYPES:
        raise ValueError(f"Unsupported tool_type '{tool_type}'")
    return t


def report_png(value: Any) -> Optional[str]:
    """Validate a bounded PNG before it can be embedded in a report."""
    import base64
    import binascii
    import io
    from PIL import Image

    if not isinstance(value, str) or len(value) > 480_000:
        return None
    try:
        data = base64.b64decode(value, validate=True)
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return None
        with Image.open(io.BytesIO(data), formats=["PNG"]) as image:
            if max(image.size) > 1600 or getattr(image, "n_frames", 1) != 1:
                return None
            image.verify()
    except (ValueError, OSError, SyntaxError, binascii.Error, Image.DecompressionBombError):
        return None
    return value


def _serialize_payload(payload: Any) -> str:
    from ai_provider_normalizers import has_restrictions
    if has_restrictions(payload):  # other people can open a linked document, and the license belongs to one account
        raise ValueError("The license of this provider does not allow saving its records in a visualization.")
    if isinstance(payload, dict) and "_report_png" in payload:
        if not report_png(payload["_report_png"]):
            raise ValueError("Invalid or oversized visualization preview")
    raw = json.dumps(payload if payload is not None else {}, ensure_ascii=False)
    if len(raw.encode("utf-8")) > MAX_PAYLOAD_BYTES:
        raise ValueError("Visualization payload exceeds 2 MB limit")
    return raw


def _row_to_summary(row: sqlite3.Row) -> Dict[str, Any]:
    return {
        "id": row["id"],
        "owner_id": row["owner_id"],
        "case_id": row["case_id"],
        "tool_type": row["tool_type"],
        "title": row["title"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def _row_to_full(row: sqlite3.Row) -> Dict[str, Any]:
    item = _row_to_summary(row)
    try:
        item["payload"] = json.loads(row["payload_json"])
    except Exception:
        item["payload"] = {}
    return item


def list_docs(
    owner_id: str,
    is_admin: bool = False,
    tool_type: Optional[str] = None,
    case_id: Optional[int] = None,
) -> List[Dict[str, Any]]:
    """Own documents. With `case_id`, every document linked to that shared case, whoever owns it."""
    init()
    clauses: List[str] = []
    args: List[Any] = []
    if not is_admin and case_id is None:
        clauses.append("owner_id = ?")
        args.append(owner_id)
    if tool_type:
        clauses.append("tool_type = ?")
        args.append(_validate_tool_type(tool_type))
    if case_id is not None:
        clauses.append("case_id = ?")
        args.append(int(case_id))
    where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
    with connect() as db:
        rows = db.execute(
            f"SELECT id, owner_id, case_id, tool_type, title, created_at, updated_at FROM visualizations{where} ORDER BY updated_at DESC LIMIT 500",
            args,
        ).fetchall()
    return [_row_to_summary(r) for r in rows]


def get_doc(doc_id: int, owner_id: str, is_admin: bool = False, shared: bool = False) -> Optional[Dict[str, Any]]:
    """`shared` also allows a document of someone else that is linked to a case. Unlinked drafts stay private."""
    init()
    with connect() as db:
        row = db.execute("SELECT * FROM visualizations WHERE id = ?", (int(doc_id),)).fetchone()
    if not row:
        return None
    if not is_admin and row["owner_id"] != owner_id and not (shared and row["case_id"] is not None):
        raise PermissionError("Forbidden")
    return _row_to_full(row)


def create_doc(
    owner_id: str,
    tool_type: str,
    title: str,
    payload: Any,
    case_id: Optional[int] = None,
) -> Dict[str, Any]:
    init()
    t = _validate_tool_type(tool_type)
    clean_title = str(title or "").strip()[:200] or "Untitled"
    raw_payload = _serialize_payload(payload)
    now = _now_iso()
    with connect() as db:
        cur = db.execute(
            "INSERT INTO visualizations(owner_id, case_id, tool_type, title, payload_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
            (owner_id, int(case_id) if case_id is not None else None, t, clean_title, raw_payload, now, now),
        )
        row = db.execute("SELECT * FROM visualizations WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _row_to_full(row)


def update_doc(
    doc_id: int,
    owner_id: str,
    is_admin: bool = False,
    title: Optional[str] = None,
    payload: Any = None,
    case_id: Any = ...,
    expected_updated_at: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    init()
    with connect() as db:
        row = db.execute("SELECT * FROM visualizations WHERE id = ?", (int(doc_id),)).fetchone()
        if not row:
            return None
        if not is_admin and row["owner_id"] != owner_id:
            raise PermissionError("Forbidden")
        if expected_updated_at and row["updated_at"] != expected_updated_at:
            raise ConflictError(
                f"Document was modified concurrently (server updated_at={row['updated_at']})"
            )
        new_title = row["title"] if title is None else (str(title).strip()[:200] or "Untitled")
        new_payload = row["payload_json"] if payload is None else _serialize_payload(payload)
        new_case_id = row["case_id"] if case_id is ... else (int(case_id) if case_id is not None else None)
        # Linking to a case does not change the document, so an open studio may keep saving.
        now = row["updated_at"] if title is None and payload is None else _now_iso()
        db.execute(
            "UPDATE visualizations SET title = ?, payload_json = ?, case_id = ?, updated_at = ? WHERE id = ?",
            (new_title, new_payload, new_case_id, now, int(doc_id)),
        )
        updated = db.execute("SELECT * FROM visualizations WHERE id = ?", (int(doc_id),)).fetchone()
    return _row_to_full(updated)


def unlink_case(case_id: int) -> int:
    """Clear dangling case_id references when a TI Case is deleted."""
    init()
    with connect() as db:
        cur = db.execute(
            "UPDATE visualizations SET case_id = NULL WHERE case_id = ?",
            (int(case_id),),
        )
        return cur.rowcount


def duplicate_doc(
    doc_id: int,
    owner_id: str,
    is_admin: bool = False,
    case_id_override: Any = ...,
) -> Optional[Dict[str, Any]]:
    orig = get_doc(doc_id, owner_id=owner_id, is_admin=is_admin, shared=True)
    if not orig:
        return None
    copy_title = f"{orig['title']} (Copy)"[:200]
    target_case = orig["case_id"] if case_id_override is ... else case_id_override
    return create_doc(
        owner_id=owner_id,
        tool_type=orig["tool_type"],
        title=copy_title,
        payload=orig["payload"],
        case_id=target_case,
    )


def delete_doc(doc_id: int, owner_id: str, is_admin: bool = False) -> bool:
    init()
    with connect() as db:
        row = db.execute("SELECT owner_id FROM visualizations WHERE id = ?", (int(doc_id),)).fetchone()
        if not row:
            return False
        if not is_admin and row["owner_id"] != owner_id:
            raise PermissionError("Forbidden")
        db.execute("DELETE FROM visualizations WHERE id = ?", (int(doc_id),))
    return True
