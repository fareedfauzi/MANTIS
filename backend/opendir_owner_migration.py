"""Owners for saved directories of OpenDir Hunt (version 3 of opendir_hunt.db).

opendir_hunt.init_db() calls upgrade(). It makes a verified copy first and then changes everything in one transaction.

    python backend/opendir_owner_migration.py [path]

This is a rehearsal. It copies the database into memory, migrates the copy, checks it and prints counts. The file is only
read. The rollback is described in UPGRADE.md.
"""
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Callable, Dict, List

VERSION = 3
TABLES = ("opendir_directories", "opendir_discovery_sources", "opendir_files", "opendir_hunting_jobs", "opendir_job_events", "opendir_settings",
          "opendir_directory_snapshots", "opendir_watchlist", "opendir_change_events")
# When a provider saw the page, the labels it gave the host, when an analyst reviewed a directory, and what a hunt answered.
NEW_COLUMNS = (("opendir_discovery_sources", "observed_at"), ("opendir_discovery_sources", "labels"), ("opendir_directories", "reviewed_at"),
               ("opendir_hunting_jobs", "coverage"), ("opendir_hunting_jobs", "result_ids"))


def _columns(conn: sqlite3.Connection, table: str) -> List[str]:
    return [r[1] for r in conn.execute(f"PRAGMA table_info({table})")]


def _rebuild(conn: sqlite3.Connection, table: str, extra: str, unique: str) -> None:
    """SQLite cannot drop a UNIQUE rule, so the table is copied with its IDs. References of other tables stay valid."""
    sql = conn.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()[0]
    new, found = re.subn(r"(\burl TEXT NOT NULL) UNIQUE", r"\1", sql)
    if found != 1:
        raise RuntimeError(f"{table} has an unexpected structure")
    indexes = [r[0] for r in conn.execute("SELECT sql FROM sqlite_master WHERE type='index' AND tbl_name=? AND sql IS NOT NULL", (table,))]
    columns = ", ".join(_columns(conn, table))
    last = conn.execute("SELECT seq FROM sqlite_sequence WHERE name=?", (table,)).fetchone()
    conn.execute(new.rstrip().removesuffix(")").replace(table, table + "_v3", 1) + f",{extra} UNIQUE({unique}))")
    conn.execute(f"INSERT INTO {table}_v3 ({columns}) SELECT {columns} FROM {table}")
    conn.execute(f"DROP TABLE {table}")
    conn.execute(f"ALTER TABLE {table}_v3 RENAME TO {table}")
    if last:  # an ID of a deleted row is never given again
        conn.execute("DELETE FROM sqlite_sequence WHERE name=?", (table,))
        conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES (?, ?)", (table, last[0]))
    for index in indexes:
        conn.execute(index)


def counts(conn: sqlite3.Connection) -> Dict[str, int]:
    return {t: conn.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}


def migrate(conn: sqlite3.Connection, protect: Callable[[], object] = lambda: None) -> bool:
    """All steps or none, and nothing on a second run. `protect` makes the backup inside the transaction, before the first change.

    The owner is the analyst whose hunts found the directory. With several analysts or none it stays empty, which is for administrators."""
    done = lambda: conn.execute("SELECT 1 FROM opendir_schema_migrations WHERE version=?", (VERSION,)).fetchone()
    if done():
        return False
    conn.commit()
    level, conn.isolation_level = conn.isolation_level, None
    conn.execute("PRAGMA foreign_keys = OFF")  # has no effect inside a transaction
    try:
        conn.execute("BEGIN IMMEDIATE")
        if done():  # asked again inside the transaction, because another process can have been faster
            conn.execute("ROLLBACK")
            return False
        before = counts(conn)
        if any(before.values()):
            protect()
        _rebuild(conn, "opendir_directories", " owner_id TEXT NOT NULL DEFAULT '',", "owner_id, url")
        _rebuild(conn, "opendir_files", "", "directory_id, url")
        for table, column in NEW_COLUMNS:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} TEXT")
        conn.execute("""UPDATE opendir_directories SET owner_id = COALESCE((SELECT CASE WHEN COUNT(DISTINCT j.created_by)=1 THEN MIN(j.created_by) END
                        FROM opendir_discovery_sources s JOIN opendir_hunting_jobs j ON j.id=s.job_id WHERE s.directory_id=opendir_directories.id), '')""")
        conn.execute("CREATE INDEX idx_opendir_dir_owner ON opendir_directories(owner_id, last_seen)")
        conn.execute("INSERT INTO opendir_schema_migrations(version, applied_at) VALUES (?, strftime('%Y-%m-%dT%H:%M:%SZ','now'))", (VERSION,))
        if counts(conn) != before or conn.execute("PRAGMA foreign_key_check").fetchone():
            raise RuntimeError("The migrated copy is not complete")
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.isolation_level = level
    return True


def upgrade(conn: sqlite3.Connection, path: str) -> bool:
    """Copy first, then migrate. Without a verified copy of existing records nothing is changed."""
    import data_safety
    return migrate(conn, lambda: data_safety.ensure_backup(path, f"before-v{VERSION}"))


def rehearse(path: str) -> Dict[str, object]:
    memory = sqlite3.connect(":memory:")
    source = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True)
    try:
        source.backup(memory)
        before = counts(memory)
        changed = migrate(memory)
        return {"changed": changed, "rows": counts(memory), "complete": counts(memory) == before,
                "with_owner": memory.execute("SELECT COUNT(*) FROM opendir_directories WHERE owner_id<>''").fetchone()[0],
                "without_owner": memory.execute("SELECT COUNT(*) FROM opendir_directories WHERE owner_id=''").fetchone()[0], "integrity": memory.execute("PRAGMA integrity_check").fetchone()[0]}
    finally:
        source.close()
        memory.close()


if __name__ == "__main__":
    print("Rehearsal in memory. The file is not changed.")
    for name, value in rehearse(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "opendir_hunt.db")).items():
        print(f"{name}: {value}")
