"""Protects user data when MANTIS is updated.

main.py calls protect_before_upgrade() before any module opens a database. When this release changes the structure or
the stored records of a database, a verified copy is written to data/backups/ first. See UPGRADE.md.

Rules for every change to stored data:
- Raise the number in SCHEMA_VERSIONS when a database gets a new column, table or one-time rewrite.
- Migrations add; they run repeatedly without effect and never empty or recreate a database.
- Files that MANTIS writes belong in runtime_file(), never in a file that Git tracks.
- A database of a removed feature is listed in RETIRED_DATABASES. MANTIS never opens it again. An administrator can copy
  it to data/archive/ with: python backend/data_safety.py archive-retired
"""
import contextlib
import glob
import itertools
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, List

logger = logging.getLogger("mantis.data_safety")

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
KEEP_BACKUPS = 2

# Database file -> version of its stored structure. A missing entry means that this release does not change it.
SCHEMA_VERSIONS = {
    "aem.db": 3,
    "credential_stealer.db": 2,
    "cti_articles.db": 3,
    "discord_c2_dump.db": 2,
    "infra_hunts.db": 2,
    "opendir_hunt.db": 3,
    "reputation_feeds.db": 2,
    "sample_similarity.db": 2,
    "telegram_intel.db": 2,
    "threat_hunting.db": 2,
    "users.db": 2,
    "x_monitor.db": 2,
}
_PATH_OVERRIDES = {"credential_stealer.db": "MANTIS_CS_DB", "opendir_hunt.db": "MANTIS_OPENDIR_DB", "reputation_feeds.db": "MANTIS_REPUTATION_FEEDS_DB", "sample_similarity.db": "MANTIS_SIMILARITY_DB", "telegram_intel.db": "TG_DB_PATH", "x_monitor.db": "MANTIS_X_MONITOR_DB"}

RETIRED_DATABASES = ("infra_pivoting.db",)


class BackupError(RuntimeError):
    """The upgrade must not continue because existing data could not be copied."""


def runtime_file(name: str) -> str:
    """Path for a file that MANTIS writes. The first use starts from the copy shipped with (or left in) data/."""
    folder = os.path.join(DATA_DIR, "state")
    path, shipped = os.path.join(folder, name), os.path.join(DATA_DIR, name)
    if not os.path.exists(path) and os.path.isfile(shipped):
        os.makedirs(folder, exist_ok=True)
        shutil.copy2(shipped, path)
    return path


def backup_database(path: str, label: str, folder: str = "") -> str:
    """Consistent copy of a database, including changes that are still in its write-ahead log.

    Old copies are removed only in data/backups/, not in another `folder`."""
    prune, folder = not folder, folder or os.path.join(DATA_DIR, "backups")
    os.makedirs(folder, exist_ok=True)
    size = sum(os.path.getsize(path + suffix) for suffix in ("", "-wal") if os.path.exists(path + suffix))
    if shutil.disk_usage(folder).free < size * 1.1 + 50_000_000:
        raise BackupError(f"{os.path.basename(path)} needs {size / 1e9:.1f} GB of free disk space for its backup.")
    name = os.path.basename(path)
    target = os.path.join(folder, f"{name}.{label}-{time.strftime('%Y%m%d-%H%M%S')}.bak")
    source = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=rw", uri=True, timeout=30)
    copy, done = sqlite3.connect(target + ".part"), False
    try:
        source.backup(copy)
        tables = "SELECT COUNT(*) FROM sqlite_master"
        if source.execute(tables).fetchone() != copy.execute(tables).fetchone():
            raise BackupError(f"The backup of {name} is incomplete.")
        if copy.execute("PRAGMA quick_check(1)").fetchone()[0] != "ok":
            raise BackupError(f"The backup of {name} is damaged.")
        done = True
    except sqlite3.Error as exc:
        raise BackupError(f"{name} could not be copied: {exc}") from exc
    finally:
        copy.close()
        source.close()
        if not done:
            os.remove(target + ".part")
    os.replace(target + ".part", target)
    older = sorted(f for f in os.listdir(folder) if f.startswith(f"{name}.{label}-") and f.endswith(".bak"))
    for old in older[:-KEEP_BACKUPS] if prune else []:
        os.remove(os.path.join(folder, old))
    logger.info("Backed up %s to %s", name, target)
    return target


def add_column(conn: sqlite3.Connection, table: str, column: str, declaration: str) -> None:
    """Adds a column that is missing. After an update several requests can open the database at the same moment, then one of them is first."""
    if column in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
        return
    try:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {declaration}")
    except sqlite3.OperationalError as exc:
        if "duplicate column name" not in str(exc):
            raise


def _tables(conn: sqlite3.Connection) -> Dict[str, str]:
    return dict(conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_stat%'"))


def holds_same_records(path: str, copy: str) -> bool:
    """True when `copy` is an undamaged database with the tables and rows that are now saved in `path`. Both files are only read."""
    missing = object()
    try:
        with contextlib.closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)) as now, \
             contextlib.closing(sqlite3.connect(Path(copy).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as then:
            now.text_factory = then.text_factory = bytes  # damaged text must not stop the comparison
            if then.execute("PRAGMA integrity_check(1)").fetchone()[0] not in (b"ok", "ok"):
                return False
            present, copied = _tables(now), _tables(then)
            if set(copied) - set(present):
                return False
            for name, sql in present.items():
                rows = f"SELECT * FROM \"{name.decode().replace(chr(34), chr(34) * 2)}\" NOT INDEXED"
                if name not in copied:  # an empty table that this release has just added is no difference
                    if now.execute(rows).fetchone():
                        return False
                elif copied[name] != sql or any(a != b for a, b in itertools.zip_longest(now.execute(rows), then.execute(rows), fillvalue=missing)):
                    return False
        return True
    except sqlite3.Error:
        return False


def ensure_backup(path: str, label: str) -> str:
    """A checked copy of the present records next to the database, in backups/. Raises BackupError when there is none.

    A migration calls this inside its write transaction, before its first change, so that no other program can add records
    in between. main.py has usually made the copy already. A damaged, incomplete or older copy does not count and stays."""
    name, folder = os.path.basename(path), os.path.join(os.path.dirname(path), "backups")
    if os.environ.get("MANTIS_SKIP_UPGRADE_BACKUP") == "1":
        logger.warning("Upgrading %s without a backup (MANTIS_SKIP_UPGRADE_BACKUP=1)", name)
        return ""
    for copy in sorted(glob.glob(os.path.join(glob.escape(folder), f"{glob.escape(name)}.{label}-*.bak")), reverse=True):
        if holds_same_records(path, copy):
            return copy
        logger.warning("%s is damaged or does not hold the present records of %s", copy, name)
    copy = backup_database(path, label, folder)
    if not holds_same_records(path, copy):
        raise BackupError(f"The backup of {name} does not hold the present records.")
    return copy


def _restrict(folder: str) -> None:
    """Only the current user and the administrators of the computer can open the folder and its files."""
    if os.name != "nt":
        os.chmod(folder, 0o700)
        return
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    who = subprocess.run([os.path.join(system, "whoami.exe"), "/user", "/fo", "csv", "/nh"], capture_output=True, text=True)
    sid = who.stdout.strip().rsplit(",", 1)[-1].strip('"')
    if who.returncode or not sid.startswith("S-1-"):
        raise BackupError("The access rights of the archive folder could not be set.")
    grants = [arg for owner in (sid, "S-1-5-18", "S-1-5-32-544") for arg in ("/grant:r", f"*{owner}:(OI)(CI)F")]
    if subprocess.run([os.path.join(system, "icacls.exe"), folder, "/inheritance:r", *grants], capture_output=True).returncode:
        raise BackupError("The access rights of the archive folder could not be set.")


def archive_retired() -> List[str]:
    """Copies the databases of removed features to data/archive/ and checks the copies. The originals stay in place."""
    made = []
    for name in RETIRED_DATABASES:
        path, folder = os.path.join(DATA_DIR, name), os.path.join(DATA_DIR, "archive")
        if not os.path.isfile(path):
            continue
        os.makedirs(folder, exist_ok=True)
        _restrict(folder)
        target = backup_database(path, "retired", folder)
        copy = sqlite3.connect(Path(target).resolve().as_uri() + "?mode=ro&immutable=1", uri=True)
        try:
            if copy.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise BackupError(f"The archive of {name} is damaged: {target}")
        finally:
            copy.close()
        made.append(target)
    return made


@contextlib.contextmanager
def _one_process():
    """Two MANTIS processes that start together take turns. SQLite releases the lock when a process ends."""
    folder = os.path.join(DATA_DIR, "state")
    os.makedirs(folder, exist_ok=True)
    lock = sqlite3.connect(os.path.join(folder, "upgrade.lock"), timeout=1800, isolation_level=None)
    try:
        lock.execute("BEGIN EXCLUSIVE")
        yield
    except sqlite3.OperationalError as exc:
        raise BackupError(f"Another MANTIS process is still upgrading the data: {exc}") from exc
    finally:
        lock.close()


def protect_before_upgrade() -> List[str]:
    """Copies each database that this release changes, once. Raises BackupError before anything was modified."""
    with _one_process():
        return _protect()


def _protect() -> List[str]:
    record = os.path.join(DATA_DIR, "state", "schema_versions.json")
    try:
        with open(record, encoding="utf-8") as handle:
            seen: Dict[str, int] = json.load(handle)
    except (OSError, ValueError):
        seen = {}
    made = []
    for name, version in SCHEMA_VERSIONS.items():
        if int(seen.get(name, 1)) >= version:
            continue
        path = os.environ.get(_PATH_OVERRIDES.get(name, "")) or os.path.join(DATA_DIR, name)
        if os.path.exists(path) and os.path.getsize(path):
            if os.environ.get("MANTIS_SKIP_UPGRADE_BACKUP") == "1":
                logger.warning("Upgrading %s without a backup (MANTIS_SKIP_UPGRADE_BACKUP=1)", name)
            else:
                print(f"[MANTIS] Backing up {name} before the upgrade...", flush=True)
                made.append(backup_database(path, f"before-v{version}"))
        seen[name] = version
        os.makedirs(os.path.dirname(record), exist_ok=True)
        with open(record + ".tmp", "w", encoding="utf-8") as handle:
            json.dump(seen, handle, indent=2)
        os.replace(record + ".tmp", record)
    return made


def main_guard() -> None:
    try:
        protect_before_upgrade()
    except (BackupError, OSError) as exc:
        raise SystemExit(f"[MANTIS] The upgrade stopped and no data was changed. {exc}\nSee UPGRADE.md, section \"The upgrade stops\".")


if __name__ == "__main__":
    if sys.argv[1:] != ["archive-retired"]:
        raise SystemExit("Usage: python data_safety.py archive-retired")
    try:
        copies = archive_retired()
    except (BackupError, OSError) as error:
        raise SystemExit(f"[MANTIS] The archive was not completed. The original files were not changed. {error}")
    print("\n".join(f"Archived: {target}" for target in copies) or "No databases of removed features were found.")
