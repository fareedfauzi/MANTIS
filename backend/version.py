"""Single source of truth for the MANTIS release version (semantic versioning).

The version lives in VERSION at the repository root. Bump it there, add a
CHANGELOG.md entry, then tag the release as v<version>.
"""
from pathlib import Path

_VERSION_FILE = Path(__file__).resolve().parent.parent / "VERSION"


def _read_version() -> str:
    try:
        value = _VERSION_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return "0.0.0-unknown"
    return value or "0.0.0-unknown"


__version__ = _read_version()
