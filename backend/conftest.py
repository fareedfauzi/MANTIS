"""Shared by all tests. Loaded before every test file, so the guards below hold while the application is imported."""
import ipaddress
import socket
import sys
from pathlib import Path

import pytest

_REPO = Path(__file__).resolve().parents[1]
# These modules open the databases, write .env and start tasks when they are imported.
_APPLICATION = ("main", "auth_service")


def _in_use(repo: Path) -> bool:
    """Whether this folder holds the data or settings of somebody. A copy made for tests and a fresh checkout do not."""
    return not (repo / ".mantis-test-copy").exists() and ((repo / ".env").exists() or (repo / "backend" / "data" / "users.db").exists())


class _KeepLiveData:
    def find_spec(self, name, path=None, target=None):
        if name in _APPLICATION and _in_use(_REPO):
            raise ImportError(f"This test imports {name}, which writes to the data of the MANTIS in this folder. Run: python backend/run_isolated_tests.py")
        return None


sys.meta_path.insert(0, _KeepLiveData())


# ---- No test may leave the computer or reach the MANTIS that somebody uses ----
_connect, _connect_ex, _getaddrinfo = socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo


def _local(host) -> bool:
    host = host.decode() if isinstance(host, bytes) else host
    if host in (None, "", "localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _check(address) -> None:
    if isinstance(address, tuple) and (address[1] == 9999 or not _local(address[0])):
        raise OSError("Tests may only connect to their own servers on this computer.")


def _guarded_connect(self, address):
    _check(address)
    return _connect(self, address)


def _guarded_connect_ex(self, address):
    _check(address)
    return _connect_ex(self, address)


def _guarded_getaddrinfo(host, *args, **kwargs):
    if not _local(host):
        try:
            ipaddress.ip_address(host)
        except ValueError:
            raise socket.gaierror("Tests do not look up names.") from None
    return _getaddrinfo(host, *args, **kwargs)


socket.socket.connect, socket.socket.connect_ex, socket.getaddrinfo = _guarded_connect, _guarded_connect_ex, _guarded_getaddrinfo


@pytest.fixture(autouse=True)
def _no_pause_from_other_tests():
    """A rate limit that one test simulates must not pause the provider for the next test."""
    yield
    for module, names in {"intel_query": ("_RATE_PAUSES", "_VT_RELATIONS"), "ktip_features": ("_PAUSED",)}.items():
        for name in names:
            getattr(sys.modules.get(module), name, {}).clear()


@pytest.fixture
def ai_terms_confirmed(monkeypatch):
    """For tests of what the AI reads from a provider: an administrator confirmed the terms of every source that can be confirmed."""
    import ai_provider_normalizers

    monkeypatch.setenv("MANTIS_AI_TERMS_CONFIRMED", ",".join(ai_provider_normalizers.AI_UNCONFIRMED))
