"""Hash lookups for the Sample Downloader (VirusTotal, MalwareBazaar, MalShare) and downloads (the first two).

A lookup sends only the hash. MalwareBazaar delivers each sample in a protected ZIP
archive (password "infected"); MANTIS verifies the member in memory and returns the original archive.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import logging
import os
import tempfile
from zipfile import BadZipFile
from typing import Any, Dict, Iterator

from fastapi import HTTPException
import requests
import pyzipper

logger = logging.getLogger(__name__)
NAMES = {"virustotal": "VirusTotal", "malwarebazaar": "MalwareBazaar", "malshare": "MalShare"}
BAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
VT_FILE_URL = "https://www.virustotal.com/api/v3/files/"
_KEY_VARIABLES = {"virustotal": ("VT_API_KEY",), "malwarebazaar": ("ABUSECH_API_KEY", "MANTIS_ABUSECH_KEY"), "malshare": ("MALSHARE_API_KEY",)}


_SWITCHES = {"virustotal": "vt", "malwarebazaar": "abusech", "malshare": "malshare"}


def _server_key(provider: str) -> str:
    """The key of the server, or nothing when the analysts of a Team Server may not use it."""
    from intel_query import provider_server_key
    return provider_server_key(_SWITCHES[provider], _KEY_VARIABLES[provider])


def server_keys() -> Dict[str, bool]:
    """Which repositories have a key in the environment of the server. The keys themselves are never sent."""
    return {name: bool(_server_key(name)) for name in _KEY_VARIABLES}


def api_key(provider: str, key: str = "") -> str:
    found = (key or "").strip() or _server_key(provider)
    if not found:
        raise HTTPException(status_code=401, detail=f"Add a key for {NAMES[provider]} in Settings.")
    return found


def _request(provider: str, method: str, url: str, **options: Any) -> requests.Response:
    try:
        return requests.request(method, url, **options)
    except requests.exceptions.Timeout:
        raise HTTPException(status_code=504, detail=f"{NAMES[provider]} did not answer in time.")
    except requests.exceptions.RequestException as exc:
        logger.warning("%s request failed: %s", NAMES[provider], type(exc).__name__)
        raise HTTPException(status_code=502, detail=f"{NAMES[provider]} could not be reached.")


def _raise_for_status(provider: str, status: int) -> None:
    name = NAMES[provider]
    if status == 401:
        raise HTTPException(status_code=401, detail=f"{name} rejected the key.")
    if status == 403:
        raise HTTPException(status_code=403, detail=f"{name} does not allow this request with your key.")
    if status == 429:
        raise HTTPException(status_code=429, detail=f"The {name} request limit is reached.")
    if status != 200:
        raise HTTPException(status_code=502, detail=f"{name} answered with an error (HTTP {status}).")


def _raise_for_bazaar(state: str) -> None:
    """MalwareBazaar reports problems in `query_status`, also with HTTP 200."""
    state = str(state or "").lower()
    if state in {"hash_not_found", "file_not_found", "no_results"}:
        raise HTTPException(status_code=404, detail="MalwareBazaar does not have this sample.")
    if "blacklist" in state:
        raise HTTPException(status_code=403, detail="MalwareBazaar has blocked this account.")
    if "auth" in state or "api_key" in state:
        raise HTTPException(status_code=401, detail="MalwareBazaar rejected the Auth-Key.")
    if "limit" in state or "quota" in state:
        raise HTTPException(status_code=429, detail="The MalwareBazaar request limit is reached.")
    if state != "ok":
        raise HTTPException(status_code=502, detail="MalwareBazaar gave an unexpected answer.")


def _bazaar_lookup(file_hash: str, key: str) -> Dict[str, Any]:
    response = _request("malwarebazaar", "POST", BAZAAR_URL, headers={"Auth-Key": key}, data={"query": "get_info", "hash": file_hash}, timeout=(10, 30))
    try:
        body = response.json()
    except ValueError:
        body = {}
    state = body.get("query_status") if isinstance(body, dict) else ""
    if response.status_code != 200 and not state:
        _raise_for_status("malwarebazaar", response.status_code)
    _raise_for_bazaar(state)
    rows = body.get("data")
    row = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
    if not row or not row.get("sha256_hash"):
        raise HTTPException(status_code=404, detail="MalwareBazaar does not have this sample.")
    reporter = "an anonymous contributor" if str(row.get("anonymous")) == "1" else row.get("reporter") or ""
    return {
        "sha256": str(row["sha256_hash"]).lower(), "sha1": row.get("sha1_hash") or "", "md5": row.get("md5_hash") or "",
        "file_name": row.get("file_name") or "", "file_type": row.get("file_type") or "", "file_size": int(row.get("file_size") or 0),
        "family": row.get("signature") or "", "first_seen": f"{row['first_seen'].replace(' ', 'T')}Z" if row.get("first_seen") else "",
        "tags": [str(t) for t in row.get("tags") or []][:12],
        "source": f"MalwareBazaar (abuse.ch){f', reported by {reporter}' if reporter else ''}",
        "url": f"https://bazaar.abuse.ch/sample/{str(row['sha256_hash']).lower()}/", "downloadable": True,
    }


def _virustotal_lookup(file_hash: str, key: str) -> Dict[str, Any]:
    response = _request("virustotal", "GET", VT_FILE_URL + file_hash, headers={"x-apikey": key}, timeout=(10, 30))
    if response.status_code == 404:
        raise HTTPException(status_code=404, detail="VirusTotal does not know this hash.")
    _raise_for_status("virustotal", response.status_code)
    try:
        row = response.json()["data"]["attributes"]
        sha256 = str(row["sha256"]).lower()
    except (ValueError, KeyError, TypeError):
        raise HTTPException(status_code=502, detail="VirusTotal gave an unexpected answer.")
    seen = row.get("first_submission_date")
    return {
        "sha256": sha256, "sha1": row.get("sha1") or "", "md5": row.get("md5") or "",
        "file_name": row.get("meaningful_name") or next(iter(row.get("names") or []), ""), "file_type": row.get("type_description") or "",
        "file_size": int(row.get("size") or 0), "family": (row.get("popular_threat_classification") or {}).get("suggested_threat_label") or "",
        "first_seen": datetime.fromtimestamp(seen, timezone.utc).isoformat() if seen else "", "tags": [str(t) for t in row.get("tags") or []][:12],
        "source": "VirusTotal", "url": f"https://www.virustotal.com/gui/file/{sha256}",
        "downloadable": row.get("downloadable"),  # says that the file is stored, not that this key may download it
    }


def _malshare_problem(result: Dict[str, Any]) -> None:
    if result.get("error"):
        status = int(result.get("http_status") or 502)
        raise HTTPException(status_code=status, detail=result["error"])


def _malshare_lookup(file_hash: str, key: str) -> Dict[str, Any]:
    """The same request and saved answers as IOC Search. Metadata only."""
    from intel_query import query_malshare_hash
    result = query_malshare_hash(file_hash, key)
    _malshare_problem(result)
    if result.get("lookup_status"):
        raise HTTPException(status_code=404, detail="MalShare does not have this sample.")
    row = result["normalized"]["sample"]
    known = row["sha256"] or row["sha1"] or row["md5"]
    return {
        "sha256": row["sha256"], "sha1": row["sha1"], "md5": row["md5"], "file_name": row["filename"], "file_type": row["file_type"],
        "file_size": 0, "family": "", "first_seen": "", "tags": [], "source": "MalShare",
        "url": f"https://malshare.com/sample.php?action=detail&hash={known}", "downloadable": None, "collected_at": result.get("collected_at") or "",
    }


def malshare_quota(key: str) -> Dict[str, Any]:
    from intel_query import query_malshare_limit
    result = query_malshare_limit(api_key("malshare", key))
    _malshare_problem(result)
    if not result.get("quota"):
        raise HTTPException(status_code=502, detail="MalShare gave an unexpected answer.")
    return {**result["quota"], "collected_at": result["collected_at"]}


_LOOKUPS = {"malwarebazaar": _bazaar_lookup, "virustotal": _virustotal_lookup, "malshare": _malshare_lookup}


def lookup(provider: str, file_hash: str, key: str) -> Dict[str, Any]:
    found = _LOOKUPS[provider](file_hash, api_key(provider, key))
    return {"hash": file_hash, "provider": provider, "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), **{k: v for k, v in found.items() if k != "collected_at" or v}}


class _ProtectedArchive:
    """The unchanged protected archive after streaming verification."""

    def __init__(self, stream, size: int):
        self.headers = {"Content-Length": str(size)}
        self._stream = stream

    def iter_content(self, chunk_size: int = 1024 * 1024) -> Iterator[bytes]:
        while chunk := self._stream.read(chunk_size):
            yield chunk

    def close(self) -> None:
        self._stream.close()


def _verify_archive(chunks: Iterator[bytes], file_hash: str) -> _ProtectedArchive:
    limit = 512 * 1024 * 1024
    stream = tempfile.TemporaryFile()
    verified = False
    try:
        size = 0
        for chunk in chunks:
            size += len(chunk)
            if size > limit:
                raise HTTPException(413, "The sample archive exceeds the size limit.")
            stream.write(chunk)
        stream.seek(0)
        algorithm = {32: "md5", 40: "sha1", 64: "sha256"}[len(file_hash)]
        digest = hashlib.new(algorithm, usedforsecurity=False)
        with pyzipper.AESZipFile(stream) as archive:
            members = [entry for entry in archive.infolist() if not entry.is_dir()]
            if len(members) != 1 or not members[0].flag_bits & 1:
                raise HTTPException(502, "Expected one encrypted sample member. Nothing was saved.")
            member = members[0]
            if member.file_size > limit:
                raise HTTPException(413, "The sample exceeds the size limit.")
            expanded = 0
            with archive.open(member, pwd=b"infected") as data:
                while chunk := data.read(1024 * 1024):
                    expanded += len(chunk)
                    if expanded > limit:
                        raise HTTPException(413, "The sample exceeds the size limit.")
                    digest.update(chunk)
        if digest.hexdigest() != file_hash.lower():
            raise HTTPException(422, "Sample hash mismatch. Nothing was saved.")
        stream.seek(0)
        verified = True
        return _ProtectedArchive(stream, size)
    except (BadZipFile, pyzipper.zipfile.BadZipFile, RuntimeError, NotImplementedError) as exc:
        raise HTTPException(502, "The encrypted sample could not be verified. Nothing was saved.") from exc
    finally:
        if not verified:
            stream.close()


def open_bazaar_sample(file_hash: str, key: str) -> _ProtectedArchive:
    """Starts a download. The API accepts SHA-256 only, so other hashes are looked up first."""
    sha256 = file_hash if len(file_hash) == 64 else _bazaar_lookup(file_hash, key)["sha256"]
    response = _request("malwarebazaar", "POST", BAZAAR_URL, headers={"Auth-Key": key}, data={"query": "get_file", "sha256_hash": sha256}, stream=True, timeout=(10, 120))
    try:
        rest = response.iter_content(chunk_size=1024 * 1024)
        first = next(rest, b"")
        if response.status_code == 200 and first.startswith(b"PK"):
            from itertools import chain
            return _verify_archive(chain((first,), rest), file_hash)
        try:
            body = json.loads(first)
        except ValueError:
            body = {}
        if isinstance(body, dict) and body.get("query_status"):
            _raise_for_bazaar(body["query_status"] if body["query_status"] != "ok" else "no_archive")
        _raise_for_status("malwarebazaar", response.status_code)
        raise HTTPException(status_code=502, detail="MalwareBazaar did not send a protected archive, so nothing was saved.")
    except requests.exceptions.RequestException:
        raise HTTPException(status_code=502, detail="The connection to MalwareBazaar was interrupted.")
    except OSError as exc:
        raise HTTPException(507, "Temporary sample storage failed.") from exc
    finally:
        response.close()
