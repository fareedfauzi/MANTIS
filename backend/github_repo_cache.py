"""Shared GitHub ZIP archive cache reused across SIGMA, YARA, and Threat Hunting Library.

Prevents downloading the same multi-format repository multiple times when
routing Sigma rules, YARA rules, and hunting queries to their respective
MANTIS modules. Supports both branch refs and pinned 40-char commit SHAs.
"""

import io
import json
import os
import re
import threading
import time
from pathlib import Path
from typing import Dict, Optional, Tuple
from urllib.parse import quote

import requests

BASE_DIR = Path(__file__).resolve().parent
CACHE_DIR = Path(
    os.environ.get("MANTIS_REPO_ARCHIVE_CACHE")
    or (BASE_DIR / "data" / "repo_archive_cache")
)
COMMIT_RE = re.compile(r"^[a-f0-9]{7,40}$", re.I)
DEFAULT_TTL_SECONDS = int(os.environ.get("MANTIS_REPO_CACHE_TTL_S", "900"))
MAX_ARCHIVE_BYTES = 250 * 1024 * 1024
_LOCK = threading.Lock()


def _safe_key(repo: str, ref: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", f"{repo}__{ref}")


def archive_url(repo: str, ref: str, is_commit: Optional[bool] = None) -> str:
    commit = COMMIT_RE.fullmatch(ref) is not None if is_commit is None else bool(is_commit)
    if commit:
        return f"https://github.com/{repo}/archive/{quote(ref, safe='')}.zip"
    return f"https://github.com/{repo}/archive/refs/heads/{quote(ref, safe='')}.zip"


def fetch_github_archive(
    repo: str,
    ref: str,
    *,
    is_commit: Optional[bool] = None,
    etag: str = "",
    last_modified: str = "",
    max_age_seconds: int = DEFAULT_TTL_SECONDS,
    timeout_seconds: int = 180,
    progress_cb=None,
) -> Tuple[Optional[bytes], Dict[str, str]]:
    """Return (zip_bytes_or_None_on_304, headers), reusing a fresh local cache when valid."""
    commit = COMMIT_RE.fullmatch(ref) is not None if is_commit is None else bool(is_commit)
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    key = _safe_key(repo, ref)
    zip_path = CACHE_DIR / f"{key}.zip"
    meta_path = CACHE_DIR / f"{key}.json"

    with _LOCK:
        if zip_path.is_file() and meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                age = time.time() - float(meta.get("fetched_at", 0))
                # Pinned commits are immutable; branch archives reuse cache within TTL
                if commit or (max_age_seconds > 0 and age < max_age_seconds):
                    cached_headers = meta.get("headers") or {}
                    if etag and cached_headers.get("ETag") == etag:
                        return None, cached_headers
                    return zip_path.read_bytes(), cached_headers
            except Exception:
                pass

    url = archive_url(repo, ref, is_commit=commit)
    headers = {"User-Agent": "MANTIS-Repo-Sync/2.0"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    last_err: Optional[Exception] = None
    for attempt in range(3):
        try:
            with requests.get(url, headers=headers, stream=True, timeout=(15, 90)) as resp:
                if resp.status_code == 304:
                    return None, dict(resp.headers)
                if resp.status_code == 404:
                    raise FileNotFoundError("Repository branch not found")
                if resp.status_code in (429, 502, 503) and attempt < 2:
                    time.sleep(attempt + 1)
                    continue
                if resp.status_code != 200:
                    raise RuntimeError(f"Repository archive returned HTTP {resp.status_code}")
                length = int(resp.headers.get("Content-Length") or 0)
                if length > MAX_ARCHIVE_BYTES:
                    raise ValueError("Repository archive exceeds the 250 MB limit")
                buf = io.BytesIO()
                deadline = time.monotonic() + max(15, timeout_seconds)
                for chunk in resp.iter_content(256 * 1024):
                    if time.monotonic() > deadline:
                        raise TimeoutError(f"Download timed out after {timeout_seconds}s")
                    if not chunk:
                        continue
                    if buf.tell() + len(chunk) > MAX_ARCHIVE_BYTES:
                        raise ValueError("Repository archive exceeds the 250 MB limit")
                    buf.write(chunk)
                    if progress_cb:
                        progress_cb(buf.tell(), length or None)
                payload = buf.getvalue()
                resp_headers = dict(resp.headers)
                with _LOCK:
                    tmp_zip = zip_path.with_suffix(".zip.tmp")
                    tmp_zip.write_bytes(payload)
                    os.replace(tmp_zip, zip_path)
                    meta_path.write_text(
                        json.dumps({"repo": repo, "ref": ref, "fetched_at": time.time(), "headers": resp_headers}),
                        encoding="utf-8",
                    )
                return payload, resp_headers
        except (FileNotFoundError, ValueError, TimeoutError):
            raise
        except requests.Timeout as exc:
            last_err = TimeoutError("Repository archive request timed out")
            if attempt == 2:
                raise last_err from exc
            time.sleep(attempt + 1)
        except requests.RequestException as exc:
            last_err = RuntimeError(f"Repository archive download failed: {exc.__class__.__name__}")
            if attempt == 2:
                raise last_err from exc
            time.sleep(attempt + 1)
    raise last_err or RuntimeError("Repository archive could not be downloaded")
