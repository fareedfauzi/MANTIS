"""CTI Articles: cover images and publisher logos, stored locally.

The browser only talks to MANTIS. An image is fetched when it is first shown, through the address checks of
opendir_hunt.safe_get, and accepted by its content rather than by the type the server claims. SVG is refused.
"""
import hashlib
import html
import logging
import os
import re
import threading
import time
import urllib.parse
from typing import Optional, Tuple

import cti_collect
import cti_config as cfg
import cti_db as db
import cti_quality as quality
import opendir_hunt

logger = logging.getLogger("mantis.cti.images")
IMAGE_DIR = os.path.join(cfg.DATA_DIR, "cti_images")
MAX_BYTES = 6_000_000
RETRY_SECONDS = 7 * 86400
_slots = threading.BoundedSemaphore(4)
_locks: dict = {}
_locks_guard = threading.Lock()


def _media_type(data: bytes) -> str:
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if data[4:12] in (b"ftypavif", b"ftypavis"):
        return "image/avif"
    if data[:4] == b"\x00\x00\x01\x00":
        return "image/x-icon"
    return ""


def _cached(name: str) -> Tuple[bool, Optional[Tuple[str, str]]]:
    """(known, image). An empty file records that no image was available, for a week."""
    path = os.path.join(IMAGE_DIR, name)
    if not os.path.exists(path):
        return False, None
    if os.path.getsize(path):
        with open(path, "rb") as handle:
            return True, (path, _media_type(handle.read(16)))
    return time.time() - os.path.getmtime(path) < RETRY_SECONDS, None


def _store(name: str, data: bytes) -> Optional[Tuple[str, str]]:
    os.makedirs(IMAGE_DIR, exist_ok=True)
    path = os.path.join(IMAGE_DIR, name)
    with open(path + ".part", "wb") as handle:
        handle.write(data)
    os.replace(path + ".part", path)
    return (path, _media_type(data)) if data else None


def _download(url: str, max_bytes: int = MAX_BYTES) -> dict:
    return opendir_hunt.safe_get(url, timeout=12, max_bytes=max_bytes)


def _image(url: str) -> bytes:
    try:
        result = _download(url)
    except Exception as exc:
        logger.info("Image not available (%s)", type(exc).__name__)
        return b""
    data = result.get("content") or b""
    return data if result["status"] == 200 and not result["truncated"] and _media_type(data) else b""


def _once(name: str, load) -> Optional[Tuple[str, str]]:
    known, image = _cached(name)
    if known:
        return image
    with _locks_guard:
        lock = _locks.setdefault(name, threading.Lock())
    with lock, _slots:
        known, image = _cached(name)
        result = image if known else _store(name, load())
    with _locks_guard:
        _locks.pop(name, None)
    return result


def article_image(article_id: int) -> Optional[Tuple[str, str]]:
    article = db.get_article(int(article_id))
    if not article:
        return None

    def load() -> bytes:
        url = article.get("image_url") or ""
        if not url:  # stored before MANTIS kept image addresses
            try:
                page = _download(article["url"], 1_500_000)
                url = cti_collect.extract_entry_image({}, html=page["text"]) if page["status"] == 200 else ""
            except Exception as exc:
                logger.info("Article page not available (%s)", type(exc).__name__)
        url = urllib.parse.urljoin(article["url"], html.unescape(url)) if url else ""
        conn = db.connect()
        try:
            conn.execute("UPDATE articles SET image_url = ?, image_checked = ? WHERE id = ?", (url, db.now_iso(), article["id"]))
            conn.commit()
        finally:
            conn.close()
        return _image(url) if url else b""
    return _once(f"article-{article['id']}", load)


def publisher_logo(domain: str) -> Optional[Tuple[str, str]]:
    """Icon from the publisher's own site, only for sites that stored articles or feeds come from."""
    domain = (domain or "").lower().removeprefix("www.")
    if not re.fullmatch(r"[a-z0-9.-]{3,253}", domain) or not _known(domain):
        return None

    def load() -> bytes:
        try:
            page = _download(f"https://{domain}/", 400_000)
        except Exception as exc:
            logger.info("Publisher page not available (%s)", type(exc).__name__)
            page = {"text": "", "url": f"https://{domain}/"}  # the icon is often served when the page is not
        links = re.findall(r"<link\b[^>]*>", page["text"], re.I)
        icons = []
        for link in links:
            rel = re.search(r"""rel=["']?([^"'>]+)""", link, re.I)
            href = re.search(r"""href=["']?([^"' >]+)""", link, re.I)
            if rel and href and "icon" in rel.group(1).lower() and "mask" not in rel.group(1).lower():
                icons.append(("apple" not in rel.group(1).lower(), urllib.parse.urljoin(page["url"], html.unescape(href.group(1)))))
        for _, url in sorted(icons)[:3] + [(True, urllib.parse.urljoin(page["url"], "/favicon.ico"))]:
            data = _image(url)
            if data:
                return data
        return b""
    return _once("logo-" + hashlib.sha256(domain.encode()).hexdigest()[:24], load)


def _known(domain: str) -> bool:
    conn = db.connect()
    try:
        return bool(conn.execute("SELECT 1 FROM articles WHERE url LIKE ? OR url LIKE ? LIMIT 1", (f"%://{domain}/%", f"%://www.{domain}/%")).fetchone()
                    or conn.execute("SELECT 1 FROM sources WHERE domain IN (?, ?)", (domain, f"www.{domain}")).fetchone())
    finally:
        conn.close()
