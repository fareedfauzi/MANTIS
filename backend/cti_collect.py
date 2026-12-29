"""CTI Articles: RSS/Atom collector + article fetch/extract/normalize.

Polling is polite by default (few workers, timeouts, byte caps, per-feed
limits). One broken feed or article never stops the others: every unit of
work is exception-isolated.
"""
import calendar
import email.utils
import ipaddress
import http.client
import logging
import os
import re
import threading
import time
import urllib.parse
import urllib.request
import urllib.error
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from html.parser import HTMLParser

import feedparser

import cti_config as cfg
import cti_db as db
import cti_extract as cx
import cti_quality as quality
import cti_query
import cti_reader as reader

logger = logging.getLogger("mantis.cti.collect")

def extract_entry_image(entry, html: str = "") -> str:
    """Extract thumbnail / banner from feed metadata or page open-graph."""
    media_content = getattr(entry, "media_content", None) or (entry.get("media_content") if isinstance(entry, dict) else None) or []
    for item in media_content:
        if isinstance(item, dict) and item.get("url"):
            u = str(item["url"]).strip()
            if u.startswith("http"):
                return u
    media_thumb = getattr(entry, "media_thumbnail", None) or (entry.get("media_thumbnail") if isinstance(entry, dict) else None) or []
    for item in media_thumb:
        if isinstance(item, dict) and item.get("url"):
            u = str(item["url"]).strip()
            if u.startswith("http"):
                return u
    enclosures = getattr(entry, "enclosures", None) or (entry.get("enclosures") if isinstance(entry, dict) else None) or []
    for enc in enclosures:
        if isinstance(enc, dict) and "image" in str(enc.get("type", "")).lower() and enc.get("href"):
            u = str(enc["href"]).strip()
            if u.startswith("http"):
                return u
    img = getattr(entry, "image", None) or (entry.get("image") if isinstance(entry, dict) else None)
    if isinstance(img, dict) and img.get("href"):
        u = str(img["href"]).strip()
        if u.startswith("http"):
            return u
    if html:
        og = re.search(r"""<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']+)["']""", html, re.I)
        if not og:
            og = re.search(r"""<meta[^>]+content=["']([^"']+)["'][^>]+property=["']og:image["']""", html, re.I)
        if not og:
            og = re.search(r"""<meta[^>]+name=["']twitter:image["'][^>]+content=["']([^"']+)["']""", html, re.I)
        if not og:
            og = re.search(r"""<meta[^>]+content=["']([^"']+)["'][^>]+name=["']twitter:image["']""", html, re.I)
        if og:
            u = og.group(1).strip()
            if u.startswith("http"):
                return u
    return ""


def extract_article_content(html: str, url: str = "") -> dict:
    """HTML -> {title, text, html, excerpt}. No assets kept, no JS run."""
    return reader.extract(html, url)


def _esc(s: str) -> str:
    return (s.replace("&", "&amp;").replace("<", "&lt;")
             .replace(">", "&gt;").replace('"', "&quot;"))


def html_to_text(html: str) -> str:
    """Visible text of an HTML fragment (scripts/chrome stripped)."""
    return extract_article_content(html)["text"]


def safe_paragraphs_html(text: str, max_paras: int = 6) -> str:
    paras = [p.strip() for p in (text or "").split("\n\n") if p.strip()][:max_paras]
    return "".join(f"<p>{_esc(p)}</p>" for p in paras)


def entry_embedded_text(entry) -> tuple:
    """Full article text already inside the feed entry, if substantial.

    Many publishers render pages client-side, so fetching the article URL
    yields only boilerplate. content:encoded (or a long summary) avoids the
    HTTP fetch entirely. Returns (text, via) with via in
    feed-content/feed-summary/"".
    """
    try:
        blocks = entry.get("content") or []
    except Exception:
        blocks = []
    for block in blocks:
        val = block.get("value") if isinstance(block, dict) else ""
        if val:
            text = html_to_text(val)
            if len(text) >= 500:
                return text, "feed-content"
    try:
        summary = entry.get("summary") or ""
    except Exception:
        summary = ""
    if summary:
        text = html_to_text(summary)
        if len(text) >= 500:
            return text, "feed-summary"
    return "", ""


def published_iso(entry, html: str = "") -> str:
    """Publication date from the feed, else from the page. A date that lies in the future is not one."""
    value = entry_published_iso(entry)
    if not value and html:
        match = re.search(r"""(?:article:published_time|datePublished)["'][^>]{0,20}?(?:content=|:)\s*["']([^"']+)["']""", html)
        try:
            when = datetime.fromisoformat(match.group(1).strip().replace("Z", "+00:00")) if match else None
            if when:
                value = (when.astimezone(timezone.utc) if when.tzinfo else when).strftime("%Y-%m-%dT%H:%M:%S")
        except ValueError:
            pass
    return "" if value[:10] > time.strftime("%Y-%m-%d", time.gmtime(time.time() + 86400)) else value


def entry_published_iso(entry) -> str:
    for key in ("published_parsed", "updated_parsed"):
        try:
            ts = getattr(entry, key, None) or entry.get(key)
            if ts:
                return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(calendar.timegm(ts)))
        except Exception:
            continue
    # feedparser cannot read some valid RFC 822 dates, e.g. Group-IB's
    # "Wed, 18 Nov 2026 14:30:33" (no zone). Parse the raw string instead.
    # With no zone given, the wall-clock time is kept as-is (treated as UTC).
    for key in ("published", "updated"):
        raw = str(entry.get(key) or "").strip()
        if not raw:
            continue
        try:
            dt = email.utils.parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError):
            dt = None
        if dt is None:
            try:
                dt = datetime.strptime(raw, "%a, %d %b %Y %H:%M:%S")
            except ValueError:
                continue
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc)
        return dt.strftime("%Y-%m-%dT%H:%M:%S")
    return ""


def entry_url(entry) -> str:
    for key in ("link", "id"):
        try:
            url = (getattr(entry, key, None) or entry.get(key) or "").strip()
        except Exception:
            url = ""
        if url and url.lower().startswith(("http://", "https://")):
            return url
    return ""


# The publisher does not allow the request: sign-in, payment, forbidden, or legal reasons. MANTIS does not try another way.
REFUSED = (401, 402, 403, 451)


def _internal(url: str) -> bool:
    """Whether an address leads into the network of this server. A name that cannot be looked up here is left to the proxy.
    198.18.0.0/15 is what some VPN clients answer for every public name."""
    try:
        host = urllib.parse.urlsplit(url).hostname
        found = {ipaddress.ip_address(a[4][0].split("%")[0]) for a in socket.getaddrinfo(host, None)} if host else ()
    except (OSError, ValueError, UnicodeError):
        return False
    return any(not ip.is_global and not (ip.version == 4 and ip in ipaddress.ip_network("198.18.0.0/15")) for ip in found)


def _guard(url: str, source: str) -> None:
    """A publisher chooses the addresses in a feed and its redirects. Only a feed that is internal itself may name internal ones."""
    if _internal(url) and not _internal(source):
        raise ValueError("The address leads into the internal network and was not opened.")


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        _guard(newurl, req.full_url)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_urlopen = urllib.request.build_opener(_Redirects).open


def fetch_article(url: str, feed: str = ""):
    """GET article HTML (bounded). Returns (html, final_url) or (None, url)."""
    headers = {
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Sec-Ch-Ua": '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        "Sec-Ch-Ua-Mobile": "?0",
        "Sec-Ch-Ua-Platform": '"Windows"',
        "Sec-Fetch-Dest": "document",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Upgrade-Insecure-Requests": "1"
    }
    req = urllib.request.Request(url, headers=headers)
    try:
        _guard(url, feed)
        with _urlopen(req, timeout=cfg.ARTICLE_TIMEOUT_SECONDS) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            if "html" not in ctype and "xml" not in ctype and "text" not in ctype:
                return None, url
            body = reader.gunzip(resp.read(cfg.ARTICLE_MAX_BYTES + 1), cfg.ARTICLE_MAX_BYTES * 4)
            final = resp.geturl() or url
        return reader.decode_page(body, ctype), final
    except urllib.error.HTTPError as e:
        if e.code in REFUSED or e.code == 429:
            raise  # poll_feed stops at a rate limit and reports a refusal
        logger.info("CTI article fetch failed %s: %s", url[:120], e)
        return None, url
    except Exception as e:
        logger.info("CTI article fetch failed %s: %s", url[:120], e)
        return None, url


class FeedLinkDiscoverer(HTMLParser):
    def __init__(self):
        super().__init__()
        self.feeds = []

    def handle_starttag(self, tag, attrs):
        if tag == "link":
            attr_dict = {key: value or "" for key, value in attrs}
            if "alternate" in attr_dict.get("rel", "").lower().split() and "comments" not in (attr_dict.get("title", "") + attr_dict.get("href", "")).lower():
                ctype = attr_dict.get("type", "").lower()
                if "application/rss+xml" in ctype or "application/atom+xml" in ctype or "text/xml" in ctype:
                    href = attr_dict.get("href")
                    if href:
                        self.feeds.append(href)

def _do_fetch_feed_with_discovery(url: str, timeout: int, max_discoveries: int) -> tuple[bytes, str]:
    if not url.lower().startswith(("http://", "https://")):  # a page can name any address as its feed
        raise RuntimeError("HTML_NO_FEED: the page names a feed that is not a web address")
    req = urllib.request.Request(url, headers={"User-Agent": cfg.CTI_USER_AGENT})
    logger.info("[CTI] Fetching: %s", url)
    with _urlopen(req, timeout=timeout) as resp:
        final_url = resp.geturl()
        if final_url != url:
            logger.info("[CTI] HTTP 301/302 -> %s", final_url)
        ctype = (resp.headers.get("Content-Type") or "").lower()
        body = reader.feed_bytes(reader.gunzip(resp.read(cfg.ARTICLE_MAX_BYTES * 3), cfg.ARTICLE_MAX_BYTES * 12), ctype)
        
    logger.info("[CTI] Content-Type: %s", ctype)
    body_start = body[:2000].lower()
    
    if b"<rss" in body_start or b"<feed" in body_start or b"<rdf:rdf" in body_start:
        return body, final_url
        
    if b"<html" in body_start or b"<!doctype html" in body_start:
        logger.info("[CTI] HTML response detected")
        if max_discoveries > 0:
            parser = FeedLinkDiscoverer()
            try:
                parser.feed(body.decode("utf-8", errors="ignore"))
                parser.close()
            except Exception:
                pass
            if parser.feeds:
                discovered_url = urllib.parse.urljoin(final_url, parser.feeds[0])
                logger.info("[CTI] RSS autodiscovery found: %s", discovered_url)
                logger.info("[CTI] Fetching discovered feed")
                _guard(discovered_url, final_url)
                return _do_fetch_feed_with_discovery(discovered_url, timeout, max_discoveries - 1)
        raise RuntimeError("HTML_NO_FEED: HTML returned and RSS/Atom autodiscovery found nothing")
        
    return body, final_url

def _network_reason(error: Exception) -> str:
    """What went wrong with the connection, in words."""
    text = f"{getattr(error, 'reason', '') or ''} {error}".lower()
    if "getaddrinfo" in text or "name or service not known" in text or "nodename" in text or "name resolution" in text:
        return "host name not found"
    if "certificate" in text or "ssl" in text:
        return "secure connection failed"
    if "timed out" in text or "timeout" in text:
        return "connection timed out"
    if "refused" in text:
        return "connection refused"
    return "connection interrupted"


def fetch_feed_with_discovery(url: str, timeout: int = 0, max_discoveries: int = 1) -> tuple[bytes, str]:
    timeout = timeout or cfg.FEED_TIMEOUT_SECONDS
    attempt = 0
    max_attempts = 3
    delay = 2.0
    while attempt < max_attempts:
        attempt += 1
        try:
            return _do_fetch_feed_with_discovery(url, timeout, max_discoveries)
        except urllib.error.HTTPError as e:
            if e.code in REFUSED:
                raise RuntimeError(f"BLOCKED: HTTP {e.code}")
            if e.code == 429:
                raise RuntimeError("RATE_LIMITED: HTTP 429")
            if 500 <= e.code < 600:
                if attempt < max_attempts:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise RuntimeError(f"TEMPORARY_ERROR: HTTP {e.code}")
            raise RuntimeError(f"HTTP_ERROR: {e.code} {e.reason}")
        except (urllib.error.URLError, socket.timeout, ConnectionError, http.client.HTTPException) as e:
            if attempt < max_attempts and _network_reason(e) != "host name not found":
                time.sleep(delay)
                delay *= 2
                continue
            raise RuntimeError(f"TEMPORARY_ERROR: {_network_reason(e)}")

def _derived(article: dict, source: dict) -> dict:
    """Relevance and publisher of an article."""
    category = cti_query.display_category(cti_query.source_raw_category(source))
    return {"relevance": quality.relevance(article, category, source.get("domain", "")),
            "publisher": quality.publisher_of(article.get("url", ""), source, article.get("content_text", ""))}


_retry_at: dict = {}  # address of a stored article that is not complete -> when its page is tried again
RETRY_SECONDS = 24 * 3600
MAX_REFUSALS = 3  # a site that refuses three pages in a row is not asked for more in this run


def _incomplete(article: dict) -> bool:
    text = article.get("content_text") or ""
    return len(text) < 200 or reader.is_flat(article) or reader.is_teaser(text) or reader.wrong_body(article.get("title"), text)


def _read_page(url: str, title: str, stats: dict):
    """The article page, or None with the reason counted in stats."""
    if stats["halted"]:
        return None
    stats["pages"] += 1
    time.sleep(1.0)  # Polite pacing between article requests to prevent rate-limiting (429)
    try:
        html, final_url = fetch_article(url, stats.get("feed", ""))
    except urllib.error.HTTPError as e:
        stats["fetch_failed"] += 1
        if e.code == 429:
            logger.warning("CTI article fetch rate-limited (HTTP 429) by %s. Halting remaining fetches for this feed this cycle.", url[:80])
            stats["halted"] = 429
        elif e.code in REFUSED:
            stats["refused"], stats["refused_code"] = stats["refused"] + 1, e.code
            stats["refused_in_row"] += 1
            if stats["refused_in_row"] >= MAX_REFUSALS:
                stats["halted"] = e.code
        return None
    except Exception:
        html = None
    if not html:
        stats["fetch_failed"] += 1
        return None
    stats["refused_in_row"] = 0
    content = extract_article_content(html, final_url)
    if len(content["text"]) < 200:
        stats["skipped_short"] += 1
        return {}
    if len(content["text"]) < 1000 and reader.wrong_body(title, content["text"]):
        stats["wrong_text"] += 1  # only a related story was readable
        return {}
    return {**content, "url": final_url, "page": html}


def _read_entry(entry, url: str, title: str, source: dict, stats: dict):
    """Text of one feed entry: the full text in the feed, else the page, else the summary that the publisher put in the feed."""
    content = None
    embedded, via = entry_embedded_text(entry)
    aggregator = quality.host_of(f"https://{source.get('domain', '')}") in quality.AGGREGATORS
    if embedded:
        blocks = entry.get("content") or []
        fragment = (blocks[0].get("value") or "") if via == "feed-content" and blocks else (entry.get("summary") or "")
        html = extract_article_content(fragment)["html"]
        content = {"text": embedded, "html": html or safe_paragraphs_html(embedded), "title": "", "url": url, "page": ""}
        if aggregator or not reader.is_teaser(embedded):
            return content
    if quality.host_of(url) == "malware.news":  # the feed holds the whole forum post, so its page has nothing more
        page = {}
        stats["skipped_short"] += 1
    else:
        page = _read_page(url, title, stats)
    if page and len(page["text"]) > len(embedded):
        return page
    if content:
        return content
    # The page is refused or holds no article. A page that only failed is tried again with the next collection.
    if page is None and stats["halted"] != 429 and not stats["refused_in_row"]:
        return None
    if stats["halted"] == 429:
        return None
    summary = html_to_text(entry.get("summary") or "")
    if len(quality.own_text(summary)) < 120 or db.content_hash(summary) == db.content_hash(title):
        return None
    summary = summary if reader.is_teaser(summary) else f"{summary} […]"
    stats["summaries"] += 1
    return {"text": summary, "html": safe_paragraphs_html(summary), "title": "", "url": url, "page": ""}


def _outcome(stats: dict, entries: int, stored: int, complete: bool, before: str) -> str:
    """What the Sources page should say about a feed that was read. Empty when everything is in order."""
    if not entries:
        return "EMPTY_FEED: the feed has no entries"
    if stats["refused"] and stats["refused"] == stats["pages"] and not complete:
        return (f"ARTICLES_REFUSED: the site does not let MANTIS read its article pages (HTTP {stats['refused_code']})"
                + ("; MANTIS shows the summaries from its feed" if stats["summaries"] else ""))
    if not stats["seen"]:
        return f"NO_ARTICLES: none of the {entries} entries links to an article"
    if not stored:
        return (f"NO_ARTICLES: entries in the feed: {stats['seen']}, pages that could not be read: {stats['fetch_failed']}, "
                f"without enough text: {stats['skipped_short'] + stats['wrong_text']}")
    if stats["halted"] == 429:
        return "PARTIAL: the site limits requests (HTTP 429), the next collection continues"
    if stats["refused"]:
        return f"PARTIAL: the site refused {stats['refused']} of {stats['pages']} article pages (HTTP {stats['refused_code']})"
    if stats["pages"] >= 3 and stats["fetch_failed"] + stats["wrong_text"] >= 0.5 * stats["pages"]:
        return f"PARTIAL: {stats['fetch_failed'] + stats['wrong_text']} of {stats['pages']} article pages could not be read"
    # Without a page request there is no new knowledge about the pages.
    return before if not stats["pages"] and before.startswith(("ARTICLES_REFUSED", "PARTIAL: the site refused")) else ""


def poll_feed(source: dict, conn=None) -> dict:
    """Sync one feed: discover entries, fetch/store new articles. Isolated."""
    if db.is_media_feed(source):
        return {"feed": source.get("feed_url", ""), "new": 0, "updated": 0,
                "seen": 0, "skipped": 0,
                "error": "Skipped: non-article feed (podcast/video)"}
    stats = {"feed": source.get("feed_url", ""), "new": 0, "updated": 0,
             "seen": 0, "skipped_known": 0, "skipped_short": 0,
             "fetch_failed": 0, "duplicates": 0, "error": "", "note": "",
             "pages": 0, "refused": 0, "refused_code": 0, "refused_in_row": 0, "wrong_text": 0, "unreadable": 0, "summaries": 0, "halted": 0}
    own = conn is None
    if own:
        conn = db.connect()
    try:
        # Phase 1 (reads + quick writes only): parse the feed and decide
        # what needs fetching. No network inside a transaction.
        feed_bytes, final_url = fetch_feed_with_discovery(source["feed_url"])
        parsed = feedparser.parse(feed_bytes)
        entries = list(getattr(parsed, "entries", []) or [])
        if getattr(parsed, "bozo", 0) and not any(entry_url(e) for e in entries):
            exc_str = str(getattr(parsed, "bozo_exception", "parse failed"))
            raise RuntimeError(f"INVALID_FEED: {exc_str}")
        try:
            feed_title = ((parsed.feed or {}).get("title") or "").strip()
        except Exception:
            feed_title = ""
        if feed_title and feed_title != (source.get("name") or ""):
            db.update_source_name(source["id"], feed_title, conn=conn)
        todos = []
        for entry in entries[:cfg.MAX_NEW_PER_FEED * 2]:
            url = entry_url(entry)
            if not url:
                continue
            norm = db.normalize_url(url)
            if not norm:
                continue
            stats["seen"] += 1
            title = str(entry.get("title") or "").strip()
            if "[virtual event]" in title.lower() or "[virtual event]" in str(entry.get("summary") or "").lower():
                stats["skipped_short"] += 1
                continue
            author = str(entry.get("author") or "").strip()
            existing = db.find_article_by_url_norm(norm, conn=conn)
            if existing and not existing.get("published_at") and published_iso(entry):
                existing["published_at"] = published_iso(entry)
                conn.execute("UPDATE articles SET published_at = ? WHERE id = ? AND COALESCE(published_at, '') = ''", (existing["published_at"], existing["id"]))
            todos.append((entry, url, norm, title, author, existing))
        if own:
            conn.commit()  # release the lock before any network I/O
        added_new = False
        fetched = []
        # Phase 2 (network, no open transaction): fetch + extract.
        for entry, url, norm, title, author, existing in todos:
            # If we already have this article stored with content, don't re-download it!
            if existing and (not _incomplete(existing) or time.time() < _retry_at.get(norm, 0)):
                stats["skipped_known"] += 1
                continue
            if not existing and sum(not a["existing"] for a in fetched) >= cfg.MAX_NEW_PER_FEED:
                continue  # the next collection continues here
            try:
                content = _read_entry(entry, url, title, source, stats)
            except Exception as e:  # one unusual page must not stop the feed
                stats["unreadable"] += 1
                stats["skipped_short"] += 1
                logger.info("CTI article could not be read %s: %s", url[:120], type(e).__name__)
                content = None
            if existing or (content and reader.is_teaser(content["text"])):
                _retry_at[norm] = time.time() + RETRY_SECONDS
            if not content:
                continue
            text, page = content["text"], content["page"]
            if existing and reader.is_teaser(text) and len(text) <= len(existing.get("content_text") or "") and not reader.wrong_body(title, existing.get("content_text")):
                continue  # never replace a longer text by a teaser
            fetched.append({
                "source_id": source["id"],
                "title": title or content["title"] or content["url"],
                "url": url,
                "canonical_url": db.normalize_url(content["url"]) or norm,
                "url_norm": norm,
                "author": author[:200],
                "published_at": published_iso(entry, page) or (existing or {}).get("published_at") or "",
                "modified_at": "",
                "fetched_at": db.now_iso(),
                "content_text": text[:reader.TEXT_LIMIT],
                "content_html": content["html"],
                "excerpt": quality.describe(text, title or content["title"]),
                "content_hash": db.content_hash(text),
                "image_url": extract_entry_image(entry, html=page),
                "existing": existing,
            })
            fetched[-1].update(_derived(fetched[-1], source))
        # Phase 3 (quick writes, one short transaction): store everything.
        for article in fetched:
            existing = article.pop("existing")
            if existing:
                if existing.get("content_hash") != article["content_hash"] or (reader.is_flat(existing) and article["content_html"] != existing.get("content_html")):
                    db.update_article_content(existing["id"], article, conn=conn)
                    db.replace_indicators(existing["id"],
                                          quality.tag_indicators(cx.extract_indicators(article["content_text"]), article, source.get("domain", "")),
                                          conn=conn)
                    stats["updated"] += 1
            else:
                # Same story under another URL (feed alias / cross-post)?
                if db.find_articles_by_hash(article["content_hash"], conn=conn):
                    stats["duplicates"] += 1
                    continue
                if db.find_article_by_url_norm(article["url_norm"], conn=conn):
                    continue  # another feed stored it meanwhile, or the feed lists it twice
                aid = db.insert_article(article, conn=conn)
                db.replace_indicators(aid, quality.tag_indicators(cx.extract_indicators(article["content_text"]), article, source.get("domain", "")),
                                      conn=conn)
                db.mark_duplicate(aid, conn)
                stats["new"] += 1
                added_new = True
        stored = stats["new"] + stats["duplicates"] + sum(1 for *_, existing in todos if existing)
        complete = any(existing and not _incomplete(existing) for *_, existing in todos) or any(not reader.is_teaser(a["content_text"]) for a in fetched)
        stats["note"] = _outcome(stats, len(entries), stored, complete, source.get("last_error") or "")
        refused = stats["note"].startswith("ARTICLES_REFUSED") and not stored
        if refused:
            stats["error"] = stats["note"]
        db.touch_source(source["id"], not refused, error=stats["note"], new_article=added_new, conn=conn)
        if own:
            conn.commit()
        return stats
    except Exception as e:
        if own:
            try:
                conn.rollback()
            except Exception:
                pass
        known = isinstance(e, RuntimeError) and re.match(r"[A-Z_]+: ", str(e))
        stats["error"] = str(e)[:300] if known else f"PROCESSING_ERROR: {type(e).__name__}"
        try:
            db.touch_source(source["id"], False, error=stats["error"])
        except Exception:
            pass
        logger.warning("CTI feed failed %s: %s", source.get("feed_url", "")[:120], str(e)[:300])
        return stats
    finally:
        if own:
            conn.close()


def refresh_all_indicators(batch: int = 100) -> dict:
    """Applies the current extraction and quality rules to every stored article, once per version.

    Only derived fields change: description, relevance, publisher, duplicate link, indicators and impossible dates.
    """
    db.init_db()
    conn = db.connect()
    stats = {"checked": 0, "refreshed": 0}
    try:
        if conn.execute("PRAGMA user_version").fetchone()[0] >= cx.CTI_EXTRACT_VERSION:
            return {**stats, "skipped": "current"}
        sources = {s["id"]: s for s in db.get_sources(conn=conn)}
        conn.execute("UPDATE articles SET published_at = '' WHERE published_at > strftime('%Y-%m-%dT%H:%M:%S', fetched_at, '+1 day')")
        for aid in [r[0] for r in conn.execute("SELECT id FROM articles").fetchall()]:
            row = dict(conn.execute("SELECT * FROM articles WHERE id = ?", (aid,)).fetchone())
            source = sources.get(row["source_id"], {})
            stats["checked"] += 1
            fresh = quality.tag_indicators(cx.extract_indicators(row["content_text"] or ""), row, source.get("domain", ""))
            if {(t, v, r) for t, v, _o, r in fresh} != {(i["type"], i["value"], i["role"]) for i in db.article_indicators(aid, conn=conn)}:
                db.replace_indicators(aid, fresh, conn=conn)
                stats["refreshed"] += 1
            derived = _derived(row, source)
            conn.execute("UPDATE articles SET excerpt = ?, relevance = ?, publisher = ? WHERE id = ?",
                         (reader.describe(row), derived["relevance"], derived["publisher"], aid))
            if stats["checked"] % max(1, batch) == 0:
                conn.commit()
        for (aid,) in conn.execute("SELECT MIN(id) FROM articles GROUP BY LOWER(title) HAVING COUNT(*) > 1").fetchall():
            db.mark_duplicate(aid, conn)
        conn.execute(f"PRAGMA user_version = {cx.CTI_EXTRACT_VERSION}")
        conn.commit()
    finally:
        conn.close()
    logger.info("CTI article refresh v%d: %d checked, %d indicator sets rewritten", cx.CTI_EXTRACT_VERSION, stats["checked"], stats["refreshed"])
    return stats


def feed_key(feed_url: str) -> str:
    """A feed address without the differences that lead to the same feed: scheme, www., upper case and a final slash."""
    return re.sub(r"^https?://(?:www\.)?", "", (feed_url or "").strip().lower()).rstrip("/")


def duplicate_feeds(sources) -> set:
    """Feeds that repeat another feed: the same address, or an automatically found feed of the same site and name.

    They stay in the list with their articles but are not polled.
    """
    best = lambda group: sorted(group, key=lambda s: -(s.get("article_count") or 0))[1:]  # noqa: E731
    active = [s for s in sources if s.get("enabled") and s.get("feed_url")]
    same_address: dict = {}
    for s in active:
        same_address.setdefault(feed_key(s["feed_url"]), []).append(s)
    repeated = {s["id"] for group in same_address.values() for s in best(group)}
    groups: dict = {}
    for s in active:
        if s["id"] not in repeated:
            groups.setdefault((s.get("domain"), s.get("name")), []).append(s)
    return repeated | {s["id"] for group in groups.values() for s in best(group) if s.get("discovery") == "autodiscovery"}


SYNC_LOCK = threading.Lock()
sync_progress: dict = {}


def sync_feeds(sources=None, workers: int = 0) -> dict:
    """Poll enabled feeds concurrently (bounded), one collection at a time. Returns aggregate stats."""
    if not SYNC_LOCK.acquire(blocking=False):
        return {"feeds": 0, "new": 0, "updated": 0, "seen": 0, "failed": 0, "skipped_media": 0, "skipped": "already running"}
    try:
        sync_progress.clear()
        return _sync_feeds(sources, workers)
    finally:
        SYNC_LOCK.release()


def _sync_feeds(sources, workers: int) -> dict:
    db.init_db()
    try:
        refresh_all_indicators()
    except Exception as e:
        logger.warning("CTI article refresh failed: %s", e)
    sources = [s for s in (sources if sources is not None else db.get_sources())
               if s.get("enabled") and s.get("feed_url")]
    repeated = duplicate_feeds(sources)
    sources = [s for s in sources if s["id"] not in repeated]
    agg = {"feeds": len(sources), "new": 0, "updated": 0, "seen": 0,
           "failed": 0, "skipped_media": 0}
    sync_progress.update(done=0, total=len(sources), new=0, failed=0)
    if not sources:
        return agg
    workers = max(1, min(workers or cfg.SYNC_WORKERS, len(sources)))
    with ThreadPoolExecutor(max_workers=workers,
                            thread_name_prefix="mantis-cti") as pool:
        futures = {pool.submit(poll_feed, s): s for s in sources}
        for fut in as_completed(futures):
            try:
                st = fut.result()
            except Exception as e:  # pragma: no cover - defensive
                st = {"error": str(e)[:200], "new": 0, "updated": 0, "seen": 0}
            agg["new"] += st.get("new", 0)
            agg["updated"] += st.get("updated", 0)
            agg["seen"] += st.get("seen", 0)
            if st.get("error"):
                if st["error"].startswith("Skipped:"):
                    agg["skipped_media"] += 1
                else:
                    agg["failed"] += 1
            sync_progress.update(done=sync_progress["done"] + 1, new=agg["new"], failed=agg["failed"],
                                 source=quality.source_label(futures[fut]))
    logger.info("CTI sync finished: %d feeds, %d new, %d updated, %d failed, %d media-skipped",
                agg["feeds"], agg["new"], agg["updated"], agg["failed"],
                agg["skipped_media"])
    if agg["new"] > 0:
        _start_auto_tagging()
    return agg


def _start_auto_tagging() -> None:
    """Tag newly ingested articles with AI in a background thread.

    Skipped when MANTIS_CTI_AUTO_TAG is 0/false, or when AI is not configured
    (the tagger reports that and stops without calling the model).
    """
    import os
    if os.environ.get("MANTIS_CTI_AUTO_TAG", "1").strip().lower() in {"0", "false", "no", "off"}:
        return
    import threading

    def _run():
        try:
            import intel_reports
            for _ in range(200):
                result = intel_reports.tag_pending(30, limit=24)
                if not result.get("ok") or not result.get("tagged") or not result.get("remaining"):
                    if not result.get("ok"):
                        logger.info("CTI auto-tag stopped: %s", result.get("error", ""))
                    break
        except Exception as e:  # never break the feed sync
            logger.warning("CTI auto-tag failed: %s", e)

    threading.Thread(target=_run, name="mantis-cti-autotag", daemon=True).start()


def ensure_registry(catalog_entries=None) -> dict:
    """Build/refresh the local feed registry from catalog + approved domains.

    Safe to run when the catalog is unreachable: existing feeds are kept,
    only metadata is refreshed and newly resolved feeds are added.
    """
    import cti_catalog as catalog_mod
    import cti_feeds as feeds_mod
    db.init_db()
    if catalog_entries is None:
        catalog_entries, _meta = catalog_mod.fetch_awesome_catalog()
    stats = {"resolved": 0, "not_found": 0, "shared": 0, "curated": 0}
    seen_urls = set()
    covered_hosts = set()

    def _host_key(host: str) -> str:
        host = (host or "").lower()
        return host[4:] if host.startswith("www.") else host

    # Curated feeds first: exact URLs, no allowlist check, no discovery noise.
    for item in cfg.curated_feeds():
        url = item["url"].strip()
        norm_url = url.lower().rstrip("/")
        if norm_url in seen_urls:
            stats["shared"] += 1
            continue
        seen_urls.add(norm_url)
        host = catalog_mod.feed_host(url) or url
        covered_hosts.add(_host_key(host))
        db.upsert_source({"feed_url": url, "title": item["name"],
                          "feed_type": "", "category": item.get("category", ""),
                          "description": "", "domain": host,
                          "discovery": "curated"}, keep_name=True)
        stats["curated"] += 1
        stats["resolved"] += 1
    for domain in cfg.approved_domains():
        if _host_key(domain) in covered_hosts:
            continue  # exact feeds already registered from the curated list
        rows = feeds_mod.resolve_domain_feeds(domain, catalog_entries)
        for row in rows:
            norm_url = (row.get("feed_url") or "").strip().lower().rstrip("/")
            if norm_url:
                if norm_url in seen_urls:
                    # Same feed reachable under two approved domains: keep the
                    # first registration so labels don't flip-flop between runs.
                    stats["shared"] += 1
                    continue
                seen_urls.add(norm_url)
            db.upsert_source(row)
            stats["resolved"] += 1
            if not row.get("feed_url"):
                stats["not_found"] += 1
    for manual in cfg.extra_feeds():
        host = catalog_mod.feed_host(manual["url"]) or manual["url"]
        norm_url = manual["url"].strip().lower().rstrip("/")
        if norm_url in seen_urls:
            stats["shared"] += 1
            continue
        seen_urls.add(norm_url)
        db.upsert_source({"feed_url": manual["url"], "title": manual["name"],
                          "feed_type": "", "category": "", "description": "",
                          "domain": host, "discovery": "manual"}, keep_name=True)
        stats["resolved"] += 1
    try:
        stats["deduped"] = db.dedupe_empty_sources()
    except Exception as e:
        logger.warning("CTI registry dedup failed: %s", e)
        stats["deduped"] = 0
    return stats
