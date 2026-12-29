"""CTI Articles: local search for Keyword Lookup + IOC mention correlation.

Ranking (keyword): 1 exact IOC/value, 2 exact title, 3 title contains,
4 extracted-intelligence match, 5 body match. Publishers are never
contacted with analyst queries — everything here reads the local DB.
Mentions are context ("Article Mention"), never a malicious verdict.
"""
import html
import logging
import re
import time
import urllib.parse

import cti_db as db
import cti_quality as quality
import cti_reader
from local_dataset import dataset
from intel_query import (
    classify_canonical_ioc,
    get_hash_type,
    is_defanged,
    normalize_domain,
    normalize_ip,
    normalize_url,
    refang_value,
)

logger = logging.getLogger("mantis.cti.query")

HASH_TYPES = ("md5", "sha1", "sha256", "sha3_384", "sha512")
IP_TYPES = ("ipv4", "ipv6")
MAX_RESULTS = 50

CTI_CATEGORY_GROUPS = {
    "Analyst": {
        "Analyst", "Research", "Security Research", "Analyst Research",
        "Malware Analysis / DFIR / Technical Research", "Vulnerability / Exploitation Research",
        "Threat Intelligence", "Core Threat Intelligence / Threat Research", "Malware & DFIR",
        "Vulnerabilities & Exploits"
    },
    "Community": {
        "Community", "Blog", "General Security & Blogs", "Blogs", "Security Blogs", "Other", ""
    },
    "Government": {
        "Government", "CERT", "Gov", "Advisories", "CERT / Gov"
    },
    "Media": {
        "Media", "News", "Security News", "Journalism", "Security News / Campaign Discovery", "Podcasts & Video", "Podcasts & YouTube"
    },
    "Vendor": {
        "Vendor", "Vendors", "Product Blogs", "Vendor Research", "Vendors & Product Blogs"
    },
}

STANDARD_CATEGORIES = {"Analyst", "Community", "Government", "Media", "Vendor"}

_RAW_TO_DISPLAY_CATEGORY = {
    raw.lower(): display
    for display, raw_values in CTI_CATEGORY_GROUPS.items()
    for raw in raw_values
}


def source_raw_category(source: dict) -> str:
    upstream = (source.get("upstream") or "").strip()
    raw = ((upstream.split("|", 1)[0] if upstream else "") or "Community").strip()
    return raw or "Community"


def display_category(raw_category: str) -> str:
    raw = (raw_category or "").strip()
    if raw in STANDARD_CATEGORIES:
        return raw
    low = raw.lower()
    if low in _RAW_TO_DISPLAY_CATEGORY:
        return _RAW_TO_DISPLAY_CATEGORY[low]
    if "cert" in low or "gov" in low or "cisa" in low:
        return "Government"
    if "news" in low or "press" in low or "media" in low or "journal" in low or "darknet" in low or "tech" in low:
        return "Media"
    if "vendor" in low or "product" in low or "corp" in low or "inc" in low or "cloud" in low or "labs" in low or "security" in low:
        return "Vendor"
    if "research" in low or "analyst" in low or "dfir" in low or "blog" in low:
        return "Analyst"
    return "Community"


def category_source_values(display: str) -> list[str]:
    category = (display or "").strip()
    if not category or category == "All":
        return []
    values = CTI_CATEGORY_GROUPS.get(category)
    return sorted(v for v in (values or {category}) if v)


def _attach_source_category(row: dict, conn) -> dict:
    if row.get("source_category"):
        return row
    if "source_upstream" in row:
        row["source_category"] = source_raw_category({"upstream": row["source_upstream"]})
        return row
    source_id = row.get("source_id", "")
    if not source_id:
        row["source_category"] = "Other"
        return row
    src = conn.execute("SELECT upstream FROM sources WHERE id = ?", (source_id,)).fetchone()
    row["source_category"] = source_raw_category(dict(src) if src else {})
    return row


def _canonical_indicator(text: str):
    """(kind, canonical) for exact-IOC matching, refanging defanged input."""
    raw = (text or "").strip()
    if not raw:
        return "", ""
    candidate = refang_value(raw) if is_defanged(raw) else raw
    kind = classify_canonical_ioc(candidate)
    if kind == "hash":
        return get_hash_type(candidate), candidate.lower()
    if kind == "ip":
        norm = normalize_ip(candidate)
        if not norm:
            return "", ""
        import ipaddress
        try:
            v = "ipv6" if ipaddress.ip_address(norm).version == 6 else "ipv4"
        except ValueError:
            return "", ""
        return v, norm
    if kind == "domain":
        norm = normalize_domain(candidate)
        return ("domain", norm) if norm else ("", "")
    if kind == "url":
        norm = normalize_url(candidate)
        return ("url", norm) if norm else ("", "")
    low = candidate.strip()
    if low[:4].upper() == "CVE-" and len(low) <= 20:
        return "cve", low.upper()
    import re
    if re.match(r"^T\d{4}(\.\d{3})?$", low.upper()):
        return "attack", low.upper()
    return "", ""


def _attribution(article: dict) -> dict:
    """Publisher of the story, and the feed that delivered it when that is another site."""
    feed = quality.source_label({"name": article.get("source_name"), "domain": article.get("source_domain"), "custom_name": article.get("custom_name")})
    publisher = article.get("publisher") or feed
    return {"source": publisher, "via": feed if publisher != feed else "",
            "publisher_domain": quality.host_of(article.get("url", "")) or article.get("source_domain") or ""}


def _summarize(article: dict, matched_on: str, matched_value: str,
               conn=None, inds: list = None, bookmarked: bool = False) -> dict:
    if inds is None:
        inds = db.article_indicators(article["id"], conn=conn)
    counts = {"hashes": 0, "domains": 0, "ips": 0, "urls": 0,
              "cves": 0, "attack": 0, "asn": 0}
    for ind in inds:
        t = ind["type"]
        if t in HASH_TYPES:
            counts["hashes"] += 1
        elif t == "domain":
            counts["domains"] += 1
        elif t in IP_TYPES:
            counts["ips"] += 1
        elif t == "url":
            counts["urls"] += 1
        elif t == "cve":
            counts["cves"] += 1
        elif t == "attack":
            counts["attack"] += 1
        elif t == "asn":
            counts["asn"] += 1
    order = {"ipv4": 0, "ipv6": 0, "domain": 1, "url": 2, "cve": 3,
             "attack": 4, "asn": 5, "md5": 6, "sha1": 6, "sha256": 6,
             "sha3_384": 6, "sha512": 6}
    iocs = [i for i in inds if i.get("role") != "reference" and i["type"] not in ("cve", "attack", "asn")]
    top = sorted(iocs, key=lambda i: (order.get(i["type"], 9), i["value"]))[:4]
    domain = article.get("source_domain") or ""
    if not domain and article.get("url"):
        try:
            domain = urllib.parse.urlparse(article.get("url")).netloc
        except Exception:
            domain = ""
    return {
        "id": article["id"],
        "title": html.unescape(article.get("title") or ""),
        **_attribution(article),
        "also_from": sorted(set(article.get("also_from") or [])),
        "bookmarked": bool(bookmarked),
        "domain": domain,
        "has_image": bool(article.get("image_url") or not article.get("image_checked")),
        "relevance": article.get("relevance") or "cti",
        "ioc_count": len(iocs),
        "category": display_category(article.get("source_category", "")),
        "author": article.get("author", ""),
        "published": article.get("published_at", "") or article.get("fetched_at", ""),
        "date_known": bool(article.get("published_at")),
        "url": article.get("url", ""),
        "excerpt": article.get("excerpt", ""),
        "matched_on": matched_on,
        "matched_value": matched_value or "",
        "canonical_url": article.get("canonical_url") or "",
        "matched_role": article.get("indicator_role") or "",
        "indicator_counts": counts,
        "indicator_total": sum(counts.values()),
        "top_indicators": [{"type": i["type"], "value": i["value"],
                            "observed": i["observed_value"]} for i in top],
    }


def query_cti_articles(keyword: str, limit: int = MAX_RESULTS,
                       category: str = "", include_other: bool = True,
                       source_ids: list[str] = None, since: str = "", offset: int = 0,
                       has_iocs: bool = False, has_cves: bool = False,
                       has_attack: bool = False, saved_only: bool = False,
                       owner_id: str = "") -> dict:
    """Ranked local CTI search for Keyword Lookup."""
    q = (keyword or "").strip()
    if not q:
        return {"total": 0, "results": []}
    db.init_db()
    conn = db.connect()
    try:
        best = {}  # article_id -> (rank, matched_on, matched_value, row)
        ql = q.lower()
        allowed_categories = set(category_source_values(category))

        def consider(aid: int, rank: int, on: str, val: str, existing_row: dict = None):
            if aid in best and best[aid][0] <= rank:
                return
            if existing_row:
                row = dict(existing_row)
                if "source_name" not in row or row["source_name"] is None:
                    row["source_name"] = db.source_name(conn, row.get("source_id", ""))
            else:
                row = db.get_article(aid, conn=conn)
                if not row:
                    return
                row["source_name"] = db.source_name(conn, row.get("source_id", ""))
            row = _attach_source_category(row, conn)
            if "[virtual event]" in (row.get("title") or "").lower() or "[virtual event]" in (row.get("excerpt") or "").lower():
                return
            if row.get("duplicate_of"):
                return
            if not include_other and row.get("relevance") == "other":
                return
            if source_ids and row.get("source_id") not in source_ids:
                return
            if since and _sort_key(row) < since:
                return
            if allowed_categories and row.get("source_category", "") not in allowed_categories:
                return
            best[aid] = (rank, on, val, row)

        # 1. exact IOC / value match
        kind, canon = _canonical_indicator(q)
        if kind and canon:
            rows, _total = db.indicator_articles(kind, canon, limit=500, conn=conn)
            for row in rows:
                consider(row["id"], 1, "Exact indicator match", canon, existing_row=row)
        # 2/3. title exact / contains
        for row in conn.execute(
                f"SELECT {db.ARTICLE_LIST_FIELDS} FROM articles a"
                " LEFT JOIN sources s ON s.id = a.source_id"
                " WHERE LOWER(a.title) = ? ORDER BY COALESCE(NULLIF(a.published_at, ''), a.fetched_at) DESC LIMIT 200",
                (ql,)).fetchall():
            consider(row["id"], 2, "Exact title match", row["title"], existing_row=row)
        for row in conn.execute(
                f"SELECT {db.ARTICLE_LIST_FIELDS} FROM articles a"
                " LEFT JOIN sources s ON s.id = a.source_id"
                " WHERE LOWER(a.title) LIKE ? ORDER BY COALESCE(NULLIF(a.published_at, ''), a.fetched_at) DESC LIMIT 200",
                (f"%{ql}%",)).fetchall():
            consider(row["id"], 3, "Title match", row["title"], existing_row=row)
        # 4. extracted-intelligence substring match
        for row in conn.execute(
                f"SELECT DISTINCT {db.ARTICLE_LIST_FIELDS} FROM article_indicators i"
                " JOIN articles a ON a.id = i.article_id"
                " LEFT JOIN sources s ON s.id = a.source_id"
                " WHERE LOWER(i.value) LIKE ? OR LOWER(i.observed_value) LIKE ?"
                " ORDER BY COALESCE(NULLIF(a.published_at, ''), a.fetched_at) DESC LIMIT 200",
                (f"%{ql}%", f"%{ql}%")).fetchall():
            if row["id"] not in best:
                consider(row["id"], 4, "Extracted intelligence match", q, existing_row=row)
        # 5. body match (FTS)
        bodies = [aid for aid, _rank in db.fts_search(q, limit=200, conn=conn) if aid not in best]
        for aid, row in db.articles_by_id(bodies, conn).items():
            consider(aid, 5, "Article body match", q, existing_row=row)
        # sort by rank asc, then newest first within each rank
        from itertools import groupby
        by_rank = sorted(best.values(), key=lambda b: b[0])
        ranked = []
        for _rank, grp in groupby(by_rank, key=lambda b: b[0]):
            ranked.extend(sorted(grp,
                                 key=lambda b: (_sort_key(b[3]), b[3].get("id", 0)),
                                 reverse=True))
        # Consolidate cross-feed syndicated duplicates while preserving original publisher & also_from
        stories = _same_story([row for _rank, _on, _val, row in ranked])
        meta_by_id = {row["id"]: (on, val) for _rank, on, val, row in ranked}
        if saved_only:
            saved_set = db.bookmarked_ids(owner_id, [r["id"] for r in stories], conn=conn)
            stories = [r for r in stories if r["id"] in saved_set]
        if has_iocs or has_cves or has_attack:
            all_inds = db.indicators_of([r["id"] for r in stories], conn)
            def _matches_entity_filters(aid: int) -> bool:
                rows_i = all_inds.get(aid, [])
                if has_iocs and not any(i.get("role") != "reference" and i["type"] not in ("cve", "attack", "asn") for i in rows_i):
                    return False
                if has_cves and not any(i["type"] == "cve" for i in rows_i):
                    return False
                if has_attack and not any(i["type"] == "attack" for i in rows_i):
                    return False
                return True
            stories = [r for r in stories if _matches_entity_filters(r["id"])]
        page = stories[offset:offset + max(1, limit)]
        page_ids = [row["id"] for row in page]
        inds = db.indicators_of(page_ids, conn)
        bookmarks = db.bookmarked_ids(owner_id, page_ids, conn=conn) if owner_id else set()
        results = [_summarize(row, meta_by_id[row["id"]][0], meta_by_id[row["id"]][1],
                              conn=conn, inds=inds.get(row["id"], []), bookmarked=row["id"] in bookmarks)
                   for row in page]
        return {"total": len(stories), "results": results}
    finally:
        conn.close()


def _sort_key(row: dict):
    return (row.get("published_at") or row.get("fetched_at") or "")


STALE_HOURS = 48


def article_dataset() -> dict:
    """How many articles are stored and when the last one was collected."""
    db.init_db()
    conn = db.connect()
    try:
        state = db.collection_state(conn)
    finally:
        conn.close()
    return dataset(state["fetched_at"], state["articles"], STALE_HOURS)


def _same_story(rows: list) -> list:
    """One entry for a story that several feeds delivered: the article that another one repeats, or the same address without its parameters."""
    kept, places = [], {}
    for row in rows:
        address = (row.get("canonical_url") or row.get("url_norm") or row.get("url") or "").split("#")[0].rstrip("/").lower()
        keys = [k for k in (row.get("duplicate_of") or None, row["id"], address or None) if k]
        first = next((places[k] for k in keys if k in places), None)
        if first is None:
            row = {**row, "also_from": []}
            kept.append(row)
            first = row
        else:
            first["also_from"].append(_attribution(row)["source"])
        for k in keys:
            places.setdefault(k, first)
    return kept


def _stored_indicator(kind: str, raw: str) -> list:
    """The type and spelling under which the extraction saves this value, or an empty list."""
    queries = []
    if kind == "cve":
        if raw.upper().startswith("CVE-"):
            queries.append(("cve", raw.upper()))
    elif kind == "hash":
        ht = get_hash_type(raw.lower())
        if ht in HASH_TYPES:
            queries.append((ht, raw.lower()))
    elif kind in ("domain", "url"):
        canon = refang_value(raw) if is_defanged(raw) else raw
        norm = normalize_domain(canon) if kind == "domain" else normalize_url(canon)
        if norm:
            queries.append((kind, norm))
    elif kind == "ip":
        canon = refang_value(raw) if is_defanged(raw) else raw
        norm = normalize_ip(canon)
        if norm:
            import ipaddress
            try:
                v = "ipv6" if ipaddress.ip_address(norm).version == 6 else "ipv4"
                queries.append((v, norm))
            except ValueError:
                pass
    return queries


def mentioned(pairs) -> set:
    """The (kind, value) pairs that any local article mentions. One read for a whole list."""
    asked = {}
    for kind, value in pairs:
        for ind_type, stored in _stored_indicator(kind, str(value or "").strip()):
            for spelling in db.indicator_spellings(ind_type, stored):
                asked.setdefault((ind_type, spelling), set()).add((kind, value))
    if not asked:
        return set()
    db.init_db()
    conn, found = db.connect(), set()
    try:
        for ind_type in {ind_type for ind_type, _ in asked}:  # one type per query, so that SQLite uses the index
            spellings = [spelling for kind, spelling in asked if kind == ind_type]
            for at in range(0, len(spellings), 500):
                part = spellings[at:at + 500]
                for row in conn.execute(f"SELECT DISTINCT value FROM article_indicators WHERE type=? AND value IN ({','.join('?' * len(part))})", [ind_type, *part]):
                    found |= asked[(ind_type, row[0])]
    finally:
        conn.close()
    return found


def article_mentions(kind: str, value: str, limit: int = 100) -> dict:
    """Newest local articles mentioning an IOC (Hash/Domain/IP/URL Lookup)."""
    kind = (kind or "").strip().lower()
    raw = (value or "").strip()
    if not raw:
        return {"total": 0, "articles": []}
    db.init_db()
    queries = _stored_indicator(kind, raw)
    if not queries:
        return {"total": 0, "articles": [], "dataset": article_dataset()}
    (itype, val), = queries
    conn = db.connect()
    try:
        rows, total = db.indicator_articles(itype, val, limit=max(1, limit), conn=conn)
        state = db.collection_state(conn)
    finally:
        conn.close()
    stories = _same_story(rows)
    return {"total": total, "stories": len(stories), "indicator": val, "indicator_type": itype, "articles": [
        {"id": r["id"], "title": html.unescape(r.get("title") or ""),
         "source": _attribution(r)["source"], "via": _attribution(r)["via"], "author": r.get("author", ""),
         "published": r.get("published_at", "") or r.get("fetched_at", ""), "date_known": bool(r.get("published_at")),
         "category": display_category(source_raw_category({"upstream": r.get("source_upstream")})),
         "role": r.get("indicator_role") or "", "observed": r.get("observed_value") or "", "also_from": sorted(set(r["also_from"])),
         "url": r.get("url", "")} for r in stories], "dataset": dataset(state["fetched_at"], state["articles"], STALE_HOURS)}


def recent(source_id: str = "", hours: int = 0, limit: int = 50,
           offset: int = 0, category: str = "", exclude_domain: str = "",
           exclude_source_ids: list[str] = None, source_ids: list[str] = None,
           include_other: bool = True, has_iocs: bool = False,
           has_cves: bool = False, has_attack: bool = False,
           saved_only: bool = False, owner_id: str = "") -> dict:
    """Newest-first article feed with optional source / time / entity / bookmark filters."""
    db.init_db()
    since = ""
    if hours and hours > 0:
        since = time.strftime("%Y-%m-%dT%H:%M:%S",
                              time.gmtime(time.time() - hours * 3600))
    conn = db.connect()
    try:
        rows, total = db.recent_articles(source_id=source_id, since_iso=since,
                                         limit=limit, offset=offset, conn=conn,
                                         source_categories=category_source_values(category),
                                         exclude_domain=exclude_domain,
                                         exclude_source_ids=exclude_source_ids, source_ids=source_ids,
                                         include_other=include_other, has_iocs=has_iocs,
                                         has_cves=has_cves, has_attack=has_attack,
                                         saved_only=saved_only, owner_id=owner_id)
        stories = _same_story(rows)
        ids = [r["id"] for r in stories]
        inds = db.indicators_of(ids, conn)
        bookmarks = db.bookmarked_ids(owner_id, ids, conn=conn) if owner_id else set()
        return {"total": total, "limit": limit, "offset": offset,
                "results": [_summarize(r, "", "", conn=conn, inds=inds.get(r["id"], []), bookmarked=r["id"] in bookmarks) for r in stories]}
    finally:
        conn.close()


def details(article_id: int, owner_id: str = "") -> dict:
    """Article Details + grouped extracted intelligence for manual pivots."""
    db.init_db()
    conn = db.connect()
    try:
        article = db.get_article(article_id, conn=conn)
        if not article:
            return {"error": "Article not found"}
        article["source_name"] = article.get("source_name") or ""
        groups = {"hashes": [], "domains": [], "ips": [],
                  "urls": [], "cves": [], "attack": [], "asn": []}
        for ind in db.article_indicators(article_id, conn=conn):
            t = ind["type"]
            entry = {"value": ind["value"], "observed": ind["observed_value"], "role": ind.get("role") or "indicator"}
            if t in HASH_TYPES:
                groups["hashes"].append(entry)
            elif t == "domain":
                groups["domains"].append(entry)
            elif t in IP_TYPES:
                groups["ips"].append(entry)
            elif t == "url":
                groups["urls"].append(entry)
            elif t == "cve":
                groups["cves"].append(entry)
            elif t == "attack":
                groups["attack"].append(entry)
            elif t == "asn":
                groups["asn"].append(entry)

        # Malpedia taxonomy
        actors, families = db.scan_malpedia_entities(article.get("content_text", ""), conn=conn)
        groups["actors"] = [{"value": a["name"], "observed": a["name"], "description": a.get("description", "")} for a in actors]
        groups["malware"] = [{"value": f["name"], "observed": f["name"], "description": f.get("description", "")} for f in families]

        counts = {k: len(v) for k, v in groups.items()}
        domain = article.get("source_domain") or ""
        if not domain and article.get("url"):
            try:
                domain = urllib.parse.urlparse(article.get("url")).netloc
            except Exception:
                domain = ""
        return {
            "id": article["id"],
            "title": html.unescape(article.get("title") or ""),
            **_attribution(article),
            "bookmarked": (article["id"] in db.bookmarked_ids(owner_id, [article["id"]], conn=conn)) if owner_id else False,
            "domain": domain,
            "has_image": bool(article.get("image_url") or not article.get("image_checked")),
            "relevance": article.get("relevance") or "cti",
            "author": article.get("author", ""),
            "published": article.get("published_at", ""),
            "modified": article.get("modified_at", ""),
            "fetched": article.get("fetched_at", ""),
            "url": article.get("url", ""),
            "excerpt": article.get("excerpt", ""),
            "content_html": cti_reader.readable_html(article, article.get("source_domain") or ""),
            "content_state": cti_reader.content_state(article, article.get("source_domain") or ""),
            "indicator_counts": counts,
            "indicator_total": sum(counts.values()),
            "indicators": groups,
        }
    finally:
        conn.close()


_HTTP = {400: "the site rejects the request", 402: "payment required", 401: "sign-in required", 403: "the site does not allow automated access",
         404: "no feed at this address", 410: "the feed was removed", 429: "too many requests", 451: "blocked for legal reasons"}


def source_problem(error: str) -> str:
    """'Status · reason' for a stored result. A restriction by the publisher is not a failure of the collection."""
    kind, _, detail = error.partition(": ")
    code = re.search(r"\b([1-5]\d\d)\b", detail)
    http = f"HTTP {code.group(1)}, {_HTTP.get(int(code.group(1)), 'the site reports an error')}" if code else ""
    if kind == "BLOCKED":
        return f"Restricted · {http or _HTTP[403]}"
    if kind == "ARTICLES_REFUSED":
        return f"Articles refused · {detail}"
    if kind == "PARTIAL":
        return f"Partial · {detail}"
    if kind == "NO_ARTICLES":
        return f"No articles · {detail}"
    if kind == "EMPTY_FEED":
        return "No articles · the feed has no entries"
    if kind == "RATE_LIMITED":
        return "Rate limited · HTTP 429, too many requests"
    if kind == "HTML_NO_FEED":
        return "Error · the address shows a web page without a feed"
    if kind == "INVALID_FEED":
        return "Invalid feed · the feed is not valid XML"
    if kind == "HTTP_ERROR":
        return f"Error · {http or 'the site reports an error'}"
    if kind == "TEMPORARY_ERROR":
        reason = http or ("host name not found" if "getaddrinfo" in detail or "not found" in detail else "connection timed out" if "timed out" in detail
                          else detail if detail.startswith(("connection ", "secure ")) else "connection interrupted")
        return f"Temporary error · {reason}"
    return "Error · the feed could not be processed"


def sources_status():
    """Registry rows with a display status for the Sources view."""
    db.init_db()
    import cti_collect
    rows = db.get_sources()
    repeated = cti_collect.duplicate_feeds(rows)
    read_sites = {s.get("domain") for s in rows if s.get("feed_url")}
    out = []
    for s in rows:
        if not s.get("feed_url"):
            status = "Duplicate feed" if s.get("domain") in read_sites else "Feed Not Found"
        elif not s.get("enabled"):
            status = "Disabled"
        elif s["id"] in repeated:
            status = "Duplicate feed"
        elif db.is_media_feed(s):
            status = "Skipped"
        elif s.get("last_error"):
            status = source_problem(s["last_error"])
        elif s.get("last_success"):
            status = "Active"
        else:
            status = "Pending"
        raw_category = source_raw_category(s)
        out.append({
            **s,
            "label": quality.source_label(s),
            "status": status,
            "needs_attention": bool(s.get("enabled")) and status.startswith(("Error", "Invalid", "Temporary", "Rate", "No articles")),
            "restricted": bool(s.get("enabled")) and status.startswith(("Restricted", "Articles refused")),
            "category": raw_category,
            "display_category": display_category(raw_category),
        })
    return {"total": len(out), "sources": out}
