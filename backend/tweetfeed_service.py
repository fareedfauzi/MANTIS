"""TweetFeed integration helpers for MANTIS.

TweetFeed is a public social-IOC feed generated from security researcher posts.
This module keeps the integration intentionally small: exact IOC lookups for
MANTIS lookup pages, and compact aggregate/campaign summaries for Today's
Intelligence.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List
from urllib.parse import quote, urlencode

BASE_URL = "https://api.tweetfeed.live/v1"
HEADERS = {"User-Agent": "MANTIS-TweetFeed/1.0"}
TYPE_FILTERS = {"url", "domain", "ip", "sha256", "md5"}
WINDOWS = {"today", "week", "month", "year"}
_CACHE: Dict[str, Any] = {}
_INTERVAL = 0.2  # TweetFeed allows 50 requests in 10 seconds
_LIMIT_BYTES = 16 * 1024 * 1024
_MOST = 500  # records, posts and campaigns of one lookup


def _request(path: str, params: Dict[str, Any] | None = None, ttl: int = 600, shared: bool = True) -> Dict[str, Any]:
    """One request. Only valid answers are kept. The public datasets are kept once for everybody, a lookup (`shared` off) only for the analyst who made it."""
    import intel_query as iq
    params, meta = {k: v for k, v in (params or {}).items() if v not in (None, "")}, {}

    def read(resp: Any, payload: Any) -> Any:
        meta.update({name: resp.headers.get(header, "") for name, header in (("result_count", "X-Result-Count"), ("window_start", "X-Result-Window-Start"), ("window_end", "X-Result-Window-End"), ("truncated", "X-Result-Truncated"), ("last_modified", "Last-Modified"))}, status_code=resp.status_code)
        if resp.status_code != 200:
            return iq._provider_error("TweetFeed", resp.status_code, "", retry_after=resp.headers.get("Retry-After") or (10 if resp.status_code == 429 else ""))
        if not isinstance(payload, (list, dict)):
            return iq._unreadable("TweetFeed")
        lookup = path == "/ioc" and not (isinstance(payload, dict) and (isinstance(payload.get("found"), bool) or isinstance(payload.get("records"), list)))
        return iq._unexpected("TweetFeed") if lookup else None
    token = iq.LOOKUP_USER.set("") if shared else None
    try:
        answer = iq._provider_request("tweetfeed", "TweetFeed", "no-key-needed", _CACHE, f"{path}?{urlencode(sorted(params.items()))}", _INTERVAL,
                                      lambda _: iq._bounded_get(f"{BASE_URL}{path}", _LIMIT_BYTES, 20, headers=HEADERS, params=params), read, lambda _: ttl, lambda payload: {"data": payload, "meta": dict(meta)})
    finally:
        if token:
            iq.LOOKUP_USER.reset(token)
    if answer.get("error"):
        return {"ok": False, "meta": dict(meta), **{k: v for k, v in answer.items() if not k.startswith("_")}}
    return {"ok": True, "data": answer["data"], "meta": answer["meta"], "collected_at": answer.get("_collected_at", ""), "cached": bool(answer.get("_cached"))}


def _safe_segment(value: str) -> str:
    text = str(value or "").strip()
    if not text:
        return ""
    text = text.lstrip("@")
    text = re.sub(r"[^A-Za-z0-9_.:@#-]", "", text)
    return quote(text[:120], safe="")


def _range_to_window(range_mode: str) -> str:
    value = str(range_mode or "today").lower()
    if value in {"7d", "past7d", "past_7d", "week"}:
        return "week"
    if value in {"30d", "month"}:
        return "month"
    if value in {"24h", "48h", "past24h", "past_24h"}:
        return "since"
    return "today"


def _items_from_response(resp: Dict[str, Any]) -> List[Dict[str, Any]]:
    data = resp.get("data")
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    if isinstance(data, dict):
        for key in ("items", "data", "records", "iocs", "campaigns"):
            rows = data.get(key)
            if isinstance(rows, list):
                return [x for x in rows if isinstance(x, dict)]
    return []


def _normalize_ioc_row(row: Dict[str, Any]) -> Dict[str, Any]:
    users = row.get("users") or row.get("reporters") or []
    if not users and row.get("user"):
        users = [row.get("user")]
    tweets = row.get("tweets") or []
    if not tweets and row.get("tweet"):
        tweets = [row.get("tweet")]
    return {
        "type": row.get("type") or row.get("ioc_type") or "",
        "value": row.get("value") or row.get("ioc") or row.get("indicator") or "",
        "first_seen": row.get("first_seen") or row.get("created_at") or row.get("date") or "",
        "last_seen": row.get("last_seen") or row.get("updated_at") or row.get("date") or "",
        "count": row.get("count") or row.get("tweet_count") or "",
        "users": users if isinstance(users, list) else [users],
        "tags": row.get("tags") or [],
        "tweets": tweets if isinstance(tweets, list) else [tweets],
        "source": "TweetFeed",
    }


def _normalize_campaign(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "id": row.get("id") or "",
        "name": row.get("name") or "Unnamed campaign",
        "context": row.get("context") or row.get("description") or "",
        "confidence": row.get("confidence") or "",
        "targeted_brand": row.get("targeted_brand") or "",
        "targeted_sector": row.get("targeted_sector") or "",
        "targeted_country": row.get("targeted_country") or "",
        "ttps": row.get("ttps") or [],
        "first_seen": row.get("first_seen") or "",
        "last_seen": row.get("last_seen") or "",
        "ioc_count": row.get("ioc_count") or 0,
        "types": row.get("types") or [],
        "tags": row.get("tags") or [],
        "reporters": row.get("reporters") or [],
        "iocs": row.get("iocs") or [],
        "source": "TweetFeed",
    }


def _texts(value: Any, limit: int = 120, most: int = 60) -> List[str]:
    rows = value if isinstance(value, list) else re.split(r"[\s,]+", value) if isinstance(value, str) else []
    return list(dict.fromkeys(t for t in (re.sub(r"\s+", " ", str(v)).strip()[:limit] for v in rows if isinstance(v, (str, int))) if t))[:most]


def _posts(value: Any) -> List[Dict[str, str]]:
    """Each post once, whether it is given with x.com, twitter.com or tracking parameters."""
    out: Dict[str, Dict[str, str]] = {}
    for link in value if isinstance(value, list) else [value]:
        link = link.get("url") if isinstance(link, dict) else link
        found = re.match(r"https?://(?:www\.|mobile\.)?(?:x|twitter)\.com/(\w{1,15}|i/web)/status/(\d{5,25})", str(link or ""))
        if found:
            out.setdefault(found.group(2), {"id": found.group(2), "url": f"https://x.com/{found.group(1)}/status/{found.group(2)}"})
    return list(out.values())[:_MOST]


def _seen(value: Any) -> str:
    """UTC, as TweetFeed documents its dates."""
    found = re.match(r"(20\d\d-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?))?", str(value or ""))
    if not found:
        return ""
    day, clock = found.groups()
    return f"{day}T{clock}{':00' if len(clock) == 5 else ''}Z" if clock else day


def _join_records(rows: Any) -> tuple[List[Dict[str, Any]], int]:
    """Records of the same type and value become one, with the earliest and latest time and all accounts, tags and posts."""
    out: Dict[tuple, Dict[str, Any]] = {}
    given = [_normalize_ioc_row(x) for x in rows if isinstance(x, dict)] if isinstance(rows, list) else []
    given = [r for r in given if r["value"]]
    for row in given:
        kind, value = str(row["type"]).lower()[:20], str(row["value"]).strip()[:2000]
        one = out.setdefault((kind, value if kind == "url" else value.lower()), {"type": kind, "value": value, "first_seen": "", "last_seen": "", "count": None, "users": [], "tags": [], "tweets": [], "posts": [], "source": "TweetFeed"})
        times = [t for t in (_seen(row["first_seen"]), _seen(row["last_seen"]), one["first_seen"], one["last_seen"]) if t]
        if times:
            one["first_seen"], one["last_seen"] = min(times), max(times)
        posts = {p["id"]: p for p in one["posts"] + _posts(row["tweets"])}
        count = row["count"] if isinstance(row["count"], int) and not isinstance(row["count"], bool) else None
        if count is not None:
            one["count"] = max(one["count"] or 0, count)  # the same sightings can be counted in both records
        one.update(users=list(dict.fromkeys(one["users"] + [u.lstrip("@") for u in _texts(row["users"], 40)])), tags=list({t.lower(): t for t in reversed(one["tags"] + [t.lstrip("#") for t in _texts(row["tags"], 60)])}.values())[::-1], posts=list(posts.values())[:_MOST], tweets=[p["url"] for p in posts.values()][:_MOST])
    return list(out.values())[:_MOST], len(given) - len(out)


def _network(value: Any) -> Dict[str, Any]:
    """The Spamhaus DROP listing and the provider that announces the range. The range names an owner and is no verdict."""
    if not isinstance(value, dict):
        return {}
    text = lambda v: (", ".join(f"{str(k).replace('_', ' ')}: {x}" for k, x in v.items() if isinstance(x, (str, int)) and x != "") if isinstance(v, dict) else str(v) if isinstance(v, (str, int)) and not isinstance(v, bool) else "")[:300]
    return {k: t for k, t in (("drop", text(value.get("drop"))), ("range", text(value.get("range")))) if t}


def _external(value: Any) -> List[Dict[str, str]]:
    """Other lists that name the indicator. Their terms are those of each list, not of TweetFeed."""
    import intel_query as iq
    rows = []
    for name, entry in value.items() if isinstance(value, dict) else [(None, v) for v in value] if isinstance(value, list) else []:
        for item in entry if isinstance(entry, list) else [entry]:
            fact = item if isinstance(item, dict) else {}
            link = iq._safe_url(fact.get("url") or fact.get("link") or fact.get("reference") or (item if isinstance(item, str) and item.startswith("http") else ""))
            label = str(name or fact.get("source") or fact.get("name") or (item if isinstance(item, str) and not link else ""))[:80]
            if (label or link) and item not in (False, None, "", [], {}):
                rows.append({k: v for k, v in (("source", label), ("reference", link if link.startswith("https://") else ""), ("label", str(fact.get("threat") or fact.get("malware") or fact.get("tag") or fact.get("status") or "")[:120])) if v})
    return rows[:60]


def ioc_lookup(value: str) -> Dict[str, Any]:
    """Everything TweetFeed holds about one indicator. One request."""
    indicator = str(value or "").strip()
    about = {"source": "TweetFeed", "query": indicator}
    if not indicator or len(indicator) > 2000:
        return {**about, "found": False, "records": [], "error": "TweetFeed needs an indicator.", "error_code": "request"}
    resp = _request("/ioc", {"value": indicator}, ttl=900, shared=False)
    if not resp.get("ok"):
        return {**about, "found": False, "records": [], **{k: resp[k] for k in ("error", "error_code", "retry_after") if k in resp}}
    data = resp["data"]
    records, joined = _join_records(data.get("records"))
    archive = data.get("archive") if isinstance(data.get("archive"), dict) else {}
    older, _ = _join_records(archive.get("records"))
    campaigns = list({c["id"] or c["name"]: c for c in (_normalize_campaign(x) for x in data.get("campaigns") or [] if isinstance(x, dict))}.values())[:60]
    for campaign in campaigns:
        campaign["ttps"] = sorted(set(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", str(campaign["ttps"]))))
        campaign["iocs"] = []  # other indicators of the campaign are not part of this lookup
        campaign.update(first_seen=_seen(campaign["first_seen"]), last_seen=_seen(campaign["last_seen"]), tags=_texts(campaign["tags"]), reporters=[], context=str(campaign["context"])[:1500])
    reg = data.get("reg") if isinstance(data.get("reg"), dict) else {}
    registration = {k: v if isinstance(v, bool) else ", ".join(_texts(v if isinstance(v, list) else [v], 200)) for k, v in reg.items() if k in {"registrar", "created", "ns", "ips", "asn", "org", "status", "age_days_at_report", "newly_registered"} and v not in (None, "", [])}
    times = sorted(t for r in records for t in (r["first_seen"], r["last_seen"]) if t)
    posts = {p["id"] for r in records + older for p in r["posts"]}
    out = {**about, "found": bool(records), "window": str(data.get("window") or "")[:20], "records": records, "campaigns": campaigns, "registration": registration, "archive": {"records": older, "total": archive.get("total") if isinstance(archive.get("total"), int) else len(older)} if older else {},
           "external": _external(data.get("external")), "network": _network(data.get("net")),
           "summary": {"records": len(records), "joined": joined, "posts": len(posts), "reporters": len({u.lower() for r in records + older for u in r["users"]}), "first_seen": times[0] if times else "", "last_seen": times[-1] if times else ""},
           "truncated": str(resp["meta"].get("truncated")).lower() == "true", "collected_at": resp["collected_at"], "cached": resp["cached"]}
    if not (records or older or campaigns or out["external"] or out["network"].get("drop")):
        out.update(lookup_status="no_records", note="TweetFeed has no record of this indicator in the last 365 days or in its archive. It holds only what researchers posted on X.")
    return out


def feed(range_mode: str = "today", ioc_type: str = "", tag: str = "", user: str = "", limit: int = 50) -> Dict[str, Any]:
    window = _range_to_window(range_mode)
    params = {"defang": 1}
    if window == "since":
        since = (datetime.now(timezone.utc) - timedelta(hours=48 if "48" in str(range_mode) else 24)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        path = f"/since/{quote(since, safe='')}"
    else:
        path = f"/{window}"
    filters = []
    for candidate in (ioc_type.lower() if ioc_type else "", tag):
        seg = _safe_segment(candidate)
        if seg and len(filters) < 2:
            filters.append(seg)
    if user and len(filters) < 2:
        clean_user = str(user or "").strip().lstrip("@")
        if clean_user:
            filters.append(quote(f"@{clean_user[:80]}", safe=""))
    if filters:
        path += "/" + "/".join(filters[:2])
    resp = _request(path, params, ttl=600, shared=not filters)  # a filter is what an analyst typed
    rows = [_normalize_ioc_row(x) for x in _items_from_response(resp)]
    rows.sort(key=lambda r: str(r["first_seen"]), reverse=True)  # the provider sends the oldest first
    return {
        "ok": bool(resp.get("ok")),
        "items": rows[: max(1, min(int(limit or 50), 500))],
        "total": int(resp.get("meta", {}).get("result_count") or len(rows) or 0),
        "meta": resp.get("meta") or {},
        "error": resp.get("error") or "",
        "source": "TweetFeed",
    }


def counts() -> Dict[str, Any]:
    resp = _request("/counts", ttl=900)
    return {"ok": bool(resp.get("ok")), "data": resp.get("data") or {}, "meta": resp.get("meta") or {}, "error": resp.get("error") or ""}


def status() -> Dict[str, Any]:
    resp = _request("/status", ttl=300)
    return {"ok": bool(resp.get("ok")), "data": resp.get("data") or {}, "meta": resp.get("meta") or {}, "error": resp.get("error") or ""}


def trends() -> Dict[str, Any]:
    resp = _request("/trends", ttl=900)
    return {"ok": bool(resp.get("ok")), "data": resp.get("data") or {}, "meta": resp.get("meta") or {}, "error": resp.get("error") or ""}


def contributors(range_mode: str = "today", limit: int = 8) -> Dict[str, Any]:
    mapped = _range_to_window(range_mode)
    window = "week" if mapped in {"week", "since"} else mapped
    if window not in {"today", "week", "month", "year"}:
        window = "today"
    resp = _request("/contributors", ttl=900)
    data = resp.get("data") if isinstance(resp.get("data"), dict) else {}
    bucket = ((data.get("windows") or {}).get(window) or {}) if isinstance(data.get("windows"), dict) else {}
    rows = bucket.get("entries") if isinstance(bucket, dict) else []
    if not isinstance(rows, list):
        rows = []
    return {"ok": bool(resp.get("ok")), "items": rows[:limit], "total": len(rows), "window": window, "meta": resp.get("meta") or {}, "error": resp.get("error") or ""}


def campaigns(limit: int = 8) -> Dict[str, Any]:
    resp = _request("/campaigns", ttl=900)
    rows = [_normalize_campaign(x) for x in _items_from_response(resp)]
    return {"ok": bool(resp.get("ok")), "items": rows[:limit], "total": len(rows), "meta": resp.get("meta") or {}, "error": resp.get("error") or ""}


def dashboard(range_mode: str = "today", limit: int = 12, focus: str = "") -> Dict[str, Any]:
    ioc_rows = feed(range_mode=range_mode, limit=limit)
    campaign_rows = campaigns(limit=100)
    count_rows = counts()
    trend_rows = trends()
    contrib_rows = contributors(range_mode=range_mode, limit=6)
    status_row = status()
    focus_text = str(focus or "").lower().strip()
    if focus_text:
        def relevant(row: Dict[str, Any]) -> bool:
            hay = " ".join(str(v) for v in row.values() if not isinstance(v, (dict, list))).lower()
            hay += " " + " ".join(str(x) for x in row.get("tags", []) + row.get("reporters", []) if x)
            return focus_text in hay
        ioc_rows["items"] = [x for x in ioc_rows.get("items", []) if relevant(x)]
        campaign_rows["items"] = [x for x in campaign_rows.get("items", []) if relevant(x)]
    ok = any(x.get("ok") for x in (ioc_rows, campaign_rows, count_rows, trend_rows, contrib_rows, status_row))
    return {
        "ok": ok,
        "items": ioc_rows.get("items", []),
        "total": ioc_rows.get("total") or len(ioc_rows.get("items", [])),
        "campaigns": campaign_rows,
        "counts": count_rows,
        "trends": trend_rows,
        "contributors": contrib_rows,
        "status": status_row,
        "error": "TweetFeed unavailable" if not ok else "",
        "note": "Social IOC reporting from TweetFeed; items are researcher-observed indicators, not verdicts.",
        "source": "TweetFeed",
    }
