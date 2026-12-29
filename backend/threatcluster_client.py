"""ThreatCluster public API (https://threatcluster.io/about/api-reference).

  GET /iocs/lookup  clusters of reports that mention one indicator, 1 credit, documented as free when nothing is found
  GET /me           plan, scopes and credits of the key, 0 credits

Each analyst uses an own key. There is no key of the server. The plan decides how far back a lookup looks and how many clusters
it returns: Free 10 clusters over 7 days, Starter 50 over 90 days, higher plans up to 100 without a limit in time.
"""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import intel_query as iq

BASE_URL = "https://threatcluster.io/api/public/v1"
USER_AGENT = "MANTIS-ThreatCluster-Client/1.0"
LABEL = "ThreatCluster"
LIMIT = 25
_PLAN_ROWS = {7: 10, 90: 50}  # the documented number of clusters for each window
_CACHE: Dict[str, Any] = {}
_TTL = 300
_INTERVAL = 2.0  # the Free plan allows 30 requests a minute
_LIMIT_BYTES, _SECONDS = 2 * 1024 * 1024, 30
_HASHES = {32: "md5", 40: "sha1", 64: "sha256"}


# ---- Requests ----
def _problem(resp: Any, payload: Any, api_key: str) -> Dict[str, Any]:
    """The cause by the documented error code. The text of the provider decides only when there is no known code."""
    body = payload if isinstance(payload, dict) else {}
    inner = next((body[k] for k in ("detail", "error") if isinstance(body.get(k), dict)), body)
    said = {str(v).strip().lower() for part in (body, inner) for v in (part.get("error"), part.get("code"), part.get("detail")) if isinstance(v, str)}
    status = resp.status_code
    text = {"insufficient_scope": ("scope", f"{LABEL} accepted the key, but the key has no iocs:read permission."),
            "lookback_exceeded": ("window", f"{LABEL} has this record only outside the time window of the plan."),
            "daily_budget_exceeded": ("credits", f"{LABEL} credits of this key are used up for today."),
            "upgrade_required": ("plan", f"{LABEL} needs a higher plan for this request.")}
    code = next((c for c in text if c in said), "")
    if code:
        kind, message = text[code]
        out = {"error": f"{message} (HTTP {status})", "error_code": kind, "http_status": status}
        wait = iq._wait_seconds(iq._retry_after(resp))
        if kind == "credits" and wait > 0:
            out["retry_after"] = min(int(wait) + 1, 86400)
    else:
        out = iq._access_error(LABEL, status, inner if inner is not body else body, api_key, iq._retry_after(resp))
    outcome = {"scope": "scope", "window": "window", "credits": "credits", "auth": "auth", "denied": "scope", "plan": "scope"}.get(out["error_code"])
    return {**out, "outcome": outcome} if outcome else out


def _whole(value: Any) -> Optional[int]:
    text = str(value).strip() if value is not None and not isinstance(value, bool) else ""
    return int(text) if re.fullmatch(r"\d{1,12}", text) else None


def _moment(value: Any) -> str:
    """A stated time in UTC. The form of X-RateLimit-Reset is not documented, so only an ISO time or a plausible Unix time counts."""
    text = str(value or "").strip()
    if re.fullmatch(r"\d{10}", text):
        return datetime.fromtimestamp(int(text), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not re.match(r"(19|20)\d\d-\d\d-\d\d([T ]|$)", text):
        return ""
    if len(text) == 10:
        return text
    try:
        moment = datetime.fromisoformat(re.sub(r"\.\d+", "", text).replace("Z", "+00:00"))
    except ValueError:
        return ""
    # A time without a zone stays as it was sent.
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment.tzinfo else moment.strftime("%Y-%m-%dT%H:%M:%S")


def _ask(path: str, api_key: str, params: Dict[str, Any], shape: Any, ttl: Any) -> Dict[str, Any]:
    key = (api_key or "").strip()
    if not key:
        return {"error": f"{LABEL} was not queried, because no API key is set.", "error_code": "missing_key", "missing_key": True}
    headers: Dict[str, Any] = {}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        headers.update(resp.headers or {})
        if resp.status_code != 200:
            return _problem(resp, payload, key)
        if not isinstance(payload, dict):
            return iq._unreadable(LABEL)
        return _problem(resp, payload, key) if isinstance(payload.get("error"), (str, dict)) and payload["error"] else None

    # The account check costs nothing, so a pause of the lookups does not hold it back.
    name = "threatcluster" if path == "/iocs/lookup" else "threatcluster_account"
    answer = iq._provider_request(name, LABEL, key, _CACHE, f"{path}?{sorted(params.items())}", _INTERVAL,
                                  lambda k: iq._bounded_get(f"{BASE_URL}{path}", _LIMIT_BYTES, _SECONDS, headers={"X-API-Key": k, "Accept": "application/json", "User-Agent": USER_AGENT}, params=params),
                                  read, ttl, lambda payload: shape(payload, {str(k).lower(): v for k, v in headers.items()}))
    used_up = f"threatcluster:{iq._key_owner(key)}:used_up"
    if answer.get("error_code") == "credits" and answer.get("retry_after"):
        iq._store_set(_CACHE, used_up, True, answer["retry_after"])
    elif answer.get("error_code") == "rate_limit" and "http_status" not in answer and iq._store_get(_CACHE, used_up):
        answer = {**answer, "error": f"{LABEL} credits of this key are used up for today. No request was sent.", "error_code": "credits", "outcome": "credits"}
    return answer


def key_status(api_key: str) -> Dict[str, Any]:
    """Plan, scopes and credits of the key. One request without credits, never from memory."""
    def shape(raw: Dict[str, Any], _: Dict[str, Any]) -> Dict[str, Any]:
        credits, key = (raw[k] if isinstance(raw.get(k), dict) else {} for k in ("credits", "key"))
        if not raw.get("tier") and not credits and not key:
            return iq._unexpected(LABEL)
        scopes = sorted({str(s)[:60] for s in key["scopes"] if isinstance(s, str)}) if isinstance(key.get("scopes"), list) else None
        return {"tier": _text(raw.get("tier"), 40), "rate_limit": _text(raw.get("rate_limit"), 40), **{k: _whole(credits.get(k)) for k in ("daily_limit", "used_today", "remaining_today", "pack_balance")},
                "resets_at": _moment(credits.get("resets_at")), "scopes": scopes, "has_ioc_scope": None if scopes is None else "iocs:read" in scopes, "key_class": _text(key.get("key_class"), 20)}
    answer = _ask("/me", api_key, {}, shape, None)
    return {k: v for k, v in answer.items() if not k.startswith("_")}


# ---- Reading an answer ----
def _text(value: Any, limit: int = 300) -> str:
    if isinstance(value, dict):
        value = next((value[k] for k in ("name", "title", "value", "label") if isinstance(value.get(k), str)), "")
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        return ""
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", str(value))).strip()[:limit]


def _items(value: Any, most: int = 100) -> List[Any]:
    return [v for v in (value if isinstance(value, list) else [value]) if v not in (None, "", {}, [])][:most]


def _names(*values: Any) -> List[str]:
    """Each name once, in the first way it was written."""
    found: Dict[str, str] = {}
    for name in (_text(v, 200) for value in values for v in _items(value)):
        if name:
            found.setdefault(name.casefold(), name)
    return list(found.values())


def _first(record: Dict[str, Any], *names: str) -> Any:
    return next((record[n] for n in names if record.get(n) not in (None, "", [], {})), None)


def _actor(value: Any) -> Dict[str, Any]:
    raw = value if isinstance(value, dict) else {"name": value}
    name = _text(_first(raw, "name", "canonical_name", "value"), 200)
    return iq._present({"name": name, "aliases": [a for a in _names(raw.get("aliases")) if a.casefold() != name.casefold()], "id": _text(_first(raw, "id", "entity_id", "slug"), 100), "taxonomy": _text(_first(raw, "taxonomy", "source"), 100)}) if name else {}


def _technique(value: Any) -> Dict[str, Any]:
    raw = value if isinstance(value, dict) else {"id": value}
    ident = re.fullmatch(r"T\d{4}(\.\d{3})?", _text(_first(raw, "id", "technique_id", "value"), 40).upper())
    return iq._present({"id": ident.group(0), "name": _text(_first(raw, "name", "technique_name"), 200), "tactics": _names(_first(raw, "tactics", "tactic"))}) if ident else {}


def _reference(value: Any) -> Dict[str, Any]:
    raw = value if isinstance(value, dict) else {"url": value}
    out = iq._present({"title": _text(raw.get("title"), 300), "publisher": _text(_first(raw, "publisher", "source_name", "source"), 150), "url": iq._orkl_link(_first(raw, "url", "link")), "published": _moment(_first(raw, "published_at", "published", "date"))})
    return out if out.get("url") or out.get("title") else {}


def _relationship(value: Any) -> Dict[str, Any]:
    raw = value if isinstance(value, dict) else {}
    out = iq._present({"source": _text(_first(raw, "source", "source_name", "from"), 200), "type": _text(_first(raw, "type", "relationship_type", "relation"), 80), "target": _text(_first(raw, "target", "target_name", "to"), 200), "stated_by": _text(_first(raw, "provenance", "reported_by"), 150)})
    return out if out.get("source") and out.get("type") and out.get("target") else {}


def _unique(values: List[Dict[str, Any]], *keys: str) -> List[Dict[str, Any]]:
    found: Dict[Any, Dict[str, Any]] = {}
    for value in values:
        if value:
            found.setdefault(tuple(str(value.get(k, "")).casefold() for k in keys), value)
    return list(found.values())


def _number(value: Any) -> Any:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and value == value and abs(value) < 1e9 else None


def normalize_cluster(raw: Any) -> Dict[str, Any]:
    """One cluster. The lookup documents its ID, title, score, number of articles, creation date and the match.

    All other fields are read only when an answer holds them, and nothing is derived from titles or summaries."""
    if not isinstance(raw, dict):
        return {}
    entities = raw["entities"] if isinstance(raw.get("entities"), dict) else {}
    group = lambda *names: [v for n in names for v in _items(raw.get(n)) + _items(entities.get(n))]
    ident, short = _text(_first(raw, "cluster_id", "id"), 100), _text(raw.get("short_id"), 40)
    out = iq._present({
        "cluster_id": ident, "short_id": short, "title": _text(_first(raw, "title", "name"), 400), "summary": _text(raw.get("summary"), 700), "category": _text(raw.get("category"), 100),
        "threat_score": _number(raw.get("threat_score")), "urgency": _text(raw.get("urgency"), 40), "article_count": _whole(raw.get("article_count")), "source_count": _whole(raw.get("source_count")),
        "created_at": _moment(raw.get("created_at")), "published_at": _moment(_first(raw, "published_at", "published")), "first_seen": _moment(raw.get("first_seen")), "last_seen": _moment(raw.get("last_seen")), "updated_at": _moment(raw.get("updated_at")),
        "match": iq._present({"type": _text(raw.get("matched_entity_type"), 40), "value": _text(raw.get("matched_entity_value"), 300), "confidence": _text(raw.get("confidence"), 40), "context": _text(raw.get("match_context"), 200)}),
        "actors": _unique([_actor(v) for v in group("threat_actors", "actors")], "name", "taxonomy"), "malware": _names(group("malware", "malware_families")), "campaigns": _names(group("campaigns")), "tools": _names(group("tools")),
        "techniques": _unique([_technique(v) for v in group("mitre_techniques", "techniques", "mitre_attack")], "id"), "cves": sorted({c.upper() for c in _names(group("cves", "vulnerabilities")) if re.fullmatch(r"CVE-\d{4}-\d{4,7}", c, re.I)}),
        "tags": _names(raw.get("tags"))[:40], "relationships": _unique([_relationship(v) for v in _items(raw.get("relationships"))], "source", "type", "target"),
        "references": _unique([_reference(v) for v in group("references", "articles", "sources")], "url", "title")[:50], "url": iq._orkl_link(_first(raw, "url", "link"))})
    return out if ident or short or out.get("title") else {}


def _join(clusters: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The same cluster once, by its ID, short ID or address. Equal titles alone are no reason."""
    out: List[Dict[str, Any]] = []
    owner: Dict[str, Dict[str, Any]] = {}
    for cluster in clusters:
        ident, short = cluster.get("cluster_id", ""), cluster.get("short_id", "")
        keys = [k for k in (ident and f"id:{ident.lower()}", (short or "") and f"short:{short.lower()}", cluster.get("url") and f"url:{cluster['url']}") if k]
        kept = next((owner[k] for k in keys if k in owner and not (ident and owner[k].get("cluster_id") and owner[k]["cluster_id"].lower() != ident.lower())), None)
        if kept is None:
            kept = dict(cluster)
            out.append(kept)
        else:
            for name, value in cluster.items():
                if name not in kept:
                    kept[name] = value
                elif isinstance(value, list):
                    kept[name] = kept[name] + [v for v in value if v not in kept[name]]
        for key in keys:
            owner.setdefault(key, kept)
    return out


def _shape(raw: Dict[str, Any], headers: Dict[str, Any]) -> Dict[str, Any]:
    rows = next((raw[k] for k in ("clusters", "threats", "items", "results", "data") if isinstance(raw.get(k), list)), None)
    if rows is None:
        return iq._unexpected(LABEL)
    loaded = [c for c in map(normalize_cluster, rows[:100]) if c]
    if rows and not loaded:
        return iq._unexpected(LABEL)
    clusters, window = _join(loaded), _whole(raw.get("lookback_days"))
    dates = sorted(d for d in (c.get("published_at") or c.get("created_at") for c in clusters) if d)
    scores = [c["threat_score"] for c in clusters if "threat_score" in c]
    most = min(LIMIT, _PLAN_ROWS.get(window, LIMIT))
    total = _whole(_first(raw, "total", "total_count"))
    return {"entity_type": _text(raw.get("entity_type"), 40), "categories": _names(raw.get("categories")), "tier": _text(raw.get("tier"), 40), "clusters": clusters,
            "coverage": {"lookback_days": window, "older_matches": raw["older_matches"] if isinstance(raw.get("older_matches"), bool) else None, "row_limit": most, "capped": len(rows) >= most or bool(total and total > len(rows))},
            "summary": iq._present({"returned": len(rows), "unique": len(clusters), "duplicates": len(loaded) - len(clusters), "unread": len(rows) - len(loaded), "total": total, "highest_score": max(scores) if scores else None, "earliest": dates[0] if dates else "", "latest": dates[-1] if dates else ""}),
            "credits": iq._present({"cost": _whole(headers.get("x-request-cost")), "remaining": _whole(headers.get("x-ratelimit-remaining")), "limit": _whole(headers.get("x-ratelimit-limit")), "resets_at": _moment(headers.get("x-ratelimit-reset"))})}


# ---- Lookup ----
def _kind(value: str, given: str) -> Optional[str]:
    """The entity_type for ThreatCluster, or None when the value is not one address, domain or hash."""
    if given in ("", "hash") and re.fullmatch(r"[a-fA-F0-9]+", value) and len(value) in _HASHES:
        return _HASHES[len(value)]
    if given in ("", "ip"):
        try:
            return f"ipv{ipaddress.ip_address(value).version}"
        except ValueError:
            pass
    return "domain" if given in ("", "domain") and re.fullmatch(r"(?=.{4,253}$)([\w-]{1,63}\.)+[^\W\d_][\w-]{1,62}", value) else None


def lookup_ioc(value: str, api_key: str, indicator_type: str = "") -> Dict[str, Any]:
    """The clusters that mention one IP address, domain or file hash. One request."""
    value = (value or "").strip().rstrip(".").lower()
    kind = _kind(value, indicator_type or "")
    if not kind:
        return {"error": f"{LABEL} is searched for single IP addresses, domains, and MD5, SHA-1 or SHA-256 hashes. This value was not sent.", "error_code": "request", "lookup_status": "not_applicable", "note": f"{LABEL} is searched for single IP addresses, domains, and MD5, SHA-1 or SHA-256 hashes."}
    answer = _ask("/iocs/lookup", api_key, {"value": value, "entity_type": kind, "limit": LIMIT}, _shape, lambda _: _TTL)
    if answer.get("error"):
        return {"source": LABEL, "indicator": value, "entity_type": kind, **answer}
    out = {"source": LABEL, "indicator": value, "collected_at": answer.pop("_collected_at", ""), "cached": bool(answer.pop("_cached", False)), "source_url": "https://threatcluster.io", **answer}
    out["entity_type"] = kind
    if out["clusters"]:
        return out
    days, older = out["coverage"]["lookback_days"], out["coverage"]["older_matches"]
    if not days:
        note = "No matching clusters. ThreatCluster did not state how far back it looked. By its documentation it leaves this out on plans with the full history."
    else:
        note = f"No matching clusters within the available {days}-day lookup window. " + (
            "ThreatCluster states that older clusters mention this indicator. The plan of the key does not show them." if older else
            "ThreatCluster states that no older cluster mentions it either." if older is False else "Older observations can exist outside the window of the plan.")
    return {**out, "lookup_status": "no_records", "note": note, **({"outcome": "older"} if older else {})}
