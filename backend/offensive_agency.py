"""offensive.agency tracker: exposed offensive AI agents (data by ONYPHE).

Read-only client and feed-sync engine for https://www.offensive.agency/api/v1.
The service lists internet-exposed consoles of offensive AI agents (ARTEX,
CyberStrikeAI, HexStrike, PentAGI, Viper, Hermes Agent, ...). Free, keyless,
ETag-cached, one data day at a time.

Two jobs here:

1. A client for every documented endpoint family (meta, hosts, lookup,
   domains, agents, clusters, co-hosting C2, statistics, feed files, graph).
   Everything is GET except /lookup, which accepts indicator lists.

2. The feed adapter that turns the tracker into a MANTIS reputation source:
   the NDJSON host export is normalised into feed_indicators rows (IPs and
   domains, with agent, country, ASN, port, C2 co-hosting and first/last-seen
   metadata), and a small state file keeps the daily counters that Today's
   Intelligence reads without touching the network.

Strictly passive. A match means "an agent console answers here", never an
attribution: the tracker says so itself and MANTIS must not upgrade it.

Credit: data by ONYPHE (https://www.onyphe.io), published by offensive.agency.
"""
from __future__ import annotations

import json
import logging
import os
import re
import time
from typing import Any, Dict, Iterable, List, Tuple

import requests

import feed_intel as feeds

logger = logging.getLogger("mantis.offensive_agency")

BASE_URL = "https://www.offensive.agency/api/v1"
SOURCE_ID = "offensive_agency"
SOURCE_NAME = "offensive.agency — Exposed AI Agents"
SOURCE_URL = "https://www.offensive.agency/api"
SITE_URL = "https://www.offensive.agency"
ATTRIBUTION = ("Data by ONYPHE (https://www.onyphe.io), published by "
               "offensive.agency. Free to use, please credit both.")
CATEGORY = "exposed-ai-agent"
REFRESH_SECONDS = 6 * 3600
UA = feeds.UA
TIMEOUT = 45
MAX_LOOKUP = 10000
MAX_LOOKUP_NETWORKS = 200
LOOKUP_CHUNK = 500

STATE_PATH = os.path.join(feeds.DATA_DIR, "offensive_agency_state.json")

_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_NET_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)"
                        r"(?:\.(?!-)[a-z0-9-]{1,63}(?<!-))+$", re.I)


class OffensiveAgencyError(RuntimeError):
    """Transport or API error, with the endpoint that produced it."""


# ---------------------------------------------------------------------------
# Transport
# ---------------------------------------------------------------------------
def _session() -> requests.Session:
    session = requests.Session()
    session.headers.update({"User-Agent": UA, "Accept": "application/json"})
    return session


def _url(path: str) -> str:
    if path.startswith("http"):
        return path
    return f"{BASE_URL}/{path.lstrip('/')}"


def _request(path: str, params: Dict[str, Any] | None = None,
             method: str = "GET", json_body: Any = None,
             data: bytes | None = None, etag: str = "",
             timeout: int = TIMEOUT) -> Tuple[int, bytes, str]:
    """One API call. Returns (status, body, etag); 304 is passed to the caller."""
    tries = 2
    for attempt in range(1, tries + 1):
        try:
            headers = {"If-None-Match": etag} if etag else {}
            resp = requests.request(
                method, _url(path),
                params={k: v for k, v in (params or {}).items() if v not in (None, "")},
                headers={"User-Agent": UA, **headers},
                json=json_body, data=data, timeout=timeout,
            )
            break
        except requests.exceptions.RequestException as exc:
            if attempt == tries:
                raise OffensiveAgencyError(f"{path}: {type(exc).__name__}") from exc
            time.sleep(1.5)
    if resp.status_code in (200, 304):
        return resp.status_code, resp.content, resp.headers.get("ETag", "")
    detail = ""
    try:
        detail = (resp.json().get("error") or {}).get("message", "")
    except ValueError:
        detail = resp.text[:200]
    raise OffensiveAgencyError(f"{path}: HTTP {resp.status_code} {detail}".strip())


def _get_json(path: str, params: Dict[str, Any] | None = None,
              etag: str = "") -> Tuple[Dict[str, Any], str]:
    status, body, new_etag = _request(path, params, etag=etag)
    if status == 304:
        return {}, new_etag
    try:
        return json.loads(body.decode("utf-8", "replace")), new_etag
    except ValueError as exc:
        raise OffensiveAgencyError(f"{path}: invalid JSON") from exc


def absolute_url(path: str) -> str:
    """Turn a site-relative link from the API into an absolute URL."""
    value = str(path or "").strip()
    if not value:
        return ""
    return value if value.startswith("http") else f"{SITE_URL}{value}"


def match_url(match: Dict[str, Any]) -> str:
    """Public page for a /lookup match, or "" when the site has none.

    offensive.agency publishes /host/<ip> and /agent/<slug> only, so a
    domain or network match links to the host it resolved to when there is
    one, and is left unlinked otherwise.
    """
    hosts = [row for row in (match.get("hosts") or []) if isinstance(row, dict)]
    if hosts:
        url = absolute_url((hosts[0].get("links") or {}).get("html"))
        if url:
            return url
        ip = str(hosts[0].get("ip") or "")
        if _IP_RE.match(ip):
            return f"{SITE_URL}/host/{ip}"
    name = str(match.get("indicator") or "")
    if _IP_RE.match(name):
        return f"{SITE_URL}/host/{name}"
    return ""


def _set_stage(stage: str) -> None:
    try:
        feeds._set_sync_stage(stage)
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Client — meta
# ---------------------------------------------------------------------------
def status() -> Dict[str, Any]:
    """GET /status — health and freshness of the data."""
    return _get_json("/status")[0].get("data") or {}


def api_index() -> Dict[str, Any]:
    """GET / — version, data day and the endpoint list."""
    return _get_json("/")[0]


def openapi() -> Dict[str, Any]:
    """GET /openapi.json — OpenAPI 3.1 description."""
    return get_json_any("/openapi.json")


def get_json_any(path: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
    return _get_json(path, params)[0]


# ---------------------------------------------------------------------------
# Client — hosts, domains, agents, clusters, co-hosting
# ---------------------------------------------------------------------------
def hosts(**params: Any) -> Dict[str, Any]:
    """GET /hosts — filtered, sorted and paginated hosts.

    Filters include agent, level, country, asn, org, kind, cluster, c2,
    c2_name, multi, has_domain, port, cidr, source, q, new, first_seen_from/to,
    last_seen_from/to, sort, order, limit, offset, fields, scope.
    """
    return _get_json("/hosts", params)[0]


def host(ip: str) -> Dict[str, Any]:
    """GET /hosts/{ip} — one host with services, domains and seen days."""
    return _get_json(f"/hosts/{ip}")[0].get("data") or {}


def domains(**params: Any) -> Dict[str, Any]:
    """GET /domains — domain names that serve an agent."""
    return _get_json("/domains", params)[0]


def domain(name: str) -> Dict[str, Any]:
    """GET /domains/{name} — one domain and the hosts behind it."""
    return _get_json(f"/domains/{name}")[0].get("data") or {}


def agents(tracked: bool | None = None) -> Dict[str, Any]:
    """GET /agents — tracked agents with counters, then reviewed-only ones."""
    params = {} if tracked is None else {"tracked": 1 if tracked else 0}
    return _get_json("/agents", params)[0]


def agent(slug: str) -> Dict[str, Any]:
    """GET /agents/{slug} — description, log traces, counters, fingerprints."""
    return _get_json(f"/agents/{slug}")[0].get("data") or {}


def clusters() -> Dict[str, Any]:
    """GET /clusters — hosts sharing a deployment detail."""
    return _get_json("/clusters")[0]


def cluster(slug: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    """GET /clusters/{slug} — one cluster and its hosts."""
    return _get_json(f"/clusters/{slug}", {"limit": limit, "offset": offset})[0]


def c2() -> Dict[str, Any]:
    """GET /c2 — C2 frameworks seen on the same IP as an agent."""
    return _get_json("/c2")[0]


# ---------------------------------------------------------------------------
# Client — statistics
# ---------------------------------------------------------------------------
def facets(by: str = "agent,country", top: int = 20, **params: Any) -> Dict[str, Any]:
    """GET /facets — counts per value of one or several fields."""
    return _get_json("/facets", {"by": by, "top": top, **params})[0]


def stats() -> Dict[str, Any]:
    """GET /stats — global counters and top lists of the active window."""
    return _get_json("/stats")[0].get("data") or {}


def timeline(agent: Iterable[str] | str = "") -> Dict[str, Any]:
    """GET /timeline — hosts seen per day and per agent."""
    agents_param = agent if isinstance(agent, str) else ",".join(agent)
    return _get_json("/timeline", {"agent": agents_param})[0].get("data") or {}


def day(day: str, agent: Iterable[str] | str = "") -> Dict[str, Any]:
    """GET /days/{day} — the IPs seen on one day, per agent."""
    agents_param = agent if isinstance(agent, str) else ",".join(agent)
    return _get_json(f"/days/{day}", {"agent": agents_param})[0].get("data") or {}


def country_map(**params: Any) -> Dict[str, Any]:
    """GET /map — hosting countries day by day."""
    return _get_json("/map", params)[0].get("data") or {}


def changes(since: str, **params: Any) -> Dict[str, Any]:
    """GET /changes — hosts that appeared and hosts that left the active window."""
    doc = _get_json("/changes", {"since": since, **params})[0]
    return {"data": doc.get("data") or {}, "meta": doc.get("meta") or {}}


# ---------------------------------------------------------------------------
# Client — lookup (the only POST)
# ---------------------------------------------------------------------------
def lookup(indicators: Iterable[str]) -> Dict[str, Any]:
    """POST /lookup — match IPs, networks and domains against the whole history.

    The API takes up to 10,000 indicators per call (200 networks at most).
    Long lists are chunked; matches are concatenated and counted by type.
    """
    values = [str(v).strip() for v in indicators if str(v).strip()]
    if not values:
        return {"matches": [], "invalid": [], "checked": 0}
    if len(values) > MAX_LOOKUP:
        raise OffensiveAgencyError(f"lookup accepts at most {MAX_LOOKUP} indicators")
    networks = [v for v in values if _NET_RE.match(v)]
    if len(networks) > MAX_LOOKUP_NETWORKS:
        raise OffensiveAgencyError(
            f"lookup accepts at most {MAX_LOOKUP_NETWORKS} networks per call")
    matches: List[Dict[str, Any]] = []
    invalid: List[str] = []
    for start in range(0, len(values), LOOKUP_CHUNK):
        chunk = values[start:start + LOOKUP_CHUNK]
        status, payload, _ = _request("/lookup", method="POST",
                                      json_body={"indicators": chunk},
                                      timeout=TIMEOUT)
        if status != 200:
            continue
        try:
            doc = json.loads(payload.decode("utf-8", "replace"))
        except ValueError:
            continue
        data = doc.get("data") or {}
        matches.extend(data.get("matches") or [])
        invalid.extend(data.get("invalid") or [])
    return {"matches": matches, "invalid": invalid, "checked": len(values)}


# ---------------------------------------------------------------------------
# Client — graph
# ---------------------------------------------------------------------------
GRAPH_ENTITY_TYPES = ("agent", "ip", "domain", "asn", "hoster", "cert", "port",
                      "service", "cluster")
GRAPH_RELATION_TYPES = ("OBSERVED_ON_IP", "SERVED_ON_IP", "IN_ASN", "OPERATED_BY",
                        "PRESENTS_CERT", "EXPOSES_PORT", "COHOSTS_C2", "IN_CLUSTER",
                        "VARIANT_OF")


def graph(**params: Any) -> Dict[str, Any]:
    """GET /graph — sub-graph around one entity (center=type:value)."""
    return _get_json("/graph", params)[0]


def graph_types() -> Dict[str, Any]:
    """GET /graph/types — entity and relation taxonomy."""
    return _get_json("/graph/types")[0]


def graph_search(q: str, types: str = "", limit: int = 100) -> Dict[str, Any]:
    """GET /graph/search — find an entity by part of its name, address or id."""
    return _get_json("/graph/search", {"q": q, "types": types, "limit": limit})[0]


def graph_entity(entity_id: str) -> Dict[str, Any]:
    """GET /graph/entities/{id} — one entity with its relation counts."""
    return _get_json(f"/graph/entities/{entity_id}")[0]


def graph_relations(entity_id: str, **params: Any) -> Dict[str, Any]:
    """GET /graph/entities/{id}/relations — relations, most recent first."""
    return _get_json(f"/graph/entities/{entity_id}/relations", params)[0]


def graph_history(entity_id: str, **params: Any) -> Dict[str, Any]:
    """GET /graph/entities/{id}/history — when relations appeared or stopped."""
    return _get_json(f"/graph/entities/{entity_id}/history", params)[0]


def graph_neighbors(entity_id: str, **params: Any) -> Dict[str, Any]:
    """GET /graph/entities/{id}/neighbors — one batch of related entities."""
    return _get_json(f"/graph/entities/{entity_id}/neighbors", params)[0]


def graph_paths(start: str, end: str, **params: Any) -> Dict[str, Any]:
    """GET /graph/paths — observed paths between two entities, shortest first."""
    return _get_json("/graph/paths", {"start": start, "end": end, **params})[0]


def graph_diff(center: str, at_a: str = "", at_b: str = "", **params: Any) -> Dict[str, Any]:
    """GET /graph/diff — the same sub-graph at two dates."""
    return _get_json("/graph/diff",
                     {"center": center, "at_a": at_a, "at_b": at_b, **params})[0]


def graph_clusters(rule: str = "", limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    """GET /graph/clusters — grouped entities with the rule behind each."""
    return _get_json("/graph/clusters",
                     {"rule": rule, "limit": limit, "offset": offset})[0]


def graph_export(**params: Any) -> bytes:
    """GET /graph/export — JSON, CSV or GraphML export of the sub-graph."""
    return _request("/graph/export", params)[1]


def graph_relationship(relation_id: str) -> Dict[str, Any]:
    """GET /graph/relationships/{id} — one relation with its observations."""
    return _get_json(f"/graph/relationships/{relation_id}")[0]


# ---------------------------------------------------------------------------
# Client — ready-to-use feed files
# ---------------------------------------------------------------------------
FEED_FILES = {
    "ips": "feeds/ips.txt",
    "domains": "feeds/domains.txt",
    "csv": "feeds/hosts.csv",
    "ndjson": "feeds/hosts.ndjson",
    "stix": "feeds/stix.json",
    "misp": "feeds/misp.json",
    "suricata": "feeds/suricata.rules",
    "atom": "feeds/new.atom",
}


def feed_file(kind: str, **params: Any) -> Tuple[bytes, str]:
    """Fetch one ready-made feed file. Returns (body, etag)."""
    path = FEED_FILES.get(kind)
    if not path:
        raise OffensiveAgencyError(f"unknown feed file: {kind}")
    status, body, etag = _request(f"/{path}", params)
    return body, etag


# ---------------------------------------------------------------------------
# State file (what Today's Intelligence reads)
# ---------------------------------------------------------------------------
def read_state() -> Dict[str, Any]:
    try:
        with open(STATE_PATH, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(state: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    tmp = f"{STATE_PATH}.tmp"
    with open(tmp, "w", encoding="utf-8") as handle:
        json.dump(state, handle, ensure_ascii=False, indent=1, sort_keys=True)
    os.replace(tmp, STATE_PATH)


def _top(counter: Dict[str, int], limit: int = 8) -> List[Dict[str, Any]]:
    return [{"value": key, "count": value}
            for key, value in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
            if key]


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------
def _agent_names() -> Dict[str, str]:
    """slug -> display name, from /agents. Best effort: names are cosmetic."""
    try:
        doc = agents()
    except OffensiveAgencyError:
        return {}
    names = {}
    for row in doc.get("data") or []:
        slug = str(row.get("slug") or "").strip()
        if slug:
            names[slug] = str(row.get("name") or slug)
    return names


def _host_indicators(records: List[Dict[str, Any]], names: Dict[str, str],
                     include_cdn: bool = False) -> Tuple[List[tuple], Dict[str, Any]]:
    """Turn NDJSON host records into feed_indicators tuples plus counters."""
    indicators: List[tuple] = []
    agent_counts: Dict[str, int] = {}
    country_counts: Dict[str, int] = {}
    c2_counts: Dict[str, int] = {}
    cluster_counts: Dict[str, int] = {}
    confirmed = probable = skipped_cdn = 0

    for record in records:
        ip = str(record.get("ip") or "").strip()
        if not _IP_RE.match(ip):
            continue
        network = record.get("network") or {}
        kind = str(network.get("kind") or "").strip().lower()
        if kind == "cdn" and not include_cdn:
            skipped_cdn += 1
            continue
        agent_rows = [row for row in (record.get("agents") or []) if row.get("slug")]
        levels = {str(row.get("level") or "").lower() for row in agent_rows}
        has_confirmed = "confirmed" in levels
        confirmed += 1 if has_confirmed else 0
        probable += 0 if has_confirmed else 1
        agents_map = {str(row["slug"]): str(row.get("level") or "") for row in agent_rows}
        for slug in agents_map:
            agent_counts[slug] = agent_counts.get(slug, 0) + 1
        country = str(network.get("country") or "").strip().upper()
        if country:
            country_counts[country] = country_counts.get(country, 0) + 1
        cohosting = record.get("cohosting") or {}
        c2_names = [str(name) for name in (cohosting.get("c2") or []) if name]
        for name in c2_names:
            c2_counts[name] = c2_counts.get(name, 0) + 1
        cluster_slugs = []
        for entry in record.get("clusters") or []:
            slug = str(entry.get("slug") if isinstance(entry, dict) else entry or "").strip()
            if slug:
                cluster_slugs.append(slug)
                cluster_counts[slug] = cluster_counts.get(slug, 0) + 1
        ports = sorted({int(port) for row in agent_rows
                        for port in (row.get("ports") or [])
                        if isinstance(port, int)})
        first_seen = str(record.get("first_seen") or "")
        last_seen = str(record.get("last_seen") or "")
        agent_names = [names.get(slug, slug) for slug in agents_map]
        metadata = {
            "agents": agents_map,
            "agent_names": agent_names,
            "level": "confirmed" if has_confirmed else "probable",
            "country": country,
            "asn": str(network.get("asn") or ""),
            "org": str(network.get("org") or ""),
            "kind": kind,
            "ports": ports,
            "c2": c2_names,
            "clusters": cluster_slugs,
            "active": bool(record.get("active")),
            "first_seen": first_seen,
            "last_seen": last_seen,
            "sources": [str(s) for s in (record.get("sources") or [])],
            "link": f"{SITE_URL}{((record.get('links') or {}).get('html') or '')}",
            "attribution": ATTRIBUTION,
        }
        confidence = "high" if has_confirmed else "medium"
        indicators.append(("ip", ip, ip, CATEGORY, confidence, first_seen, last_seen, metadata))
        for domain in record.get("domains") or []:
            name = str(domain).strip().lower().rstrip(".")
            if _DOMAIN_RE.match(name):
                domain_meta = dict(metadata, ip=ip)
                indicators.append(("domain", name, name, CATEGORY, confidence,
                                   first_seen, last_seen, domain_meta))
    counters = {
        "confirmed": confirmed,
        "probable": probable,
        "skipped_cdn": skipped_cdn,
        "c2_hosts": sum(1 for record in records
                        if (record.get("cohosting") or {}).get("c2")),
    }
    return indicators, {
        "counters": counters,
        "agents": _top(agent_counts, 12),
        "agent_counts": agent_counts,
        "countries": _top(country_counts, 12),
        "c2": _top(c2_counts, 12),
        "clusters": _top(cluster_counts, 8),
    }


def _domain_indicators(rows: List[Dict[str, Any]], names: Dict[str, str]) -> List[tuple]:
    """Turn /domains rows into feed_indicators tuples."""
    indicators: List[tuple] = []
    for row in rows:
        name = str(row.get("name") or "").strip().lower().rstrip(".")
        if not _DOMAIN_RE.match(name):
            continue
        agents_map = {str(k): str(v) for k, v in (row.get("agents") or {}).items()}
        has_confirmed = "confirmed" in {v.lower() for v in agents_map.values()}
        metadata = {
            "agents": agents_map,
            "agent_names": [names.get(slug, slug) for slug in agents_map],
            "level": "confirmed" if has_confirmed else "probable",
            "ips": [str(ip) for ip in (row.get("ips") or [])],
            "behind_cdn": bool(row.get("behind_cdn")),
            "active": bool(row.get("active")),
            "first_seen": str(row.get("first_seen") or ""),
            "last_seen": str(row.get("last_seen") or ""),
            "link": f"{SITE_URL}/domain/{name}",
            "attribution": ATTRIBUTION,
        }
        indicators.append(("domain", name, name, CATEGORY,
                           "high" if has_confirmed else "medium",
                           str(row.get("first_seen") or ""),
                           str(row.get("last_seen") or ""), metadata))
    return indicators


def _all_domains(limit: int = 10000) -> List[Dict[str, Any]]:
    """Page through /domains for the whole history."""
    rows: List[Dict[str, Any]] = []
    offset = 0
    while True:
        doc = domains(scope="all", limit=limit, offset=offset)
        page = [row for row in (doc.get("data") or []) if isinstance(row, dict)]
        rows.extend(page)
        total = int((doc.get("meta") or {}).get("total") or 0)
        offset += limit
        if not page or len(page) < limit or offset >= total:
            return rows


def _change_entries(rows: List[Dict[str, Any]], names: Dict[str, str],
                    limit: int = 8) -> List[Dict[str, Any]]:
    entries = []
    for row in rows[:limit]:
        ip = str(row.get("ip") or "")
        agent_map = row.get("agents") or {}
        slugs = list(agent_map) if isinstance(agent_map, dict) else list(agent_map or [])
        entries.append({
            "ip": ip,
            "country": str(row.get("country") or ""),
            "asn": str(row.get("asn") or ""),
            "kind": str(row.get("kind") or ""),
            "first_seen": str(row.get("first_seen") or ""),
            "last_seen": str(row.get("last_seen") or ""),
            "agents": [names.get(slug, slug) for slug in slugs],
            "url": f"{SITE_URL}/host/{ip}",
        })
    return entries


# ---------------------------------------------------------------------------
# Sync
# ---------------------------------------------------------------------------
def refresh(force: bool = False, include_cdn: bool = False) -> Dict[str, Any]:
    """Sync the tracker into the reputation-feed store.

    Decision order, cheapest first:
      1. /status says the data day has not moved  -> nothing to do;
      2. /changes since that day reports no new host -> nothing to do;
      3. the NDJSON export answers 304 for our ETag -> nothing to do;
      4. otherwise the export is parsed and atomically replaces the dataset.

    ``force`` skips the refresh interval only: the tracker publishes once a
    day, so a manual refresh on an unchanged data day still costs one /status
    call and no download.
    """
    if not force and not feeds._due(SOURCE_ID, REFRESH_SECONDS):
        return {"ok": True, "reason": "fresh"}

    try:
        meta = status()
    except OffensiveAgencyError as exc:
        feeds._mark_failed(SOURCE_ID, SOURCE_NAME, str(exc))
        return {"ok": False, "reason": str(exc)}

    ref_day = str(meta.get("ref_day") or "")
    state = read_state()
    previous_day = str(state.get("ref_day") or "")
    if ref_day and previous_day == ref_day:
        state.update(last_checked=feeds.now_iso(),
                     last_collection=str(meta.get("last_collection") or ""))
        _write_state(state)
        return {"ok": True, "reason": "no new data day", "ref_day": ref_day}

    names = _agent_names()
    change_summary = {k: state.get(k) for k in ("changes",) if state.get(k)}
    if previous_day and ref_day and previous_day < ref_day:
        try:
            delta = changes(previous_day)
            delta_meta = delta.get("meta") or {}
            change_summary = {
                "since": previous_day,
                "to": ref_day,
                "new": int(delta_meta.get("new") or 0),
                "gone": int(delta_meta.get("gone") or 0),
                "new_hosts": _change_entries((delta.get("data") or {}).get("new") or [], names),
                "gone_hosts": _change_entries((delta.get("data") or {}).get("gone") or [], names),
            }
            if not change_summary["new"] and not change_summary["gone"]:
                state.update(ref_day=ref_day, last_checked=feeds.now_iso(),
                             changes=change_summary)
                _write_state(state)
                return {"ok": True, "reason": "no change since last day",
                        "ref_day": ref_day}
        except OffensiveAgencyError as exc:
            logger.warning("offensive.agency /changes failed: %s", exc)

    _set_stage("downloading")
    params = {"scope": "all"}
    try:
        code, body, etag = _request("/feeds/hosts.ndjson", params,
                                    etag=str(state.get("hosts_etag") or ""))
    except OffensiveAgencyError as exc:
        feeds._mark_failed(SOURCE_ID, SOURCE_NAME, str(exc))
        return {"ok": False, "reason": str(exc)}
    if code == 304:
        state.update(ref_day=ref_day, last_checked=feeds.now_iso())
        _write_state(state)
        return {"ok": True, "reason": "not modified", "ref_day": ref_day}

    _set_stage("processing")
    records: List[Dict[str, Any]] = []
    for line in body.decode("utf-8", "replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if isinstance(record, dict):
            records.append(record)
    if not records:
        reason = "host export contained no records"
        feeds._mark_failed(SOURCE_ID, SOURCE_NAME, reason)
        return {"ok": False, "reason": reason}

    indicators, summary = _host_indicators(records, names, include_cdn=include_cdn)
    _set_stage("processing")
    try:
        domain_rows = _all_domains()
    except OffensiveAgencyError as exc:
        logger.warning("offensive.agency /domains failed: %s", exc)
        domain_rows = []
    domain_indicators = _domain_indicators(domain_rows, names)
    indicators = indicators + domain_indicators
    if not indicators:
        reason = "host export contained no usable indicators"
        feeds._mark_failed(SOURCE_ID, SOURCE_NAME, reason)
        return {"ok": False, "reason": reason}

    result = feeds._replace_dataset(SOURCE_ID, SOURCE_NAME, SOURCE_URL,
                                    indicators, [])
    if not result.get("ok"):
        return result

    agents_doc: Dict[str, Any] = {}
    try:
        agents_doc = agents()
    except OffensiveAgencyError:
        pass
    new_state = {
        "ref_day": ref_day,
        "last_collection": str(meta.get("last_collection") or ""),
        "last_synced": feeds.now_iso(),
        "last_checked": feeds.now_iso(),
        "hosts_etag": etag,
        "attribution": ATTRIBUTION,
        "source_url": SOURCE_URL,
        "site_url": SITE_URL,
        "hosts_total": int(meta.get("hosts_total") or 0),
        "hosts_active": int(meta.get("hosts_active") or 0),
        "domains_active": int(meta.get("domains_active") or 0),
        "agents_tracked": int(meta.get("agents") or 0),
        "days_of_history": int(meta.get("days_of_history") or 0),
        "first_day": str(meta.get("first_day") or ""),
        "incident": summary["counters"],
        "confirmed": summary["counters"]["confirmed"],
        "probable": summary["counters"]["probable"],
        "skipped_cdn": summary["counters"]["skipped_cdn"],
        "c2_hosts": summary["counters"]["c2_hosts"],
        "top_agents": summary["agents"],
        "top_countries": summary["countries"],
        "top_c2": summary["c2"],
        "top_clusters": summary["clusters"],
        "agent_names": names,
        "agent_counters": [
            {
                "slug": row.get("slug"),
                "name": row.get("name") or names.get(str(row.get("slug") or ""), ""),
                "active": int(row.get("hosts_active") or 0),
                "confirmed": int(row.get("hosts_confirmed") or 0),
                "new": int(row.get("hosts_new") or 0),
                "total": int(row.get("hosts_total") or 0),
            }
            for row in (agents_doc.get("data") or [])
        ],
        "changes": change_summary,
        "records": int(result.get("records") or 0),
        "domain_records": len(domain_indicators),
    }
    _write_state(new_state)
    return {"ok": True, "records": new_state["records"],
            "ref_day": ref_day, "confirmed": new_state["confirmed"],
            "probable": new_state["probable"], "skipped_cdn": new_state["skipped_cdn"]}


# ---------------------------------------------------------------------------
# Read helpers for the UI
# ---------------------------------------------------------------------------
def overview() -> Dict[str, Any]:
    """Local snapshot for Today's Intelligence. Never touches the network."""
    state = read_state()
    if not state:
        return {"configured": False, "source": SOURCE_NAME, "source_url": SOURCE_URL}
    return {
        "configured": True,
        "source": SOURCE_NAME,
        "source_url": SOURCE_URL,
        "site_url": SITE_URL,
        "attribution": state.get("attribution") or ATTRIBUTION,
        "ref_day": state.get("ref_day") or "",
        "last_synced": state.get("last_synced") or "",
        "hosts_total": state.get("hosts_total") or 0,
        "hosts_active": state.get("hosts_active") or 0,
        "domains_active": state.get("domains_active") or 0,
        "agents_tracked": state.get("agents_tracked") or 0,
        "days_of_history": state.get("days_of_history") or 0,
        "first_day": state.get("first_day") or "",
        "confirmed": state.get("confirmed") or 0,
        "probable": state.get("probable") or 0,
        "skipped_cdn": state.get("skipped_cdn") or 0,
        "c2_hosts": state.get("c2_hosts") or 0,
        "records": state.get("records") or 0,
        "top_agents": state.get("top_agents") or [],
        "top_countries": state.get("top_countries") or [],
        "top_c2": state.get("top_c2") or [],
        "top_clusters": state.get("top_clusters") or [],
        "agent_names": state.get("agent_names") or {},
        "agent_counters": state.get("agent_counters") or [],
        "changes": state.get("changes") or {},
    }


def intel_items(limit: int = 6) -> List[Dict[str, Any]]:
    """Today's Intelligence lane rows, built from the local snapshot."""
    state = read_state()
    if not state:
        return []
    names = state.get("agent_names") or {}
    items: List[Dict[str, Any]] = []
    change = state.get("changes") or {}
    for row in (change.get("new_hosts") or [])[:limit]:
        agents = row.get("agents") or []
        label = ", ".join(agents) if agents else "an offensive agent"
        items.append({
            "title": f"New exposed agent host {row.get('ip')} — {label}",
            "source": "offensive.agency",
            "category": "exposed-agent",
            "summary": (f"{row.get('country') or '??'} · {row.get('asn') or 'AS?'} · "
                        f"first seen {row.get('first_seen') or (change.get('to') or '')}"),
            "country": row.get("country") or "",
            "first_seen": row.get("first_seen") or change.get("to") or "",
            "published": row.get("first_seen") or change.get("to") or "",
            "url": row.get("url") or f"{SITE_URL}/host/{row.get('ip')}",
            "confidence": "confirmed",
        })
    if not items:
        for entry in (state.get("top_agents") or [])[:limit]:
            slug = str(entry.get("value") or "")
            items.append({
                "title": f"{names.get(slug, slug)} console exposed on {int(entry.get('count') or 0)} hosts",
                "source": "offensive.agency",
                "category": "exposed-agent",
                "summary": f"Tracker data day {state.get('ref_day') or ''}",
                "first_seen": state.get("ref_day") or "",
                "published": state.get("ref_day") or "",
                "url": f"{SITE_URL}/agent/{slug}",
                "confidence": "confirmed",
            })
    if items and int(change.get("gone") or 0):
        items.append({
            "title": f"{int(change['gone'])} exposed agent hosts left the active window",
            "source": "offensive.agency",
            "category": "exposed-agent",
            "summary": f"Compared with {change.get('since')} · data day {state.get('ref_day') or ''}",
            "first_seen": change.get("to") or "",
            "published": change.get("to") or "",
            "url": f"{SITE_URL}/api",
            "confidence": "info",
        })
    return items


def lane(limit: int = 6) -> Dict[str, Any]:
    """Source-lane shape used by todays_intelligence.build_dashboard."""
    state = read_state()
    items = intel_items(limit)
    if not state:
        return {
            "configured": True,
            "items": [],
            "note": "Not synced yet — enable offensive.agency in Data Feeds.",
        }
    return {
        "configured": True,
        "items": items,
        "total": len(items),
        "hosts_active": int(state.get("hosts_active") or 0),
        "hosts_total": int(state.get("hosts_total") or 0),
        "confirmed": int(state.get("confirmed") or 0),
        "probable": int(state.get("probable") or 0),
        "c2_hosts": int(state.get("c2_hosts") or 0),
        "agents_tracked": int(state.get("agents_tracked") or 0),
        "ref_day": state.get("ref_day") or "",
        "attribution": state.get("attribution") or ATTRIBUTION,
        "note": (f"{state.get('hosts_active') or 0} active hosts · "
                 f"data day {state.get('ref_day') or ''} · data by ONYPHE"),
    }
