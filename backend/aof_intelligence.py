"""AOF Intelligence: frameworks, infrastructure, indicators, artifacts, detections and research.

Every page reads the datasets that offensive_ai_intel has saved. The only request
made here is for the full text of a rule, when an analyst opens it. It goes to the
documented rule files of the provider, never to an address found in a record.
"""
from __future__ import annotations

import collections
import csv
import io
import ipaddress
import json
import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

import requests

import offensive_ai_intel as oai
import persistent_snapshot
from ransomware_intel import _sorted as sort_rows
from ransomware_intel import country_of

logger = logging.getLogger("mantis.aof_intelligence")
RULE_FILES = oai.PROJECT_URL + "downloads/detection-library/{}.json"
MAX_CHECK = 1000
_strings, _https = oai._strings, oai._https
_chunks: "collections.OrderedDict[int, dict]" = collections.OrderedDict()
_chunk_lock = threading.Lock()
_prepared: dict[str, Any] = {}
_prepare_lock = threading.Lock()


# ---- Prepared records ----
def _prepare() -> dict:
    """The records of all pages with their links to each other. Built again only when the datasets change."""
    view = oai.current_view()
    with _prepare_lock:
        if _prepared.get("view") is not view:
            _prepared.update(view=view, pages=_link(view))
        return _prepared["pages"]


def _link(view: dict) -> dict:
    names, data, articles = view["names"], view["data"], view["articles"]
    label = lambda keys: [{"key": k, "name": names.names[k]} for k in keys]
    by_tool = {str(t.get("id")): key for key, t in names.catalog.items()}
    actors = {str(a.get("id")): a for a in data["actors"] or [] if isinstance(a, dict)}

    research = []
    for a in articles.values():
        keys = list(dict.fromkeys([by_tool[t] for t in _strings(a.get("tools")) if t in by_tool] + names.keys(a.get("topics")) + names.keys(a.get("ai_tools"))))
        research.append({
            "id": str(a.get("id")), "title": a.get("title") or "Untitled", "publisher": a.get("publisher") or "", "date": str(a.get("date") or ""), "url": _https(a.get("url")),
            "description": a.get("description") or "", "thumbnail": _https(a.get("thumbnail")), "category": a.get("category") or "", "evidence_type": a.get("evidence_type") or "",
            "frameworks": label(keys), "framework_keys": keys, "topics": _strings(a.get("topics")), "ai_tools": _strings(a.get("ai_tools")), "sectors": _strings(a.get("sectors")), "industries": _strings(a.get("industries")),
            "countries": [{"country_code": c, "name": country_of(c)[1] or c} for c in _strings(a.get("affected_countries"))],
            "actor_ids": [x for x in _strings(a.get("actors")) if x in actors], "actor_names": _strings(a.get("threat_actors")), "private": a.get("source_access") == "private",
        })
    by_article = {a["id"]: a for a in research}

    observed = {value: r for r in view["rows"] if (value := oai.normalize(r.get("indicator"), "ip")[1])}
    indicators = []
    for r in data["indicators"] or []:
        report, network = by_article.get(str(r.get("article") or ""), {}), r.get("network") if isinstance(r.get("network"), dict) else {}
        value = str(r.get("indicator") or "").replace("[.]", ".")
        kind, normalized = oai.normalize(value, r.get("type"))
        indicators.append({
            "id": str(r.get("id")), "indicator": value, "type": r.get("type") or "unknown", "campaign": r.get("campaign") or "", "notes": r.get("notes") or "", "date_added": str(r.get("date_added") or ""),
            "first_seen": str(r.get("first_seen") or ""), "reference": _https(r.get("reference")), "article": report.get("id", ""), "article_title": report.get("title", ""), "publisher": report.get("publisher", ""),
            "supporting": [x for x in _strings(r.get("supporting_articles")) if x in by_article], "frameworks": report.get("frameworks", []), "framework_keys": report.get("framework_keys", []),
            "asn": network.get("asn"), "network": network.get("name") or "", "network_basis": network.get("basis") or "", "network_checked": str(network.get("checked_at") or ""), "observed": kind == "ip" and normalized in observed,
        })

    artifacts = []
    for n, a in enumerate((data["artifacts"] or {}).get("artifacts") or []):
        if isinstance(a, dict):
            keys = names.keys(a.get("frameworks"))
            artifacts.append({"id": n, "type": str(a.get("type") or "unknown"), "value": str(a.get("value") or ""), "labels": _strings(a.get("frameworks")), "frameworks": label(keys), "framework_keys": keys,
                              "origins": _strings(a.get("sources")), "references": a.get("references") if isinstance(a.get("references"), int) else None})

    library = data["detections"] or {}
    repositories = {str(r.get("id")): r for r in library.get("repositories") or [] if isinstance(r, dict)}
    rules = []
    for r in library.get("rules") or []:
        key = names.key(r.get("family"))
        rules.append({"id": str(r.get("id")), "title": r.get("title") or "Untitled", "platform": r.get("platform") or "", "format": r.get("format") or "Unknown", "category": r.get("category") or "", "state": r.get("artifact") or "",
                      "family": names.names[key] if key else r.get("family") or "", "framework": key, "preview": r.get("preview") or "", "chunk": r.get("chunk"), "original_id": r.get("originalId") or "",
                      "repositories": [{"id": x, "name": repositories[x].get("name") or x} for x in _strings(r.get("repositories")) if x in repositories]})

    count = lambda rows: collections.Counter(k for r in rows for k in r["framework_keys"])
    addresses, places, reporters = collections.Counter(), collections.defaultdict(set), collections.defaultdict(set)
    for r in view["rows"]:
        for key in names.keys(r.get("frameworks")):
            addresses[key] += 1
            places[key].add(r.get("country"))
            reporters[key].update(_strings(r.get("sources")))
    traces, reports, incidents, detections = count(artifacts), count(research), count(indicators), collections.Counter(r["framework"] for r in rules if r["framework"])
    have = {name: bool(data[name]) for name in data}
    number = lambda counter, key, name: counter[key] if have[name] else None
    frameworks = []
    for key, name in names.names.items():
        tool = names.catalog.get(key) or {}
        access = tool.get("access") or ""
        frameworks.append({
            "key": key, "name": name, "documented": bool(tool), "category": tool.get("category") or "", "access": "" if access == "-" else access, "usage": tool.get("usage") or "", "description": tool.get("description") or "",
            "url": _https(tool.get("url")), "references": [u for u in map(_https, _strings(tool.get("references"))) if u], "first_documented": str(tool.get("first_documented") or ""),
            "aliases": sorted({*names.spellings.get(key, []), *(p for p in re.split(r" \(|\)$", name) if p and names.alias.get(oai.framework_key(p)) == key)}),
            "ips": number(addresses, key, "infrastructure"), "countries": len(places[key] - {None, ""}) if have["infrastructure"] else None, "sources": len(reporters[key]),
            "artifacts": number(traces, key, "artifacts"), "rules": number(detections, key, "detections"), "reports": number(reports, key, "research"), "incidents": number(incidents, key, "indicators"),
        })
    for a in artifacts:
        a["rule_family"] = next((names.names[k] for k in a["framework_keys"] if detections[k]), "")
    return {"frameworks": frameworks, "research": research, "articles": by_article, "actors": actors, "indicators": indicators, "observed": observed, "artifacts": artifacts, "rules": rules,
            "rule_index": {r["id"]: r for r in rules}, "repositories": repositories, "have": have, "view": view, "names": names}


# ---- Lists ----
def _text(params: dict, name: str) -> str:
    return str(params.get(name) or "").strip().lower()


def _facet(values: Any, labels: dict | None = None) -> list[dict]:
    """Choices of a filter with the number of records, most frequent first."""
    return [{"value": str(v), "label": (labels or {}).get(v, str(v)), "count": n} for v, n in collections.Counter(v for v in values if v not in ("", None)).most_common()]


def _matches(row: dict, query: str, fields: Callable[[dict], list]) -> bool:
    if not query:
        return True
    text = " ".join(str(v) for v in fields(row) if v).lower()
    return all(word in text for word in query.split())


def _listing(rows: list[dict], params: dict, sorts: dict, default: str, **more: Any) -> dict:
    rows = sort_rows(rows, params.get("sort") or "", sorts, default)
    size = max(1, min(int(params.get("page_size") or 25), 200))
    page = max(1, min(int(params.get("page") or 1), max(1, -(-len(rows) // size))))
    return {"rows": rows[(page - 1) * size:page * size], "pagination": {"page": page, "page_size": size, "total": len(rows)}, **more}


def _framework_labels(pages: dict) -> dict:
    return pages["names"].names


def frameworks_page(params: dict) -> dict:
    pages = _prepare()
    rows, q, evidence = pages["frameworks"], _text(params, "q"), _text(params, "evidence")
    category, access = _text(params, "category"), _text(params, "access")
    field = {"infrastructure": "ips", "artifacts": "artifacts", "detections": "rules", "research": "reports", "incidents": "incidents"}.get(evidence)
    found = [r for r in rows if _matches(r, q, lambda r: [r["name"], *r["aliases"], r["description"], r["category"]]) and (not category or (r["category"].lower() or "none") == category)
             and (not access or r["access"].lower() == access) and (not field or r[field])]
    facets = {"categories": _facet(r["category"] for r in rows) + ([{"value": "none", "label": "Not documented", "count": sum(not r["category"] for r in rows)}] if any(not r["category"] for r in rows) else []), "access": _facet(r["access"] for r in rows)}
    return _listing(found, params, {k: k for k in ("name", "category", "ips", "artifacts", "rules", "reports", "incidents")}, "ips_desc", facets=facets, total=len(rows), documented=sum(r["documented"] for r in rows), available=bool(rows))


def framework_profile(key: str) -> dict:
    pages = _prepare()
    row = next((r for r in pages["frameworks"] if r["key"] == key), None)
    if not row:
        raise KeyError("This framework is not in the saved data any more.")
    view, names = pages["view"], pages["names"]
    infra = oai._infrastructure([r for r in view["rows"] if key in names.keys(r.get("frameworks"))], names, view["catalog"])
    mine = lambda rows: [r for r in rows if key in r["framework_keys"]]
    rules = [r for r in pages["rules"] if r["framework"] == key]
    history = []
    for source in (view["data"]["summary"] or {}).get("sources") or []:
        points = [{"day": h["date"], "value": n} for h in source.get("history") or [] if isinstance(h, dict) and isinstance(h.get("frameworks"), dict)
                  for name, n in h["frameworks"].items() if names.key(name) == key and isinstance(n, int)]
        if len(points) > 1 and any(p["value"] for p in points):
            history.append({"source": source.get("name") or source.get("id"), "points": points})
    reports = sorted(mine(pages["research"]), key=lambda a: a["date"], reverse=True)
    traces = sorted(mine(pages["artifacts"]), key=lambda a: -(a["references"] or 0))
    return {"framework": row, "infrastructure": {**infra, "countries": infra["countries"][:6], "networks": infra["networks"][:6],
                                                 "shared": [f for f in infra["frameworks"] if f["key"] != key][:6]} if infra["total"] else None, "history": history,
            "artifact_types": oai._count(a["type"] for a in traces), "artifacts": traces[:5], "rule_formats": oai._count(r["format"] for r in rules), "rule_states": oai._count(r["state"] for r in rules),
            "research": reports[:6], "report_total": len(reports), "incidents": oai._count(r["type"] for r in mine(pages["indicators"]))}


def infrastructure_page(params: dict) -> dict:
    """Totals only. The page does not list the observed systems."""
    pages = _prepare()
    view, names = pages["view"], pages["names"]
    everything = view["content"]["infrastructure"]
    if not everything:
        return {"available": False}
    framework, country, source, network = names.key(params.get("framework")), str(params.get("country") or "").strip().upper()[:2], str(params.get("source") or "").strip(), str(params.get("network") or "").strip()
    rows = [r for r in view["rows"] if (not framework or framework in names.keys(r.get("frameworks"))) and (not country or str(r.get("country") or "").upper() == country)
            and (not source or source in _strings(r.get("sources"))) and (not network or str(r.get("asn") or "") == network)]
    found = oai._infrastructure(rows, names, view["catalog"])
    q = _text(params, "q")
    networks = [n for n in found["networks"] if not q or q in f"as{n['asn']} {n['name']}".lower()]
    summary = {str(s.get("id")): s for s in (view["data"]["summary"] or {}).get("sources") or [] if isinstance(s, dict)}
    notes = [{"id": s["id"], "name": s["name"], "count": s["count"], "url": _https(s["url"]), **{k: str((summary.get(s["id"]) or {}).get(k) or "") for k in ("lineage", "classification", "context")}} for s in everything["sources"]]
    listing = _listing(networks, params, {"name": "name", "count": "count"}, "count_desc")
    open_ports = [_ports(r.get("services")) for r in rows]
    ports = collections.Counter(p for found_ports in open_ports for p in found_ports)
    return {"available": True, **{k: v for k, v in found.items() if k != "networks"}, **listing, "ports": [{"name": str(p), "count": n} for p, n in ports.most_common(10)], "with_ports": sum(map(bool, open_ports)), "all": everything["total"], "network_total": len(found["networks"]), "country_basis": everything["country_basis"], "published_at": everything["published_at"], "source_notes": notes, "credit": view["content"]["credit"],
            "network_name": next((n["name"] for n in found["networks"] if str(n["asn"]) == network), "") if network else "",
            "facets": {"frameworks": [{"value": f["key"], "label": f["name"], "count": f["count"]} for f in everything["frameworks"]], "countries": [{"value": c["country_code"], "label": c["name"], "count": c["count"]} for c in everything["countries"]],
                       "sources": [{"value": s["id"], "label": s["name"], "count": s["count"]} for s in everything["sources"]]}, "snapshots": _snapshots()}


def _ports(services: Any) -> set[int]:
    """Ports that the sources state for one address. They publish them by provider or as a list."""
    entries = services.values() if isinstance(services, dict) else services if isinstance(services, list) else []
    return {p for s in entries if isinstance(s, dict) for p in [s.get("port"), *(s.get("ports") or [])] if isinstance(p, int)}


def _snapshots() -> list[dict]:
    conn = oai.feeds.connect()
    try:
        return [dict(r) for r in conn.execute("SELECT id, synchronized_at, feed_published_at, record_count, added_count, updated_count, removed_count FROM offensive_ai_snapshots ORDER BY id DESC LIMIT 15")]
    finally:
        conn.close()


def check_addresses(values: list[str]) -> dict:
    """Compares the analyst's own addresses or ranges with the saved observations. Nothing is sent anywhere."""
    pages = _prepare()
    observed, incidents = pages["observed"], collections.defaultdict(list)
    for r in pages["indicators"]:
        kind, value = oai.normalize(r["indicator"], r["type"])
        if kind == "ip":
            incidents[value].append(r["id"])
    wanted, invalid, checked = {}, [], 0
    for text in dict.fromkeys(str(v).strip() for v in values if str(v).strip()):
        try:
            network = ipaddress.ip_network(text.replace("[.]", ".").replace("[:]", ":"), strict=False)
        except ValueError:
            invalid.append(text[:80])
            continue
        if network.prefixlen < (16 if network.version == 4 else 32):
            invalid.append(f"{text[:60]} (range too large)")
            continue
        checked += 1
        if network.num_addresses == 1:
            hits = [str(network.network_address)]
        else:
            hits = [ip for ip in {*observed, *incidents} if (address := ipaddress.ip_address(ip)).version == network.version and address in network]
        for ip in hits:
            if ip in observed or ip in incidents:
                wanted.setdefault(ip, text)
    names, catalog, rows = pages["names"], pages["view"]["catalog"], []
    for ip, asked in sorted(wanted.items(), key=lambda x: (ipaddress.ip_address(x[0]).version, ipaddress.ip_address(x[0]))):
        r = observed.get(ip) or {}
        rows.append({"address": ip, "asked": asked, "frameworks": [names.names[k] for k in names.keys(r.get("frameworks"))], "sources": [(catalog.get(s) or {}).get("name") or s for s in _strings(r.get("sources"))],
                     "asn": r.get("asn"), "network": r.get("name") or "", "incidents": incidents.get(ip, [])})
    return {"checked": checked, "invalid": invalid[:20], "invalid_total": len(invalid), "matches": rows[:500], "total": len(rows), "published_at": (pages["view"]["content"]["infrastructure"] or {}).get("published_at", ""), "available": bool(observed or incidents)}


def _indicator_rows(pages: dict, params: dict) -> list[dict]:
    q, kind, framework, publisher, article = _text(params, "q"), _text(params, "type"), pages["names"].key(params.get("framework")), _text(params, "publisher"), str(params.get("article") or "")
    return [r for r in pages["indicators"] if _matches(r, q.replace("[.]", "."), lambda r: [r["indicator"], r["campaign"], r["notes"], r["article_title"], r["publisher"], r["network"], f"AS{r['asn']}" if r["asn"] else ""])
            and (not kind or r["type"] == kind) and (not framework or framework in r["framework_keys"]) and (not publisher or r["publisher"].lower() == publisher) and (not article or article == r["article"] or article in r["supporting"])]


_INDICATOR_SORTS = {"indicator": "indicator", "type": "type", "publisher": "publisher", "date": "date_added"}


def indicators_page(params: dict) -> dict:
    pages, labels = _prepare(), None
    rows, labels = pages["indicators"], _framework_labels(pages)
    article = pages["articles"].get(str(params.get("article") or ""))
    return _listing(_indicator_rows(pages, params), params, _INDICATOR_SORTS, "date_desc", total=len(rows), reports=len({r["article"] for r in rows if r["article"]}), available=bool(rows), article={"id": article["id"], "title": article["title"]} if article else None,
                    facets={"types": _facet(r["type"] for r in rows), "frameworks": _facet((k for r in rows for k in r["framework_keys"]), labels), "publishers": _facet(r["publisher"] for r in rows)})


def indicator_detail(identity: str) -> dict:
    pages = _prepare()
    row = next((r for r in pages["indicators"] if r["id"] == identity), None)
    if not row:
        raise KeyError("This indicator is not in the saved data any more.")
    articles = [pages["articles"][x] for x in [row["article"], *row["supporting"]] if x in pages["articles"]]
    seen = pages["observed"].get(oai.normalize(row["indicator"], row["type"])[1]) if row["observed"] else None
    catalog, names = pages["view"]["catalog"], pages["names"]
    return {"indicator": row, "articles": articles, "observation": {"frameworks": [{"key": k, "name": names.names[k]} for k in names.keys(seen.get("frameworks"))], "sources": [(catalog.get(s) or {}).get("name") or s for s in _strings(seen.get("sources"))]} if seen else None}


def _artifact_rows(pages: dict, params: dict) -> list[dict]:
    q, kind, framework, origin = _text(params, "q"), _text(params, "type"), pages["names"].key(params.get("framework")), _text(params, "origin")
    return [r for r in pages["artifacts"] if _matches(r, q, lambda r: [r["value"], *r["labels"]]) and (not kind or r["type"] == kind) and (not framework or framework in r["framework_keys"]) and (not origin or origin in r["origins"])]


_ARTIFACT_SORTS = {"type": "type", "value": "value", "references": "references"}


def artifacts_page(params: dict) -> dict:
    pages = _prepare()
    rows = pages["artifacts"]
    return _listing(_artifact_rows(pages, params), params, _ARTIFACT_SORTS, "references_desc", total=len(rows), available=bool(rows),
                    facets={"types": _facet(r["type"] for r in rows), "frameworks": _facet((k for r in rows for k in r["framework_keys"]), _framework_labels(pages)), "origins": _facet(o for r in rows for o in r["origins"])})


def detections_page(params: dict) -> dict:
    pages = _prepare()
    rows, q = pages["rules"], _text(params, "q")
    language, family, repository, state, platform = (_text(params, k) for k in ("format", "family", "repository", "state", "platform"))
    found = [r for r in rows if _matches(r, q, lambda r: [r["title"], r["preview"], r["family"], r["platform"], r["original_id"]]) and (not language or r["format"].lower() == language) and (not family or r["family"].lower() == family)
             and (not repository or repository in [x["id"] for x in r["repositories"]]) and (not state or r["state"].lower() == state) and (not platform or r["platform"].lower() == platform)]
    names: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for r in rows:
        if r["family"]:
            names[r["family"].lower()][r["family"]] += 1
    families = [{"value": k, "label": c.most_common(1)[0][0], "count": sum(c.values())} for k, c in sorted(names.items(), key=lambda x: -sum(x[1].values()))]
    return _listing(found, params, {k: k for k in ("title", "format", "platform", "family", "state")}, "title_asc", total=len(rows), available=bool(rows), unassigned=sum(not r["family"] for r in rows),
                    facets={"formats": _facet(r["format"] for r in rows), "families": families, "platforms": _facet(r["platform"] for r in rows), "states": _facet(r["state"] for r in rows),
                            "repositories": _facet((x["id"] for r in rows for x in r["repositories"]), {k: v.get("name") or k for k, v in pages["repositories"].items()})})


def rule_detail(identity: str) -> dict:
    """One rule with its full text, downloaded when it is opened for the first time and then saved."""
    pages = _prepare()
    row = pages["rule_index"].get(identity)
    if not row:
        raise KeyError("This rule is not in the saved library any more.")
    saved, error = persistent_snapshot.load("aof_rules", identity), ""
    record = saved["data"] if saved else None
    if record is None and isinstance(row["chunk"], int) and row["chunk"] >= 0:
        try:
            record = _rule_file(row["chunk"]).get(identity)
            if record is None:
                error = "The provider has changed its library. Synchronize and open the rule again."
            else:
                persistent_snapshot.save("aof_rules", identity, record)
        except (requests.exceptions.RequestException, ValueError, KeyError, TypeError) as exc:
            logger.warning("Rule text was not loaded: %s", type(exc).__name__)
            error = oai._problem(exc)
    record = record or {}
    origins = []
    for s in record.get("sources") or []:
        repository = pages["repositories"].get(str(s.get("repository"))) or {}
        origins.append({"name": repository.get("name") or s.get("repository") or "", "url": _https(s.get("url")), "author": s.get("author") or "", "license": repository.get("license") or "", "license_url": _https(repository.get("licenseUrl"))})
    if not origins:
        origins = [{"name": x["name"], "url": _https(pages["repositories"][x["id"]].get("url")), "author": "", "license": pages["repositories"][x["id"]].get("license") or "", "license_url": _https(pages["repositories"][x["id"]].get("licenseUrl"))} for x in row["repositories"]]
    return {"rule": {**row, "description": record.get("description") or row["preview"], "telemetry": record.get("telemetry") or "", "filename": re.sub(r"[^\w.-]+", "_", str(record.get("filename") or f"{identity}.txt"))[-120:], "text": record.get("rule") or "", "origins": origins}, "error": error}


def _rule_file(chunk: int) -> dict:
    with _chunk_lock:
        if chunk not in _chunks:
            body, _ = oai._fetch(RULE_FILES.format(int(chunk)), 10)
            rows = json.loads(body.decode("utf-8"))
            if not isinstance(rows, list) or not rows:
                raise ValueError("unexpected schema")
            _chunks[chunk] = {str(r.get("id")): r for r in rows if isinstance(r, dict)}
            while len(_chunks) > 6:
                _chunks.popitem(last=False)
        return _chunks[chunk]


def research_page(params: dict) -> dict:
    pages, labels = _prepare(), None
    rows, labels, q = pages["research"], _framework_labels(pages), _text(params, "q")
    category, evidence, actor, framework, country = _text(params, "category"), _text(params, "evidence"), str(params.get("actor") or ""), pages["names"].key(params.get("framework")), str(params.get("country") or "").upper()
    days = int(params.get("days") or 0)
    since = (datetime.now(timezone.utc).date() - timedelta(days=days - 1)).isoformat() if days > 0 else ""
    found = [r for r in rows if _matches(r, q, lambda r: [r["title"], r["publisher"], r["description"], *r["topics"], *r["ai_tools"], *r["actor_names"], *r["sectors"], *r["industries"]]) and (not category or r["category"] == category) and (not evidence or r["evidence_type"] == evidence)
             and (not actor or actor in r["actor_ids"]) and (not framework or framework in r["framework_keys"]) and (not country or country in [c["country_code"] for c in r["countries"]]) and (not since or r["date"] >= since)]
    people = {k: a.get("name") or k for k, a in pages["actors"].items()}
    return _listing(found, params, {"date": "date", "title": "title", "publisher": "publisher"}, "date_desc", total=len(rows), available=bool(rows), actor_total=len(pages["actors"]), publishers=len({r["publisher"] for r in rows}),
                    facets={"categories": _facet(r["category"] for r in rows), "evidence": _facet(r["evidence_type"] for r in rows), "frameworks": _facet((k for r in rows for k in r["framework_keys"]), labels), "actors": _facet((k for r in rows for k in r["actor_ids"]), people),
                            "countries": _facet((c["country_code"] for r in rows for c in r["countries"]), {c["country_code"]: c["name"] for r in rows for c in r["countries"]})})


def article_detail(identity: str) -> dict:
    pages = _prepare()
    row = pages["articles"].get(identity)
    if not row:
        raise KeyError("This article is not in the saved data any more.")
    raw = pages["view"]["articles"][identity]
    clean = lambda rows, fields: [{f: r.get(f) if isinstance(r.get(f), (int, float)) else str(r.get(f) or "") for f in fields} for r in rows or [] if isinstance(r, dict)]
    return {"article": row, "behaviours": clean(raw.get("behaviours"), ("title", "category", "observation", "telemetry")), "statistics": clean(raw.get("statistics"), ("value", "label", "context")),
            "actors": [{"id": x, "name": pages["actors"][x].get("name") or x} for x in row["actor_ids"]], "indicators": sum(identity == r["article"] or identity in r["supporting"] for r in pages["indicators"]), "cti_article": _library_article(row["url"])}


def _library_article(url: str) -> int | None:
    """The same article in CTI Articles, when it was collected there."""
    if not url:
        return None
    try:
        import cti_db
        conn = cti_db.connect()
        try:
            found = conn.execute("SELECT id FROM articles WHERE url_norm=? LIMIT 1", (cti_db.normalize_url(url),)).fetchone()
        finally:
            conn.close()
        return found[0] if found else None
    except Exception:
        logger.warning("CTI Articles could not be read")
        return None


def actors_page(params: dict) -> dict:
    pages, q, kind = _prepare(), _text(params, "q"), _text(params, "type")
    rows = [{"id": k, "name": a.get("name") or k, "aliases": _strings(a.get("aliases")), "type": a.get("actor_type") or "", "motivation": a.get("motivation") or "", "services": _strings(a.get("services")), "ai_use": _strings(a.get("ai_use")), "usage": a.get("usage") or "",
             "evidence_type": a.get("evidence_type") or "", "first_reported": str(a.get("first_reported") or ""), "countries": [{"country_code": c, "name": country_of(c)[1] or c} for c in _strings(a.get("countries"))], "campaigns": _strings(a.get("campaigns")),
             "references": [u for u in map(_https, _strings(a.get("references"))) if u], "reports": sum(k in r["actor_ids"] for r in pages["research"])} for k, a in pages["actors"].items()]
    if params.get("id"):
        row = next((r for r in rows if r["id"] == params["id"]), None)
        if not row:
            raise KeyError("This threat actor is not in the saved data any more.")
        return {"actor": row, "research": sorted((r for r in pages["research"] if row["id"] in r["actor_ids"]), key=lambda r: r["date"], reverse=True)}
    found = [r for r in rows if _matches(r, q, lambda r: [r["name"], *r["aliases"], r["usage"], *r["services"], *r["ai_use"]]) and (not kind or r["type"] == kind)]
    return _listing(found, params, {"name": "name", "type": "type", "first": "first_reported", "reports": "reports"}, "first_desc", total=len(rows), available=bool(rows), facets={"types": _facet(r["type"] for r in rows)})


# ---- Entry points ----
PAGES: dict[str, Callable[[dict], dict]] = {"frameworks": frameworks_page, "infrastructure": infrastructure_page, "indicators": indicators_page, "artifacts": artifacts_page, "detections": detections_page, "research": research_page, "actors": actors_page}
DETAILS: dict[str, Callable[[str], dict]] = {"frameworks": framework_profile, "indicators": indicator_detail, "detections": rule_detail, "research": article_detail, "actors": lambda i: actors_page({"id": i})}


def export_csv(page: str, params: dict) -> str:
    """The filtered list as CSV. A value that a spreadsheet could run as a formula is quoted as text."""
    pages = _prepare()
    if page == "indicators":
        rows = sort_rows(_indicator_rows(pages, params), params.get("sort") or "", _INDICATOR_SORTS, "date_desc")
        columns = {"indicator": "indicator", "type": "type", "campaign": "campaign", "report": "article_title", "publisher": "publisher", "reference": "reference", "asn": "asn", "network": "network", "first_seen": "first_seen", "date_added": "date_added", "notes": "notes"}
    else:
        rows = sort_rows(_artifact_rows(pages, params), params.get("sort") or "", _ARTIFACT_SORTS, "references_desc")
        columns = {"type": "type", "value": "value", "frameworks": lambda r: "; ".join(r["labels"]), "origins": lambda r: "; ".join(r["origins"]), "references": "references"}
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow([*columns, "attribution"])
    for r in rows:
        values = [str(v if (v := field(r) if callable(field) else r[field]) is not None else "") for field in columns.values()]
        writer.writerow([("'" + v if v[:1] in "=+-@\t\r" and v else v) for v in values] + [oai.SOURCE_NAME + " (MIT), " + oai.PROJECT_URL])
    return out.getvalue()
