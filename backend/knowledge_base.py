"""Index behind the Threat Actors and Malware & Tools pages.

Joins the MISP Galaxy clusters and the Kaspersky TIP actor snapshot into one searchable list with
separate source, type, platform and attribution filters. Source records are never changed or merged:
every entry keeps its origin, and records with the same name in different sources stay separate.
"""
from __future__ import annotations

import html
import logging
import re
import threading
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

import misp_galaxy as galaxy
from country_names import COUNTRY_NAMES

logger = logging.getLogger("mantis.knowledge_base")

SECTIONS = {"threat-actor", "malware-tools"}
KASPERSKY = "kaspersky"
UNATTRIBUTED = "Origin not reported"
UNKNOWN_ORIGIN = "Origin reported as unknown"
_ORIGIN_FIELDS = ("country", "cfr-suspected-state-sponsor", "microsoft-origin-threat")
VICTIM_FIELDS = ("cfr-suspected-victims", "suspected-victims", "targeted_countries")
_SECTOR_FIELDS = ("cfr-target-category", "targeted-sector", "target-category", "target_categories")
THREAT_GROUP = "Threat group"
SURVEILLANCE_VENDOR = "Surveillance vendor"
MALWARE_FAMILY = "Malware family"

SOURCES = {
    "misp": "MISP Galaxy",
    "360net": "360.net",
    "microsoft": "Microsoft",
    "tidal": "Tidal Cyber",
    KASPERSKY: "Kaspersky TIP",
    "malpedia": "Malpedia",
    "local": "Local record",
}
_CATEGORY_SOURCE = {"360net": "360net", "microsoft-activity-group": "microsoft", "tidal-groups": "tidal"}
_CATEGORY_TYPE = {
    "surveillance-vendor": SURVEILLANCE_VENDOR,
    "tool": "Tool", "rat": "Remote access trojan", "ransomware": "Ransomware", "botnet": "Botnet",
    "rmm-tool": "Remote management tool", "stalkerware": "Stalkerware", "exploit-kit": "Exploit kit",
    "cryptominers": "Cryptominer", "tds": "Traffic distribution system", "backdoor": "Backdoor",
    "banker": "Banking trojan", "stealer": "Stealer", "wiper": "Wiper",
}
# Types that the source records state themselves, next to the cluster they are filed in.
_STATED_TYPE = {
    "backdoor": "Backdoor", "rat": "Remote access trojan", "banking": "Banking trojan", "exploit-kit": "Exploit kit",
    "loader": "Loader", "dropper": "Dropper", "downloader": "Downloader", "webshell": "Web shell", "rootkit": "Rootkit",
    "spyware": "Spyware", "miner": "Cryptominer", "ransomware": "Ransomware", "wiper": "Wiper", "keylogger": "Keylogger",
    "botnet": "Botnet", "hacktool": "Tool",
}
_CATEGORY_PLATFORM = {
    "android": "Android", "malpedia-win": "Windows", "malpedia-elf": "Linux", "malpedia-osx": "macOS",
    "malpedia-apk": "Android", "malpedia-scripts": "Scripts",
}
_PLATFORM = {
    "windows": "Windows", "linux": "Linux", "mac": "macOS", "macos": "macOS", "os x": "macOS", "osx": "macOS", "ios": "iOS",
    "android": "Android", "chromeos": "ChromeOS", "vmware esxi": "VMware ESXi", "aix": "AIX", "symbian": "Symbian", "fas": "AutoCAD",
}
_KNOWN_COUNTRIES = {name.lower(): name for name in COUNTRY_NAMES.values()}
_COUNTRY_ALIAS = {
    "russian federation": "Russia", "iran (islamic republic of)": "Iran", "korea (democratic people's republic of)": "North Korea",
    "korea (republic of)": "South Korea", "united states of america": "United States", "usa": "United States", "uk": "United Kingdom",
    "turkey": "Türkiye", "people's republic of china": "China", "viet nam": "Vietnam", "syrian arab republic": "Syria", "dprk": "North Korea",
    # 360.net labels
    "america": "United States", "korea": "North Korea", "southkorea": "South Korea", "kaz": "Kazakhstan", "trq": "Türkiye",
    "mideast": "Middle East", "southeast": "Southeast Asia", "namerica": "Americas",
}
RELATIONS = {
    "similar": "Similar to", "uses": "Uses", "used-by": "Used by", "variant-of": "Variant of", "successor-of": "Successor of",
    "related-to": "Related to", "linked-to": "Linked to", "part-of": "Part of", "is-allied-with": "Allied with", "deploys": "Deploys",
}

_lock = threading.Lock()
_index: Dict[str, Tuple[Any, List[Dict[str, Any]]]] = {}
_uuid_index = (None, ({}, {}))


# ---- Normalization -------------------------------------------------------
def country_name(value: Any) -> str:
    """Country or region name for a code or label, or '' when the value names neither."""
    text = str(value or "").strip()
    if len(text) == 2:  # Kaspersky writes codes in lower case
        text = text.upper()
    return COUNTRY_NAMES.get(text) or _COUNTRY_ALIAS.get(text.lower()) or _KNOWN_COUNTRIES.get(text.lower()) or ""


def _unique(values: Iterable[str]) -> List[str]:
    return list(dict.fromkeys(v for v in values if v))


def _split_attribution(meta: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """(countries, classifications). Microsoft files labels such as 'Group in development' as origins."""
    countries: List[str] = []
    labels: List[str] = []
    for key in _ORIGIN_FIELDS:
        for value in galaxy._as_list(meta.get(key)):
            whole = country_name(value)
            for part in [value] if whole else value.split(","):
                part = part.strip()
                name = country_name(part)
                if name:
                    countries.append(name)
                elif part and part.lower() != "unknown":
                    labels.append(part)
    return _unique(countries), _unique(labels)


def _malware_types(category: str, meta: Dict[str, Any]) -> List[str]:
    types = [_CATEGORY_TYPE.get(category, MALWARE_FAMILY)]
    stated = galaxy._as_list(meta.get("type")) + (galaxy._as_list(meta.get("category")) if category == "rmm-tool" else [])
    return _unique(types + [_STATED_TYPE.get(v.strip().lower(), "") for v in stated])


def _platforms(category: str, name: str, meta: Dict[str, Any]) -> List[str]:
    if category == "malpedia-other":
        return [_PLATFORM.get(name.split(".", 1)[0], "Other")]
    values = galaxy._as_list(meta.get("supported_os")) + galaxy._as_list(meta.get("operating-system"))
    return _unique([_CATEGORY_PLATFORM.get(category, "")] + [_PLATFORM.get(v.strip().lower(), v.strip()) for v in values])


_LINK = r"\[([^\[\]]+)\]\((https?://[^)\s]+)\)"


def _readable(text: str) -> str:
    """Description without citation markers and leftover HTML. Wording, Markdown and links stay as the source wrote them."""
    text = re.sub(r"<sup>.*?</sup>|\(Citation:[^)]*\)", "", text, flags=re.S)
    text = re.sub(r"\r?\n?<br\s*/?>", "\n", text)
    text = re.sub(r"</?(?:code|p|b|i)>", "", text)
    text = re.sub(r"\[([^\[\]]+)\]\((?!https?://)[^)\s]*\)", r"\1", text)  # links into the source's own site
    text = html.unescape(text).replace("\r\n", "\n").replace("\r", "\n")
    return re.sub(r"\n{3,}", "\n\n", re.sub(r"[ \t]+", " ", text)).strip()


def _clean_description(text: str) -> Tuple[str, List[Dict[str, str]]]:
    """Plain text of a description, and the references that were embedded in it."""
    refs = [{"title": title, "url": url} for title, url in re.findall(_LINK, text)]
    text = re.sub(_LINK, r"\1", _readable(text))
    return re.sub(r"\*\*|^#{1,6} +", "", text, flags=re.M), refs


def _record(category: str, item: Dict[str, Any]) -> Dict[str, Any]:
    meta = item["meta"]
    malware = item["group"] == "malware-tools"
    name, aliases = item["name"], list(item["aliases"])
    if category in galaxy.MALPEDIA_CATEGORIES:
        # The record is filed under its family ID ("win.emotet"). Its first name is the common name.
        common = str(meta.get("common_name") or "").strip() or (aliases[0].strip() if aliases else "")
        name = common or item["name"].split(".", 1)[-1].replace("_", " ")
        aliases = [a for a in aliases if a.strip().lower() != name.lower()]
    elif not aliases:
        aliases = galaxy._as_list(meta.get("synonym"))
    countries, labels = _split_attribution(meta)
    description, _ = _clean_description(item.get("description", ""))
    record = {
        "key": f"{category}:{item['uuid'] or item['name']}",
        "section": item["group"], "name": name, "aliases": _unique(aliases), "description": description,
        "source": "malpedia" if category in galaxy.MALPEDIA_CATEGORIES else _CATEGORY_SOURCE.get(category, "misp"),
        "types": _malware_types(category, meta) if malware else _unique([_CATEGORY_TYPE.get(category, THREAT_GROUP), *labels]),
        "platforms": _platforms(category, item["name"], meta) if malware else [],
        "countries": countries,
        "sectors": _unique(v.strip() for key in _SECTOR_FIELDS for v in galaxy._as_list(meta.get(key))),
        "_uuid": item["uuid"].lower(), "_item": item,
    }
    record["_text"] = " ".join([item["name"], description, *countries, *record["types"],
                                *(v for vals in item["external_ids"].values() for v in vals)]).lower()
    return record


def _named(values: Any) -> List[str]:
    """Names from a Kaspersky list, whose entries are objects or plain strings."""
    out = []
    for value in values if isinstance(values, list) else []:
        out.append(str((value.get("name") or value.get("code") or value.get("id") or "") if isinstance(value, dict) else value))
    return _unique(out)


def _kaspersky_record(actor: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    if not isinstance(actor, dict) or not actor.get("name"):
        return None
    geo = actor.get("geo") if isinstance(actor.get("geo"), dict) else {}
    regions, sectors = _named(geo.get("regions")), [v.replace("-", " ") for v in _named(actor.get("industries"))]
    # Kaspersky's geography lists where the actor operates, not where it comes from.
    active_in = _unique(country_name(c) or c for c in _named(geo.get("countries")))
    record = {
        "key": f"{KASPERSKY}:{actor.get('id') or actor['name']}", "section": "threat-actor", "name": str(actor["name"]),
        "aliases": _named(actor.get("aliases")), "description": str(actor.get("description") or "").strip(), "source": KASPERSKY,
        "types": [THREAT_GROUP], "platforms": [], "countries": [],
        "sectors": sectors, "regions": regions, "active_in": active_in, "_uuid": "", "_item": actor,
    }
    record["_text"] = " ".join([record["description"], *sectors, *regions, *active_in]).lower()
    return record


def kaspersky_display(profile: Dict[str, Any]) -> Dict[str, List[str]]:
    """Readable names for the coded fields of a Kaspersky profile."""
    record = _kaspersky_record(profile) or {}
    return {key: record.get(key, []) for key in ("sectors", "regions", "active_in")}


# ---- Index ---------------------------------------------------------------
def _records(category: str) -> List[Dict[str, Any]]:
    items = galaxy.normalized_galaxy(category)
    stamp = galaxy.cache_stamp(category)
    with _lock:
        cached = _index.get(category)
        if cached and cached[0] == stamp:
            return cached[1]
    records, seen = [], set()
    for item in items:
        identity = (item["uuid"], item["name"].lower())
        if identity not in seen:  # repeated within the same source file
            seen.add(identity)
            records.append(_record(category, item))
    with _lock:
        _index[category] = (stamp, records)
    return records


def _section_records(section: str) -> List[Dict[str, Any]]:
    return [r for key, spec in galaxy.MISP_GALAXY_CATEGORIES.items() if spec["group"] == section for r in _records(key)]


def _local_records(section: str) -> List[Dict[str, Any]]:
    """Records that analysts approved from CTI articles. They stay apart from the imported data and disappear with their evidence."""
    import cti_intel_extract as cte_mod
    records = []
    try:
        rows = cte_mod.local_kb_records(section)
    except Exception:
        logger.exception("Local knowledge base records could not be read")
        return []
    for row in rows:
        item = {"uuid": "", "name": row["canonical_name"], "description": row["description"], "aliases": [], "related": [], "meta": {}, "external_ids": {}, "galaxy": "MANTIS local records",
                "group": section, "refs": [row["evidence_url"]] if row["evidence_url"] else []}
        records.append({"key": f"overlay:{row['id']}", "section": section, "name": row["canonical_name"], "aliases": [], "description": row["description"], "source": "local",
                        "types": [THREAT_GROUP if section == "threat-actor" else MALWARE_FAMILY], "platforms": [], "countries": [], "sectors": [], "_uuid": f"overlay:{row['id']}", "_item": item,
                        "_text": f"{row['canonical_name']} {row['description']}".lower()})
    return records


def _entity_indexes():
    global _uuid_index
    groups = [_records(key) for key in galaxy.MISP_GALAXY_CATEGORIES]
    stamp = tuple(galaxy.cache_stamp(key) for key in galaxy.MISP_GALAXY_CATEGORIES)
    with _lock:
        if _uuid_index[0] == stamp:
            return _uuid_index[1]
    found: Dict[str, Dict[str, Any]] = {}
    for item in (galaxy._read_local_file("mitre-attack-pattern.json") or {}).get("values", []):
        if isinstance(item, dict) and item.get("uuid"):
            ident = str((item.get("meta") or {}).get("external_id") or "")
            found[item["uuid"].lower()] = {"name": re.sub(r"\s+-\s+T\d+(\.\d+)?$", "", str(item.get("value") or "")),
                                           "types": ["ATT&CK technique"], "technique": ident}
    incoming: Dict[str, list] = {}
    for group in groups:
        for record in group:
            if record["_uuid"]:
                found.setdefault(record["_uuid"], record)
            for relation in record["_item"]["related"]:
                target = str(relation["dest-uuid"]).lower()
                if target != record["_uuid"]:
                    incoming.setdefault(target, []).append((record, relation))
    with _lock:
        _uuid_index = (stamp, (found, incoming))
    return found, incoming


def _public(record: Dict[str, Any]) -> Dict[str, Any]:
    from ai_provider_normalizers import may_export, may_store
    from deployment_config import is_server_mode

    out = {k: v for k, v in record.items() if not k.startswith("_")}
    out["source_label"] = SOURCES[record["source"]]
    policy_source = "misp_galaxy" if record["source"] == "misp" else (
        "kaspersky" if record["source"] == KASPERSKY else "cti_articles" if record["source"] == "local" else record["section"].replace("-", "_") + "_knowledge"
    )
    out["evidence_source"] = policy_source
    out["may_share_evidence"] = may_export(policy_source) and may_store(policy_source, not is_server_mode())
    return out


def _origins(record: Dict[str, Any]) -> List[str]:
    meta = (record["_item"].get("meta") or {}) if record["source"] != KASPERSKY else {}
    values = [v for key in _ORIGIN_FIELDS for v in galaxy._as_list(meta.get(key))]
    unknown = any(v.strip().casefold() in {"unknown", "undetermined", "unattributed"} for v in values)
    return [*record["countries"], *([UNKNOWN_ORIGIN] if unknown else [])] or [UNATTRIBUTED]


def _count(records: List[Dict[str, Any]], values) -> List[Dict[str, Any]]:
    counts = Counter(v for r in records for v in values(r))
    return [{"value": v, "count": n} for v, n in sorted(counts.items(), key=lambda x: (x[0] == UNATTRIBUTED, x[0].lower()))]


def browse(section: str, query: str = "", source: str = "", kind: str = "", platform: str = "", country: str = "",
           sector: str = "", region: str = "", limit: int = 24, offset: int = 0,
           kaspersky_actors: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    """One page of matching records, with the options left for each filter."""
    records = list(_section_records(section)) + _local_records(section)
    records += [r for r in map(_kaspersky_record, kaspersky_actors or []) if r]
    available = sorted({r["source"] for r in records})
    filters = {
        "source": (source, lambda r: [r["source"]]),
        "type": (kind, lambda r: r["types"]),
        "platform": (platform, lambda r: r["platforms"]),
        "country": (country, _origins),
        "sector": (sector, lambda r: r.get("sectors", [])),
        "region": (region, lambda r: r.get("regions", [])),
    }
    q = " ".join((query or "").split()).lower()
    if q:
        ranked = []
        for record in records:
            rank = galaxy._rank_entry(record["name"], record["aliases"], record["_text"], record["_uuid"], q)
            if rank:
                ranked.append((rank[0], record["name"].lower(), rank[1] if rank[0] in (2, 4, 6) else "", record))
        ranked.sort(key=lambda x: x[:2])
        records = [{**r, "matched_alias": alias} for _, _, alias, r in ranked]
    else:
        records.sort(key=lambda r: r["name"].lower())

    def matching(without: str = "") -> List[Dict[str, Any]]:
        active = [(wanted, values) for name, (wanted, values) in filters.items() if wanted and name != without]
        return [r for r in records if all(wanted in values(r) for wanted, values in active)]

    # Each filter offers what the other filters leave over.
    options = {name: _count(matching(name), values) for name, (_, values) in filters.items()}
    for option in options["source"]:
        option["label"] = SOURCES[option["value"]]
    if section == "malware-tools":
        options["country"] = []
    found = matching()
    limit, offset = max(1, min(limit, 100)), max(0, offset)
    return {"total": len(found), "limit": limit, "offset": offset, "results": [_public(r) for r in found[offset:offset + limit]],
            "filters": options, "available_sources": available}


# ---- Dossier -------------------------------------------------------------
def _reference(url: str, title: str = "") -> Optional[Dict[str, str]]:
    if not isinstance(url, str) or any(ch.isspace() for ch in url.strip()):
        return None
    url = url.strip()
    try:
        parts = urlsplit(url)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        return None
    if parts.scheme not in ("http", "https") or not host or parts.username or parts.password:
        return None
    domain = host.lower().removeprefix("www.")
    if not title:
        # A readable title is taken from the address. Numbers and hashes are not titles.
        for segment in reversed([s for s in unquote(parts.path).split("/") if s]):
            words = re.sub(r"\.(html?|php|aspx?|pdf)$", "", segment, flags=re.I)
            words = " ".join(re.sub(r"[-_+]+", " ", words).split())
            if len(re.findall(r"[^\W\d_]{3,}", words)) >= 2:
                title = words[:1].upper() + words[1:]
                break
    return {"title": title or domain, "domain": domain, "url": url}


def _references(urls: Iterable[str], embedded: List[Dict[str, str]]) -> Tuple[List[Dict[str, str]], int]:
    out: Dict[str, Dict[str, str]] = {}
    skipped = 0
    for item in [*(r for r in embedded), *({"url": u, "title": ""} for u in urls)]:
        ref = _reference(item["url"], item.get("title", ""))
        if ref:
            out.setdefault(ref["url"].rstrip("/"), ref)
        elif str(item.get("url") or "").strip():
            skipped += 1
    return list(out.values()), skipped


def _facts(meta: Dict[str, Any], record: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    def pick(*keys, convert=lambda v: v):
        return _unique(convert(v.strip()) for key in keys for v in galaxy._as_list(meta.get(key)))

    def rows(*pairs):
        return [{"label": label, "values": values} for label, values in pairs if values]

    if record["section"] == "malware-tools":
        return {"classification": rows(("Type", record["types"]), ("Platform", record["platforms"]), ("Status", pick("status")),
                                       ("Reported", pick("date")), ("Encryption", pick("encryption")), ("File extensions", pick("extensions")),
                                       ("Documented capabilities", pick("capabilities")), ("Wiping technique", pick("wiping-technique")),
                                       ("Detection references (source)", pick("yara", "detection-references", "detection")),
                                       ("Website", pick("website"))),
                "attribution": rows(("Suspected origin", record["countries"]))}
    named = lambda v: country_name(v) or v
    victims = pick(*VICTIM_FIELDS, convert=named)
    _, labels = _split_attribution(meta)
    return {"classification": rows(("Type", record["types"]), ("Motivation", pick("motive", "observed_motivations")),
                                   ("Incident type", pick("cfr-type-of-incident")), ("Targeted sectors", record["sectors"]), ("Targeted countries", victims),
                                   ("Activity geography", pick("observed_countries", convert=named)),
                                   ("Documented campaigns", pick("campaigns", "campaign")), ("Active since (source)", pick("since"))),
            "attribution": rows(("Suspected origin (source)", _origins(record)),
                                ("Source qualifiers", labels), ("Source confidence", pick("attribution-confidence")))}


def _timeline(meta: Dict[str, Any]) -> list[dict]:
    events = []
    for key, label in (("since", "Active since"), ("date", "Reported"), ("first_seen", "First seen"), ("last_seen", "Last seen")):
        for value in galaxy._as_list(meta.get(key)):
            date = value.strip()
            if re.fullmatch(r"[0-9]{4}(?:-(?:0[1-9]|1[0-2])(?:-(?:0[1-9]|[12][0-9]|3[01]))?)?", date):
                events.append({"date": date, "label": label})
    return sorted(events, key=lambda event: event["date"])


def _curated_defensive_references(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Read-only defensive references from framework_profiles.json on exact name/alias match. Never merges identities."""
    if record.get("section") != "malware-tools":
        return []
    try:
        import c2_framework_profiles as c2fp
        registry = c2fp.load_registry()
    except Exception:
        return []
    names = {c2fp.normalize_label(v) for v in (record.get("name"), *(record.get("aliases") or [])) if v}
    if not names:
        return []
    review_status = registry.get("review_status") or "pending_review"
    out: List[Dict[str, Any]] = []
    seen_urls: set = set()
    for profile in registry.get("profiles", []):
        p_names = {c2fp.normalize_label(v) for v in (profile.get("name"), *(profile.get("aliases") or [])) if v}
        if not (names & p_names):
            continue
        for ref in profile.get("references", []):
            url = c2fp.safe_reference_url(ref.get("url"))
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)
            out.append({
                "type": ref.get("type") or "research",
                "source": ref.get("source") or "",
                "identifier": ref.get("identifier") or "",
                "url": url,
                "source_checked": ref.get("source_checked") is True,
                "review_status": review_status,
                "profile_name": profile.get("name") or "",
            })
    return out


def entity(key: str) -> Optional[Dict[str, Any]]:
    """Everything known about one Galaxy record, with its relationships resolved to names."""
    category, _, ident = key.partition(":")
    if category != "overlay" and category not in galaxy.MISP_GALAXY_CATEGORIES:
        return None
    ident = ident.lower()
    if category == "overlay":
        record = next((r for section in sorted(SECTIONS) for r in _local_records(section) if r["key"] == key), None)
    else:
        record = next((r for r in _records(category) if ident in (r["_uuid"], r["_item"]["name"].lower())), None)
    if not record:
        return None
    item = record["_item"]
    by_uuid, incoming = _entity_indexes()
    _, embedded = _clean_description(item.get("description", ""))
    related, unresolved, seen = [], [], set()

    def add_relation(assertor, target, relation, direction):
        target_id = str(relation["dest-uuid"]).lower()
        tags = list(dict.fromkeys(str(tag) for tag in relation["tags"]))
        identity = assertor["key"], target_id, str(relation["type"]), tuple(sorted(tags)), direction
        if identity in seen:
            return
        seen.add(identity)
        if not target:
            unresolved.append({"uuid": relation["dest-uuid"], "relation": relation["type"], "tags": tags})
            return
        source = _public(assertor)
        target_may_share = not target.get("source") or _public(target)["may_share_evidence"]
        subject = assertor["name"]
        object_name = target["name"] if direction == "outgoing" else record["name"]
        related.append({
            "name": target["name"], "relation": RELATIONS.get(relation["type"], str(relation["type"]).replace("-", " ").capitalize() or "Related to"),
            "type": target["types"][0], "key": target.get("key", ""), "technique": target.get("technique", ""),
            "source_label": SOURCES[target["source"]] if target.get("source") else "MITRE ATT&CK",
            "direction": direction, "tags": tags, "relation_type": relation["type"],
            "asserted_by": assertor["key"], "asserting_source": source["source_label"],
            "evidence_source": source["evidence_source"],
            "may_share_evidence": source["may_share_evidence"] and target_may_share,
            "subject": subject, "object": object_name,
        })

    for relation in item["related"]:
        target_id = str(relation["dest-uuid"]).lower()
        if target_id != record["_uuid"]:
            add_relation(record, by_uuid.get(target_id), relation, "outgoing")
    for assertor, relation in incoming.get(record["_uuid"], []):
        add_relation(assertor, assertor, relation, "incoming")
    # The same name in another source is a hint for the analyst, not proof that both records describe one entity.
    same_name = [{"name": r["name"], "key": r["key"], "source_label": SOURCES[r["source"]], "type": r["types"][0]}
                 for r in _section_records(record["section"]) if r is not record and r["name"].lower() == record["name"].lower()]
    references, omitted_references = _references(item["refs"], embedded)
    # Only claims that an analyst linked to this very record. The same name alone does not identify it.
    try:
        import cti_intel_extract as cte_mod
        approved_cti = cte_mod.query_approved_intel(kb_record_id=record["key"], limit=25)
    except Exception:
        logger.exception("Approved CTI intelligence for %s could not be read", record["key"])
        approved_cti = {"entities": [], "relationships": [], "overlays": [], "error": "Approved CTI intelligence could not be read."}
    return {
        **_public(record), **_facts(item["meta"], record), "overview": _readable(item.get("description", "")),
        "cache_updated_at": galaxy._file_time(category) if category != "overlay" else None,
        "timeline": _timeline(item["meta"]),
        "external_ids": _unique(v for vals in item["external_ids"].values() for v in vals),
        "related": related, "same_name": same_name[:20], "references": references, "omitted_references": omitted_references,
        "defensive_references": _curated_defensive_references(record),
        "approved_cti_intel": approved_cti,
        "technical": {"uuid": item["uuid"], "record_name": item["name"], "cluster": item["galaxy"], "unresolved_relations": unresolved, "metadata": item["meta"]},
    }
