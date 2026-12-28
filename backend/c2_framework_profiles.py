"""
Read-only framework profiles over the C2 Hunting Catalog.

Identity comes from the curated registry only: a catalog record belongs to a profile when its family label is,
apart from casing and spacing, the profile name or one of its listed aliases. Nothing is inferred from queries,
techniques or partial names. This module never changes catalog records and returns no query text.
"""

import hashlib
import json
import os
import re
import urllib.parse
from collections import Counter
from typing import Any, Dict, List, Optional

import c2_hunting_catalog

REGISTRY_FILE = os.path.join(c2_hunting_catalog.CATALOG_DIR, "framework_profiles.json")
CATEGORIES = ("ai_red_team", "backdoor", "banking_trojan", "c2_framework", "information_stealer", "loader_botnet",
              "offensive_tool", "phishing_framework", "remote_access_trojan")
REFERENCE_TYPES = ("attack_software", "defensive_advisory", "project", "research")
_FACTS = ("description", "platforms", "transports", "distribution")
_SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DOMAIN_SUFFIX = re.compile(r"[a-z][a-z0-9-]*[a-z]")


def normalize_label(label: Any) -> str:
    return " ".join(str(label or "").split()).casefold()


def safe_reference_url(url: Any) -> str:
    """A public https documentation link, else an empty string. Links with a query, a login, a port or an address are refused."""
    text = str(url or "").strip()
    if not text or any(c.isspace() or ord(c) < 32 for c in text) or "\\" in text:
        return ""
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.hostname or ""
        if parts.scheme != "https" or parts.netloc.lower() != host or parts.query or parts.fragment:
            return ""
    except ValueError:
        return ""
    labels = host.split(".")
    if len(labels) < 2 or not _DOMAIN_SUFFIX.fullmatch(labels[-1]) or not all(_DOMAIN_LABEL.fullmatch(label) for label in labels):
        return ""
    if host.endswith((".local", ".internal", ".lan", ".localhost", ".home", ".onion")):
        return ""
    return text


def _reference(kind: str, source: str, identifier: Optional[str], url: str, basis: str, source_checked: bool = False) -> Dict[str, Any]:
    return {"id": "ref-" + hashlib.sha256(url.encode("utf-8")).hexdigest()[:12], "type": kind, "source": source,
            "identifier": identifier, "url": url, "basis": basis, "source_checked": source_checked}


def load_registry() -> Dict[str, Any]:
    """The curated registry. A contradiction in it is an error, so that no label silently gets two identities."""
    with open(REGISTRY_FILE, "r", encoding="utf-8") as source:
        registry = json.load(source)
    excluded = {normalize_label(x) for x in registry["generic_labels"] + registry["ambiguous_labels"]}
    slugs, labels = set(), set()
    for profile in registry["profiles"]:
        slug = profile["slug"]
        if not _SLUG.fullmatch(slug) or slug in slugs:
            raise ValueError(f"Invalid or repeated framework slug: {slug}")
        slugs.add(slug)
        if profile["category"] not in CATEGORIES:
            raise ValueError(f"Unknown category of {slug}")
        own = {normalize_label(x) for x in [profile["name"], *profile["aliases"]]}
        if own & (labels | excluded):
            raise ValueError(f"A label of {slug} is already used or excluded")
        labels |= own
        for reference in profile["references"]:
            if reference["type"] not in REFERENCE_TYPES or not safe_reference_url(reference["url"]):
                raise ValueError(f"Invalid reference of {slug}")
    return registry


def _records_by_label() -> Dict[str, List[Dict[str, Any]]]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    # Take a snapshot of bundled records without invoking legacy cache generation or opening the edit DB.
    with open(c2_hunting_catalog.CACHE_FILE, "r", encoding="utf-8") as source:
        bundled = json.load(source)
    with open(c2_hunting_catalog.AI_RED_TEAM_FILE, "r", encoding="utf-8") as source:
        ai_records = json.load(source)
    bundled_ids = {item["id"] for item in bundled}
    bundled.extend(item for item in ai_records if item["id"] not in bundled_ids)
    for item in bundled:
        grouped.setdefault(normalize_label(item.get("family")), []).append({**item, "origin": "curated"})
    return grouped


def _records_of(profile: Dict[str, Any], grouped: Dict[str, List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    return [item for label in sorted({normalize_label(x) for x in [profile["name"], *profile["aliases"]]}) for item in grouped.get(label, [])]


def _references(profile: Dict[str, Any], records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Registry references, then the source links of the local records. One entry for each link."""
    found: Dict[str, Dict[str, Any]] = {}
    for entry in profile["references"]:
        url = safe_reference_url(entry["url"])
        found[url] = _reference(entry["type"], entry["source"], entry.get("identifier"), url, "registry", entry.get("source_checked") is True)
    for url in sorted({safe_reference_url(item.get("source_url")) for item in records} - {""}):
        if url not in found:
            found[url] = _reference("research", urllib.parse.urlsplit(url).hostname, None, url, "catalog_record")
    return list(found.values())


def _summary(profile: Dict[str, Any], registry: Dict[str, Any], records: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {"slug": profile["slug"], "name": profile["name"], "aliases": profile["aliases"], "category": profile["category"],
            "description": profile["description"], "review_status": registry["review_status"],
            "record_count": len(records), "reference_count": len(_references(profile, records))}


def list_frameworks() -> Dict[str, Any]:
    registry = load_registry()
    grouped = _records_by_label()
    profiles = sorted(registry["profiles"], key=lambda p: p["slug"])
    known = {normalize_label(x) for p in profiles for x in [p["name"], *p["aliases"]]}
    generic = {normalize_label(x) for x in registry["generic_labels"]}
    ambiguous = {normalize_label(x) for x in registry["ambiguous_labels"]}

    # Labels without a profile stay visible, so that a reader sees what the profiles do not cover.
    unmapped: Dict[str, List[Dict[str, Any]]] = {"generic": [], "ambiguous": [], "unprofiled": []}
    for label in sorted(set(grouped) - known):
        bucket = "generic" if label in generic else "ambiguous" if label in ambiguous else "unprofiled"
        spellings = sorted(str(item.get("family") or "") for item in grouped[label])
        unmapped[bucket].append({"label": spellings[0], "record_count": len(spellings)})

    return {"schema_version": registry["schema_version"],
            "frameworks": [_summary(p, registry, _records_of(p, grouped)) for p in profiles],
            "categories": dict(sorted(Counter(p["category"] for p in profiles).items())),
            "unmapped_labels": unmapped}


def get_framework(slug: str) -> Optional[Dict[str, Any]]:
    registry = load_registry()
    profile = next((p for p in registry["profiles"] if p["slug"] == slug), None)
    if profile is None:
        return None
    records = _records_of(profile, _records_by_label())
    references = _references(profile, records)
    labels = Counter(str(item.get("family") or "") for item in records)
    unknown = [field for field in _FACTS if profile[field] is None] + ([] if references else ["references"])
    return {**_summary(profile, registry, records),
            **{field: profile[field] for field in _FACTS},
            "unknown_fields": unknown,
            "provenance": registry["provenance"],
            "references": references,
            "catalog": {"source_labels": [{"label": label, "record_count": count} for label, count in sorted(labels.items())],
                        "record_ids": sorted({str(item["id"]) for item in records if item.get("id")}),
                        "engines": dict(sorted(Counter(str(item.get("engine") or "") for item in records).items())),
                        "origins": dict(sorted(Counter(str(item.get("origin") or "") for item in records).items()))}}
