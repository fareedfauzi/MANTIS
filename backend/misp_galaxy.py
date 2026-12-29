"""Shared MISP Galaxy loader / cache / search for MANTIS.

Central mapping of UI categories to verified official MISP Galaxy cluster
files (https://github.com/MISP/misp-galaxy/tree/main/clusters). All loading,
caching, normalization, ranking and searching goes through this module so
every consumer (sidebar tabs, keyword lookup, API) uses one implementation.

Design notes (verified against the official repository, Sep 2026):
- Every cluster file follows the standard Galaxy schema:
  {"name", "uuid", "description", "type", "values": [
      {"value", "uuid"?, "description"?, "meta": {...}, "related"?}]}
- Meta keys differ per Galaxy (refs/synonyms/country/official-refs/website/
  group_attack_id/category/status/...). stalkerware.json entries have NO
  description key at all. Normalization therefore never assumes fields exist.
- ``related`` (when present) is a list of {"dest-uuid", "tags", "type"}.
"""

import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from typing import Any, Dict, List, Optional

import requests

from local_dataset import dataset

logger = logging.getLogger("mantis.galaxy")

BASE_URL = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/"
MALPEDIA_FAMILIES_URL = "https://malpedia.caad.fkie.fraunhofer.de/api/get/families"
DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "misp")

# ---------------------------------------------------------------------------
# Central category mapping (single source of truth).
# key -> {file, label, short, group, entity}
# group: "threat-actor" | "malware-tools"  (sidebar section + All-search scope)
# entity: display string used on result cards ("Threat Actor" / "Malware / Tool")
# ---------------------------------------------------------------------------
MISP_GALAXY_CATEGORIES: Dict[str, Dict[str, str]] = {
    # --- Threat Actor section (official Galaxy names verified Sep 2026) ---
    "threat-actor": {
        "file": "threat-actor.json", "label": "MISP Threat Actor",
        "short": "MISP", "group": "threat-actor", "entity": "Threat Actor",
    },
    "360net": {
        "file": "360net.json", "label": "360.net Threat Actors",
        "short": "360.net", "group": "threat-actor", "entity": "Threat Actor",
    },
    "microsoft-activity-group": {
        "file": "microsoft-activity-group.json", "label": "Microsoft Activity Group",
        "short": "Microsoft", "group": "threat-actor", "entity": "Threat Actor",
    },
    "tidal-groups": {
        "file": "tidal-groups.json", "label": "Tidal Groups",
        "short": "Tidal", "group": "threat-actor", "entity": "Threat Actor",
    },
    "surveillance-vendor": {
        "file": "surveillance-vendor.json", "label": "Surveillance Vendor",
        "short": "Surveillance Vendor", "group": "threat-actor", "entity": "Threat Actor",
    },
    # --- Malware & Tools section ---
    "tool": {
        "file": "tool.json", "label": "Tool",
        "short": "Tool", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "rat": {
        "file": "rat.json", "label": "RAT",
        "short": "RAT", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "ransomware": {
        "file": "ransomware.json", "label": "Ransomware",
        "short": "Ransomware", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "botnet": {
        "file": "botnet.json", "label": "Botnet",
        "short": "Botnet", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "android": {
        "file": "android.json", "label": "Android",
        "short": "Android", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "rmm-tool": {
        "file": "rmm-tool.json", "label": "RMM Tools",
        "short": "RMM Tools", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "stalkerware": {
        "file": "stalkerware.json", "label": "Stalkerware",
        "short": "Stalkerware", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "exploit-kit": {
        "file": "exploit-kit.json", "label": "Exploit Kit",
        "short": "Exploit Kit", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "cryptominers": {
        "file": "cryptominers.json", "label": "Cryptominer",
        "short": "Cryptominer", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "tds": {
        "file": "tds.json", "label": "TDS",
        "short": "TDS", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "backdoor": {
        "file": "backdoor.json", "label": "Backdoor",
        "short": "Backdoor", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "banker": {
        "file": "banker.json", "label": "Banking Trojan",
        "short": "Banking Trojan", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "stealer": {
        "file": "stealer.json", "label": "Stealer",
        "short": "Stealer", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "wiper": {
        "file": "wiper.json", "label": "Wiper",
        "short": "Wiper", "group": "malware-tools", "entity": "Malware / Tool",
    },
    # --- Malpedia section ---
    "malpedia-win": {
        "file": "malpedia-win.json", "label": "Malpedia Windows",
        "short": "Windows", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "malpedia-elf": {
        "file": "malpedia-elf.json", "label": "Malpedia Linux",
        "short": "Linux", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "malpedia-osx": {
        "file": "malpedia-osx.json", "label": "Malpedia macOS",
        "short": "macOS", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "malpedia-apk": {
        "file": "malpedia-apk.json", "label": "Malpedia Android",
        "short": "Android", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "malpedia-scripts": {
        "file": "malpedia-scripts.json", "label": "Malpedia Scripts",
        "short": "Scripts", "group": "malware-tools", "entity": "Malware / Tool",
    },
    "malpedia-other": {
        "file": "malpedia-other.json", "label": "Malpedia Others",
        "short": "Others", "group": "malware-tools", "entity": "Malware / Tool",
    },
}

# Virtual "All" scopes accepted by the search API (not real categories).
GALAXY_GROUP_SCOPES = {
    "all": "All Galaxies",
    "all-threat-actors": "All Threat Actors",
    "all-malware-tools": "All Malware & Tools",
}

# Extra cluster files downloaded/cached for legacy consumers (keyword lookup
# walks the whole cache dir) but not exposed as UI categories.
MISP_GALAXY_EXTRA_FILES = [
    "mitre-attack-pattern.json",
]

# NOTE: "malware.json" is intentionally absent: it does not exist in the
# official repository (verified: HTTP 404) and was dead weight in the old list.

CACHE_TTL_SECONDS = 24 * 3600
MALPEDIA_CATEGORIES = {key for key in MISP_GALAXY_CATEGORIES if key.startswith("malpedia-")}
MALPEDIA_SCRIPT_PREFIXES = {"php", "js", "py", "ps1", "vbs", "sh", "pl", "asp", "jsp", "jar"}

_galaxy_cache: Dict[str, Dict[str, Any]] = {}  # category -> {"values": [...], "loaded_at": ts}
_galaxy_normalized_cache: Dict[str, Dict[str, Any]] = {}  # category -> {"values": [...], "loaded_at": ts}
_cache_lock = threading.Lock()
_malpedia_lock = threading.Lock()
_malpedia_retry_after = 0.0
_RETRY_SECONDS = 60
_retry_after: Dict[str, float] = {}  # file name, or "*" when the source cannot be reached at all


# ---------------------------------------------------------------------------
# Loading / cache
# ---------------------------------------------------------------------------
def categories_for_scope(scope: str) -> Optional[List[str]]:
    """Resolve a category key or virtual All-scope to a list of categories."""
    scope = (scope or "").strip().lower()
    if scope in MISP_GALAXY_CATEGORIES:
        return [scope]
    if scope in ("all", "all-galaxies"):
        return list(MISP_GALAXY_CATEGORIES.keys())
    if scope == "all-threat-actors":
        return [k for k, v in MISP_GALAXY_CATEGORIES.items() if v["group"] == "threat-actor"]
    if scope == "all-malware-tools":
        return [k for k, v in MISP_GALAXY_CATEGORIES.items() if v["group"] == "malware-tools"]
    return None


def _read_local_file(filename: str) -> Optional[Dict[str, Any]]:
    path = os.path.join(DATA_DIR, filename)
    try:
        if not os.path.exists(path):
            return None
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.warning("galaxy cache read failed for %s: %s", filename, e)
        return None


def _fetch_and_cache(filename: str) -> Optional[Dict[str, Any]]:
    try:
        logger.info("fetching galaxy %s ...", filename)
        resp = requests.get(f"{BASE_URL}{filename}", timeout=20)
        if resp.status_code != 200:
            logger.warning("galaxy fetch %s: HTTP %s", filename, resp.status_code)
            return None
        data = resp.json()
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            with open(os.path.join(DATA_DIR, filename), "w", encoding="utf-8") as f:
                json.dump(data, f)
        except Exception as e:
            logger.warning("galaxy cache write failed for %s: %s", filename, e)
        return data
    except Exception as e:
        logger.warning("galaxy fetch failed for %s: %s", filename, e)
        if isinstance(e, (requests.ConnectionError, requests.Timeout)):
            _retry_after["*"] = time.monotonic() + _RETRY_SECONDS
        return None


def _fetch_missing(filename: str) -> Optional[Dict[str, Any]]:
    """Without a connection a search over all catalogs would wait for each of them in turn, so one failure counts for all for a minute."""
    if time.monotonic() < max(_retry_after.get("*", 0.0), _retry_after.get(filename, 0.0)):
        return None
    data = _fetch_and_cache(filename)
    if data is None:
        _retry_after[filename] = time.monotonic() + _RETRY_SECONDS
    return data


def _load_malpedia_cluster(category: str, refresh: bool) -> Optional[Dict[str, Any]]:
    """Fetch one family catalog for all platform tabs on a cache miss."""
    global _malpedia_retry_after
    filename = MISP_GALAXY_CATEGORIES[category]["file"]
    with _malpedia_lock:
        if not refresh:
            cached = _read_local_file(filename)
            if isinstance(cached, dict) and isinstance(cached.get("values"), list):
                return cached
            if time.monotonic() < _malpedia_retry_after:
                return None
        try:
            response = requests.get(MALPEDIA_FAMILIES_URL, timeout=20)
            response.raise_for_status()
            families = response.json()
            if not isinstance(families, dict):
                raise ValueError("Expected a mapping of Malpedia family IDs")
            clusters = {key: {"name": key, "type": "malware-tools", "values": []} for key in MALPEDIA_CATEGORIES}
            for family_id, family in families.items():
                if not isinstance(family, dict) or "." not in family_id:
                    continue
                prefix = family_id.split(".", 1)[0]
                key = f"malpedia-{prefix}"
                if key not in MALPEDIA_CATEGORIES:
                    key = "malpedia-scripts" if prefix in MALPEDIA_SCRIPT_PREFIXES else "malpedia-other"
                names = _as_list(family.get("common_name")) + _as_list(family.get("alt_names"))
                details_url = f"https://malpedia.caad.fkie.fraunhofer.de/details/{family_id}"
                clusters[key]["values"].append({
                    "value": family_id,
                    "uuid": family.get("uuid") or str(uuid.uuid5(uuid.NAMESPACE_URL, details_url)),
                    "description": family.get("description") or "",
                    "meta": {
                        "common_name": str(family.get("common_name") or "").strip(),
                        "synonyms": [name for name in names if name != family_id],
                        "refs": [details_url, *_as_list(family.get("urls"))],
                    },
                })
            if not any(cluster["values"] for cluster in clusters.values()):
                raise ValueError("Malpedia returned no family records")
        except (requests.RequestException, ValueError) as exc:
            _malpedia_retry_after = time.monotonic() + 60
            logger.warning("Malpedia family catalog unavailable: %s", exc)
            return None

        for key, cluster in clusters.items():
            temp_path = None
            try:
                os.makedirs(DATA_DIR, exist_ok=True)
                with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=DATA_DIR, delete=False) as temp:
                    temp_path = temp.name
                    json.dump(cluster, temp)
                os.replace(temp_path, os.path.join(DATA_DIR, MISP_GALAXY_CATEGORIES[key]["file"]))
                temp_path = None
            except OSError as exc:
                logger.warning("Could not write %s cache: %s", key, exc)
                if temp_path:
                    try:
                        os.remove(temp_path)
                    except OSError:
                        pass

        with _cache_lock:
            for key, cluster in clusters.items():
                _galaxy_cache[key] = {"values": cluster["values"], "loaded_at": time.time()}
                _galaxy_normalized_cache.pop(key, None)
        _malpedia_retry_after = 0.0
        return clusters[category]


def _file_time(category: str) -> float:
    try:
        return os.path.getmtime(os.path.join(DATA_DIR, MISP_GALAXY_CATEGORIES[category]["file"]))
    except OSError:
        return 0.0


def _still_good(category: str, cached: Optional[Dict[str, Any]], offline: bool) -> bool:
    """A lookup of IOC Search never downloads, so it keeps an old copy until the file on disk is newer."""
    if not cached:
        return False
    loaded = cached.get("loaded_at", 0)
    return _file_time(category) <= loaded if offline else (time.time() - loaded) < CACHE_TTL_SECONDS


def load_galaxy(category: str, refresh: bool = False, offline: bool = False) -> List[Dict[str, Any]]:
    """Return raw ``values`` entries for a category (local cache first).

    Prefers the on-disk cache and fetches from the category's upstream source
    on a cache miss or explicit refresh. With ``offline`` it never fetches, also
    when nothing is stored, and does not remember that nothing was there.
    Never raises: returns [] when unavailable.
    """
    if category not in MISP_GALAXY_CATEGORIES:
        return []
    filename = MISP_GALAXY_CATEGORIES[category]["file"]
    with _cache_lock:
        cached = _galaxy_cache.get(category)
    if not refresh and _still_good(category, cached, offline):
        return cached["values"]
    if offline:
        data = _read_local_file(filename)
        if data is None:
            return cached["values"] if cached else []
    elif category in MALPEDIA_CATEGORIES:
        data = _load_malpedia_cluster(category, refresh)
    else:
        data = None if refresh else _read_local_file(filename)
        if data is None:
            data = _fetch_and_cache(filename) if refresh else _fetch_missing(filename)
    if data is None and refresh:
        data = _read_local_file(filename)  # fall back to stale disk copy
    if data is None:
        return cached["values"] if cached else []  # not remembered, so the catalog appears once the source answers
    values = data.get("values", []) if isinstance(data, dict) else []
    if not isinstance(values, list):
        values = []
    with _cache_lock:
        # Stamp AFTER the fetch so the TTL is measured from completion.
        _galaxy_cache[category] = {"values": values, "loaded_at": time.time()}
        _galaxy_normalized_cache.pop(category, None)
    return values


def normalized_galaxy(category: str) -> List[Dict[str, Any]]:
    """Return normalized records for a category, cached alongside raw values."""
    return [dict(v) for v in _normalized(category)["values"]]


def _normalized(category: str, offline: bool = False) -> Dict[str, Any]:
    """Shared records of a category with the text to search in, one for each record. Callers copy what they change."""
    if category not in MISP_GALAXY_CATEGORIES:
        return {"values": [], "haystacks": []}
    with _cache_lock:
        cached = _galaxy_normalized_cache.get(category)
    if _still_good(category, cached, offline):
        return cached
    values = load_galaxy(category, offline=offline)
    normalized = []
    for item in values:
        n = normalize_entry(category, item)
        if n:
            normalized.append(n)
    haystacks = [" ".join([
        n.get("description", ""),
        " ".join(n.get("country", [])),
        " ".join(str(v) for vals in n.get("external_ids", {}).values() for v in vals),
        " ".join(str(v) for v in n.get("meta", {}).values() if isinstance(v, (str, int))),
    ]).lower() for n in normalized]
    record = {"values": normalized, "haystacks": haystacks, "loaded_at": time.time()}
    with _cache_lock:
        if category in _galaxy_cache or category not in MALPEDIA_CATEGORIES and not offline:
            _galaxy_normalized_cache[category] = record
    return record


_by_uuid: Dict[str, Any] = {"stamp": None, "names": {}}


def _uuid_names() -> Dict[str, Dict[str, str]]:
    """Name and category of every stored record by UUID, so that a stored relationship can be read."""
    records = {category: _normalized(category, offline=True) for category in MISP_GALAXY_CATEGORIES}
    stamp = tuple(r.get("loaded_at", 0) for r in records.values())
    if _by_uuid["stamp"] != stamp:
        names: Dict[str, Dict[str, str]] = {}
        for category, record in records.items():
            for entry in record["values"]:
                if entry.get("uuid"):
                    names.setdefault(entry["uuid"].lower(), {"name": entry["name"], "category": category, "group": entry["group"], "label": entry["galaxy_label"]})
        _by_uuid.update(stamp=stamp, names=names)
    return _by_uuid["names"]


STALE_HOURS = 14 * 24


def galaxy_dataset(categories: List[str]) -> Dict[str, Any]:
    """Which of these catalogs are stored, and how old they are."""
    times = {c: _file_time(c) for c in categories}
    stored = [t for t in times.values() if t]
    records = sum(len(_normalized(c, offline=True)["values"]) for c in categories)
    missing = [MISP_GALAXY_CATEGORIES[c]["label"] for c, t in times.items() if not t]
    return dataset(min(stored, default=0), records, STALE_HOURS, state="partial" if missing and stored else "", catalogs=len(categories), catalogs_stored=len(stored), missing=missing)


def refresh_galaxy(category: str) -> bool:
    """Force re-fetch of one category. Returns True when fresh data loaded."""
    if category not in MISP_GALAXY_CATEGORIES:
        return False
    if category in MALPEDIA_CATEGORIES:
        return _load_malpedia_cluster(category, refresh=True) is not None
    filename = MISP_GALAXY_CATEGORIES[category]["file"]
    data = _fetch_and_cache(filename)
    if data is None:
        return False
    values = data.get("values", [])
    if not isinstance(values, list):
        values = []
    with _cache_lock:
        _galaxy_cache[category] = {"values": values, "loaded_at": time.time()}
        _galaxy_normalized_cache.pop(category, None)
    return True


def cache_stamp(category: str) -> float:
    """Load time of a category, so derived indexes know when to rebuild."""
    with _cache_lock:
        return (_galaxy_cache.get(category) or {}).get("loaded_at", 0)


def clear_galaxy_cache() -> None:
    with _cache_lock:
        _galaxy_cache.clear()
        _galaxy_normalized_cache.clear()


# ---------------------------------------------------------------------------
# Normalization (common result structure; missing fields are simply omitted)
# ---------------------------------------------------------------------------
def _as_list(value: Any) -> List[str]:
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if str(v).strip()]
    if str(value).strip():
        return [str(value)]
    return []


def _collect_aliases(item: Dict[str, Any]) -> List[str]:
    aliases: List[str] = []
    for syn in _as_list(item.get("synonyms")):
        if syn not in aliases:
            aliases.append(syn)
    meta = item.get("meta", {}) if isinstance(item.get("meta"), dict) else {}
    for syn in _as_list(meta.get("synonyms")):
        if syn not in aliases:
            aliases.append(syn)
    return aliases


def _collect_refs(meta: Dict[str, Any]) -> List[str]:
    refs: List[str] = []
    for key in ("refs", "official-refs", "ransomnotes-refs"):
        for r in _as_list(meta.get(key)):
            if r not in refs:
                refs.append(r)
    return refs


def _collect_external_ids(meta: Dict[str, Any]) -> Dict[str, List[str]]:
    """MITRE / ATT&CK style identifiers present in Galaxy metadata."""
    out: Dict[str, List[str]] = {}
    for key, val in meta.items():
        kl = str(key).lower()
        if kl in ("group_attack_id",) or "mitre" in kl or kl in ("attack_id", "technique_id"):
            vals = _as_list(val)
            if vals:
                out[str(key)] = vals
    return out


def normalize_entry(category: str, item: Any) -> Optional[Dict[str, Any]]:
    """Normalize one raw Galaxy value entry. Returns None when unusable."""
    if not isinstance(item, dict):
        return None
    name = str(item.get("value", "") or "").strip()
    if not name:
        return None
    meta = item.get("meta", {})
    if not isinstance(meta, dict):
        meta = {}
    spec = MISP_GALAXY_CATEGORIES.get(category, {})
    country = _as_list(meta.get("country"))
    if not country:
        # Fallbacks used by specific Galaxies (verified field names).
        for key in ("cfr-suspected-state-sponsor", "microsoft-origin-threat"):
            country = _as_list(meta.get(key))
            if country:
                break
    related = item.get("related", [])
    if not isinstance(related, list):
        related = []
    result: Dict[str, Any] = {
        "name": name,
        "uuid": str(item.get("uuid", "") or ""),
        "category": category,
        "galaxy": spec.get("file", "").replace(".json", ""),
        "galaxy_label": spec.get("label", category),
        "group": spec.get("group", ""),
        "entity": spec.get("entity", ""),
        "aliases": _collect_aliases(item),
        "country": country,
        "refs": _collect_refs(meta),
        "external_ids": _collect_external_ids(meta),
        "related": [
            {"dest-uuid": r.get("dest-uuid", ""), "type": r.get("type", ""),
             "tags": list(r.get("tags", []) or []) if isinstance(r.get("tags"), list) else []}
            for r in related if isinstance(r, dict) and r.get("dest-uuid")
        ],
        "meta": meta,  # provider-specific metadata preserved for analysts
    }
    description = str(item.get("description", "") or "").strip()
    if description:
        result["description"] = description
    return result


# ---------------------------------------------------------------------------
# Ranking + search
# ---------------------------------------------------------------------------
# Lower is better. (0, uuid) beats everything and is not in the public spec
# list; the rest follow the spec order 1..7.
MATCH_LABELS = {
    0: "Matched UUID",
    1: "Matched name",
    2: "Matched alias",
    3: "Matched name",
    4: "Matched alias",
    5: "Matched name",
    6: "Matched alias",
    7: "Matched description",
}


def _squashed(text: str) -> str:
    return re.sub(r"[\W_]+", "", text.lower())


def _rank_entry(name: str, aliases: List[str], text: str, uuid: str, query: str):
    q = query.lower()
    nl = name.lower()
    if q == uuid.lower() and q:
        return 0, uuid
    if q == nl:
        return 1, name
    for a in aliases:
        if q == a.lower():
            return 2, a
    # "cobalt-strike" and "Cobalt Strike" are the same words. Similar names stay different.
    plain = _squashed(q)
    if len(plain) > 3:
        if plain == _squashed(name):
            return 1, name
        for a in aliases:
            if plain == _squashed(a):
                return 2, a
    if nl.startswith(q):
        return 3, name
    for a in aliases:
        if a.lower().startswith(q):
            return 4, a
    if q in nl:
        return 5, name
    for a in aliases:
        if q in a.lower():
            return 6, a
    if q in text:
        return 7, ""
    return None


def _clamp_limit(limit: int) -> int:
    try:
        return max(1, min(int(limit or 100), 500))
    except (TypeError, ValueError):
        return 100


def _clamp_offset(offset: int) -> int:
    try:
        return max(0, int(offset or 0))
    except (TypeError, ValueError):
        return 0


def _match_galaxy(category: str, q: str, offline: bool = False) -> List[Dict[str, Any]]:
    """Full ranked match list for one Galaxy (no slicing)."""
    record = _normalized(category, offline)
    if not q:
        normalized = [dict(v) for v in record["values"]]
        normalized.sort(key=lambda e: e["name"].lower())
        for n in normalized:
            n["match_rank"] = 8
            n["matched_on"] = "Browse"
            n["matched_value"] = ""
        return normalized
    scored = []
    seen: set = set()
    for n, haystack in zip(record["values"], record["haystacks"]):
        rank = _rank_entry(n["name"], n.get("aliases", []), haystack, n.get("uuid", ""), q)
        if rank is not None:
            dup_key = (n.get("uuid", ""), n["name"].lower())
            if dup_key in seen:
                continue  # exact duplicate within the same Galaxy
            seen.add(dup_key)
            rank_no, matched_value = rank
            n = dict(n)
            n["match_rank"] = rank_no
            n["matched_on"] = MATCH_LABELS[rank_no]
            n["matched_value"] = matched_value
            scored.append(n)
    scored.sort(key=lambda e: (e["match_rank"], e["name"].lower()))
    return scored


def search_galaxy(category: str, query: str, limit: int = 100, offset: int = 0, offline: bool = False) -> Dict[str, Any]:
    """Search one Galaxy. Empty query browses (name-sorted, capped)."""
    if category not in MISP_GALAXY_CATEGORIES:
        return {"category": category, "query": query, "total": 0, "results": [],
                "error": f"Unknown galaxy category: {category}"}
    limit = _clamp_limit(limit)
    offset = _clamp_offset(offset)
    q = (query or "").strip()
    scored = _match_galaxy(category, q, offline)
    if category in MALPEDIA_CATEGORIES and not scored and not offline:
        with _cache_lock:
            cached = _galaxy_cache.get(category)
            if not cached or time.time() - cached["loaded_at"] >= CACHE_TTL_SECONDS:
                return {"category": category, "query": q, "total": 0, "results": [],
                        "error": "Malpedia's family catalog is unavailable. Try again in a minute.", "status": 502}
    return {"category": category, "query": q, "total": len(scored),
            "limit": limit, "offset": offset,
            "results": scored[offset:offset + limit]}


def search_multiple_galaxies(categories: List[str], query: str,
                             limit: int = 100, offset: int = 0, offline: bool = False) -> Dict[str, Any]:
    """Search several Galaxies. Records stay independent per source Galaxy.

    Only exact duplicates from the SAME galaxy+UUID are collapsed. When one
    name exists in several Galaxies each record is kept and flagged with
    ``possible_related`` (no claim they are the same entity).
    """
    valid = [c for c in (categories or []) if c in MISP_GALAXY_CATEGORIES]
    limit = _clamp_limit(limit)
    offset = _clamp_offset(offset)
    q = (query or "").strip()
    merged: List[Dict[str, Any]] = []
    seen: set = set()
    for cat in valid:
        for n in _match_galaxy(cat, q, offline):
            key = (cat, n.get("uuid", ""), n.get("name", "").lower())
            if key in seen:
                continue  # exact duplicate from the same Galaxy
            seen.add(key)
            merged.append(n)
    # Flag names appearing in more than one Galaxy (independent records).
    by_name: Dict[str, set] = {}
    for n in merged:
        by_name.setdefault(n["name"].lower(), set()).add(n["category"])
    for n in merged:
        others = sorted(g for g in by_name[n["name"].lower()] if g != n["category"])
        n["possible_related"] = bool(others)
        if others:
            n["related_galaxies"] = others
    merged.sort(key=lambda e: (e.get("match_rank", 8), e["name"].lower(), e["category"]))
    return {"query": (query or "").strip(), "categories": valid,
            "total": len(merged), "limit": limit, "offset": offset,
            "results": merged[offset:offset + limit]}


def lookup_scope(scope: str, query: str, limit: int = 200) -> Dict[str, Any]:
    """Search for IOC Search. It reads only stored catalogs, also when none was ever downloaded."""
    categories = categories_for_scope(scope) or []
    if not (query or "").strip():
        return {"query": "", "scope": scope, "total": 0, "results": [], "dataset": galaxy_dataset(categories)}
    out = search_multiple_galaxies(categories, query, limit=limit, offline=True)
    names = _uuid_names()
    for entry in out["results"]:
        # A UUID identifies one record. Without a stored record the relationship keeps its number only.
        related, known = entry.get("related") or [], []
        for r in related:
            target = names.get(str(r["dest-uuid"]).lower())
            if target:
                known.append({**target, "uuid": r["dest-uuid"], "type": r["type"], "tags": r["tags"][:5]})
        entry["relationships"] = known[:100]
        entry["relationships_total"], entry["relationships_unresolved"] = len(related), len(related) - len(known)
        entry.pop("related", None)
    return {**out, "scope": scope, "dataset": galaxy_dataset(categories)}


def search_scope(scope: str, query: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
    """Search a single category or a virtual All-scope. Returns error dict
    (with ``status`` 404) for unknown scopes so routes can reject them."""
    cats = categories_for_scope(scope)
    if cats is None:
        return {"error": f"Unknown galaxy category: {scope}", "status": 404}
    if len(cats) == 1:
        out = search_galaxy(cats[0], query, limit=limit, offset=offset)
        out["scope"] = scope
        return out
    out = search_multiple_galaxies(cats, query, limit=limit, offset=offset)
    out["scope"] = scope
    return out
