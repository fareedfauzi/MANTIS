"""One data set behind every Ransomware Intelligence tab.

Claims from RansomLook and Ransomware.live are normalized, group names are
resolved to one identity and reports of the same victim are consolidated once.
Every tab counts these records, so their numbers agree.

RansomLook is public and everybody shares its records. Ransomware.live API-PRO
answers belong to the credential that asked: they are kept apart for each scope
(see `Access`), end with the access and never appear for another analyst.
Answers that earlier versions saved without a scope are not read.

A record is a claim published by a ransomware group, not a verified incident.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import hashlib
import io
import logging
import os
import re
import tarfile
import threading
import time
import unicodedata
import urllib.parse
from typing import Any, Dict, Iterable, List, NamedTuple, Optional, Tuple

import requests

import ransomware_monitor as rm

logger = logging.getLogger("ransomware_intel")

RL, RW, TL, OWN = "RansomLook", "Ransomware.live", "ThreatLabz", "Added by you"
FRESH_SECONDS = 1800          # newer data is reused without a request
FULL_SECONDS = 24 * 3600      # complete lists are loaded once a day
ALL_DAYS = 6000               # RansomLook history starts in 2020
MONTHS = 25                   # one year and the year before it
ACTIVE_DAYS, QUIET_DAYS = 30, 180
SAME_CLAIM_DAYS, CONFLICT_DAYS = 45, 5

_LOCK = threading.RLock()
_STATE: Dict[str, Any] = {}   # public data that everybody shares
_SETS: Dict[str, Dict[str, Any]] = {}  # the claims for each scope; "" has only public sources
_STORED: Dict[str, Tuple[Any, List[Dict[str, Any]]]] = {}
_MEMORY: Dict[str, Dict[str, Dict[str, Any]]] = {}  # answers for each scope on a Team Server that may not save them
_DENIED: set = set()  # scopes that API-PRO refused when it was last asked
MOST_SETS = 4
KEEP_SCOPE_DAYS = 7
_BACKFILL = threading.Lock()
_UPDATING = threading.Lock()


# ---- Access to Ransomware.live ----
PROVIDER = "ransomware_live"  # the name in the key vault and in MANTIS_STORAGE_TERMS_CONFIRMED
WORKSTATION, SHARED = "workstation", "shared"


class Access(NamedTuple):
    """The key for API-PRO and the scope that keeps its answers apart. Without a key only public sources remain."""
    key: str = ""
    scope: str = ""
    shared: bool = False


PUBLIC = Access()


def access(key: Any = "") -> Access:
    """The access of the current request: the key of the analyst first, then the key of the server where analysts may use it.

    Call it in the thread of the request, because the account comes from there."""
    if isinstance(key, Access):
        return key
    import auth_service
    import deployment_config
    import intel_query
    key = str(key or "").strip()
    if deployment_config.is_server_mode():
        owner = intel_query.LOOKUP_USER.get() if key else SHARED
        shared, key = not key, key or intel_query.provider_server_key("rwlive")
        return Access(key, auth_service.credential_scope(owner, PROVIDER, key), shared) if key else PUBLIC
    if key:
        rm.remember_key(key)
    key = key or rm._LAST_RWLIVE_KEY or _saved_key(auth_service.WORKSTATION_USER_ID) or intel_query.provider_server_key("rwlive")
    return Access(key, auth_service.credential_scope(WORKSTATION, PROVIDER, key)) if key else PUBLIC


def _saved_key(user_id: str) -> str:
    import auth_service
    try:
        return next((key for key in (auth_service.get_user_api_key(user_id, name) for name in (PROVIDER, "rwlive")) if key), "")
    except Exception as exc:
        logger.warning("The saved Ransomware.live key was not available: %s", type(exc).__name__)
        return ""


def may_cache_on_disk() -> bool:
    """A workstation caches for its own analyst. A Team Server needs a contract that allows saving, confirmed by the administrator."""
    import ai_provider_normalizers
    import deployment_config
    return not deployment_config.is_server_mode() or ai_provider_normalizers.may_store(PROVIDER, False)


def storable_access(key: Any = "") -> Access:
    """For modules that save what they read for everybody: public sources only, unless this deployment may save API-PRO records."""
    found = access(key)
    return found if not found.scope or may_cache_on_disk() else PUBLIC


def readable_scope() -> str:
    """The scope whose saved records a module for everybody may still show. Empty after the provider denied access."""
    scope = storable_access().scope
    return "" if scope in _DENIED else scope


def forget(scope: str) -> None:
    """Removes everything that was read with one credential, in memory and on disk."""
    if scope:
        for store in (_SETS, _STORED, _MEMORY):
            store.pop(scope, None)
        rm.drop_scope(scope)


def _known_scopes() -> List[str]:
    root = os.path.join(rm.SNAPSHOT_DIR, rm.RESTRICTED)
    return list({s for s in [*_SETS, *_MEMORY, *(os.listdir(root) if os.path.isdir(root) else [])] if s})


def _key_changed(user_id: str, provider: Optional[str]) -> None:
    """A replaced or removed key and a deleted account end the access to what the old key had read."""
    if provider not in {None, PROVIDER, "rwlive"}:
        return
    import auth_service
    import deployment_config
    server = deployment_config.is_server_mode()
    owner = user_id if server else WORKSTATION
    if not server:
        rm.remember_key("")
    key = _saved_key(user_id) if provider else ""
    keep = auth_service.credential_scope(owner, PROVIDER, key)
    prefix = auth_service.credential_owner(owner, PROVIDER) + "-"
    for scope in _known_scopes():
        if scope.startswith(prefix) and scope != keep:
            forget(scope)


def _prune_scopes() -> None:
    """Credentials that nobody used for a week. The next use loads the records again."""
    root = os.path.join(rm.SNAPSHOT_DIR, rm.RESTRICTED)
    for scope in os.listdir(root) if os.path.isdir(root) else []:
        times = [os.path.getmtime(os.path.join(folder, name)) for folder, _, names in os.walk(os.path.join(root, scope)) for name in names]
        if time.time() - max(times, default=0) > KEEP_SCOPE_DAYS * 86400:
            forget(scope)


def _listen() -> None:
    import auth_service
    auth_service.on_key_change(_key_changed)


_listen()


# ---- Countries and sectors ----
_EXTRA_COUNTRIES = {
    "North America": "GL Greenland|BM Bermuda|PM Saint Pierre and Miquelon",
    "Latin America": "AG Antigua and Barbuda|AI Anguilla|AW Aruba|BB Barbados|BO Bolivia|BQ Bonaire|BS Bahamas|BZ Belize|CR Costa Rica|CU Cuba|CW Curaçao|DM Dominica|DO Dominican Republic|EC Ecuador|FK Falkland Islands|GD Grenada|GF French Guiana|GP Guadeloupe|GT Guatemala|GY Guyana|HN Honduras|HT Haiti|JM Jamaica|KN Saint Kitts and Nevis|KY Cayman Islands|LC Saint Lucia|MQ Martinique|MS Montserrat|NI Nicaragua|PA Panama|PR Puerto Rico|PY Paraguay|SR Suriname|SV El Salvador|SX Sint Maarten|TC Turks and Caicos Islands|TT Trinidad and Tobago|UY Uruguay|VC Saint Vincent and the Grenadines|VG British Virgin Islands|VI U.S. Virgin Islands",
    "Europe": "AD Andorra|AL Albania|AX Åland Islands|BA Bosnia and Herzegovina|BG Bulgaria|BY Belarus|EE Estonia|FO Faroe Islands|GG Guernsey|GI Gibraltar|GR Greece|HR Croatia|HU Hungary|IM Isle of Man|IS Iceland|JE Jersey|LI Liechtenstein|LT Lithuania|LU Luxembourg|LV Latvia|MC Monaco|MD Moldova|ME Montenegro|MK North Macedonia|MT Malta|RS Serbia|SI Slovenia|SK Slovakia|SM San Marino|VA Vatican City|XK Kosovo",
    "Asia-Pacific": "AF Afghanistan|AS American Samoa|BD Bangladesh|BN Brunei|BT Bhutan|FJ Fiji|FM Micronesia|GU Guam|KG Kyrgyzstan|KH Cambodia|KI Kiribati|KP North Korea|KZ Kazakhstan|LA Laos|LK Sri Lanka|MH Marshall Islands|MM Myanmar|MN Mongolia|MO Macao|MP Northern Mariana Islands|MV Maldives|NC New Caledonia|NP Nepal|NR Nauru|PF French Polynesia|PG Papua New Guinea|PK Pakistan|PW Palau|SB Solomon Islands|TJ Tajikistan|TL Timor-Leste|TM Turkmenistan|TO Tonga|TV Tuvalu|UZ Uzbekistan|VU Vanuatu|WS Samoa",
    "Middle East": "AM Armenia|AZ Azerbaijan|BH Bahrain|CY Cyprus|GE Georgia|IQ Iraq|IR Iran|JO Jordan|LB Lebanon|OM Oman|PS Palestine|SY Syria|YE Yemen",
    "Africa": "AO Angola|BF Burkina Faso|BI Burundi|BJ Benin|BW Botswana|CD DR Congo|CF Central African Republic|CG Congo|CI Côte d'Ivoire|CM Cameroon|CV Cabo Verde|DJ Djibouti|DZ Algeria|ER Eritrea|ET Ethiopia|GA Gabon|GM Gambia|GN Guinea|GQ Equatorial Guinea|GW Guinea-Bissau|KM Comoros|LR Liberia|LS Lesotho|LY Libya|MG Madagascar|ML Mali|MR Mauritania|MU Mauritius|MW Malawi|MZ Mozambique|NA Namibia|NE Niger|RE Réunion|RW Rwanda|SC Seychelles|SD Sudan|SL Sierra Leone|SN Senegal|SO Somalia|SS South Sudan|ST São Tomé and Príncipe|SZ Eswatini|TD Chad|TG Togo|TN Tunisia|TZ Tanzania|UG Uganda|YT Mayotte|ZM Zambia|ZW Zimbabwe",
}
COUNTRIES: Dict[str, Tuple[str, str]] = {code: value for code, value in rm.COUNTRY_REGIONS.items() if code != "UK"}
for _region, _rows in _EXTRA_COUNTRIES.items():
    for _row in _rows.split("|"):
        COUNTRIES[_row[:2]] = (_row[3:], _region)
_BY_NAME = {**{name.lower(): code for code, (name, _) in COUNTRIES.items()}, **rm.COUNTRY_NAME_TO_CODE,
            "türkiye": "TR", "czech republic": "CZ", "the netherlands": "NL", "viet nam": "VN", "uk": "GB", "korea": "KR"}
_UNKNOWN = {"", "unknown", "not found", "n/a", "na", "none", "null", "-", "not specified", "unspecified"}


def country_of(value: Any) -> Tuple[str, str, str]:
    """(code, name, region). Empty strings when the source gave no usable country."""
    text = rm._safe_text(value, 120)
    if text.lower() in _UNKNOWN:
        return "", "", ""
    code = text.upper() if text.upper() in COUNTRIES else _BY_NAME.get(text.lower(), "")
    return (code, *COUNTRIES[code]) if code else ("", text, "")


def sector_of(value: Any) -> str:
    text = rm._safe_text(value, 120)
    return "" if text.lower() in _UNKNOWN | {"other", "others"} else text


# ---- Group identity ----
# Pairs that public advisories describe as one operation. Similar names alone are never enough.
_KNOWN_ALIASES = {"blackcat": "alphv", "inc": "incransom", "threeam": "3am", "cl0p": "clop", "huntersinternational": "hunters"}
_DISPLAY = {"alphv": "ALPHV", "akira": "Akira", "clop": "Clop", "incransom": "INC Ransom", "lockbit": "LockBit", "lockbit2": "LockBit 2.0", "lockbit3": "LockBit 3.0", "lockbit4": "LockBit 4.0", "lockbit5": "LockBit 5.0",
            "ransomhub": "RansomHub", "ransomhouse": "RansomHouse", "blackbasta": "Black Basta", "8base": "8Base", "bianlian": "BianLian", "blackbyte": "BlackByte", "dragonforce": "DragonForce", "thegentlemen": "The Gentlemen",
            "ransomexx": "RansomEXX", "revil": "REvil", "avoslocker": "AvosLocker", "mountlocker": "MountLocker", "netwalker": "NetWalker", "medusalocker": "MedusaLocker", "blacksuit": "BlackSuit", "worldleaks": "World Leaks", "safepay": "SafePay",
            "3am": "3AM", "hunters": "Hunters International", "killsec": "KillSec", "funksec": "FunkSec", "shinyhunters": "ShinyHunters"}
_GENERIC_WORDS = re.compile(r"[\s._-]*(?:ransomware|ransom|group|team|project|gang|leaks|inc|data)$", re.I)


def _alnum(value: Any) -> str:
    text = unicodedata.normalize("NFKD", str(value or "")).lower()
    return "".join(ch for ch in text if ch.isalnum())


def _group_base(name: str) -> str:
    base = _alnum(_GENERIC_WORDS.sub("", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name.strip())))
    return base if len(base) >= 4 else _alnum(name)


class Groups:
    """Maps every spelling to one identity.

    Spellings that differ only in case, spaces or punctuation are one group. A
    generic word such as "Group" or "Ransomware" is ignored only when each
    source has exactly one candidate, so names that a source lists separately
    stay separate.
    """

    def __init__(self, names: Dict[str, Iterable[str]]):
        by_base: Dict[str, Dict[str, set]] = defaultdict(lambda: defaultdict(set))
        self.names: Dict[str, Dict[str, List[str]]] = defaultdict(lambda: defaultdict(list))
        for source, values in names.items():
            for name in values:
                key = self._plain(name)
                if key:
                    by_base[_group_base(name)][source].add(key)
        self.same: Dict[str, str] = {}
        for sources in by_base.values():
            keys = sorted({k for found in sources.values() for k in found})
            if len(keys) > 1 and all(len(found) == 1 for found in sources.values()):
                target = min(keys, key=lambda k: (len(k), k))
                self.same.update({k: target for k in keys if k != target})
        self.bases: Dict[str, str] = {}
        for source, values in names.items():
            for name in values:
                key = self.same.get(self._plain(name), self._plain(name))
                if key and name not in self.names[key][source]:
                    self.names[key][source].append(name)
        by_key: Dict[str, set] = defaultdict(set)
        for key in self.names:
            for name in self.spellings(key):
                by_key[_group_base(name)].add(key)
        self.bases = {base: next(iter(keys)) for base, keys in by_key.items() if len(keys) == 1}

    @staticmethod
    def _plain(name: Any) -> str:
        key = _alnum(name)
        return _KNOWN_ALIASES.get(key, key)

    def key(self, name: Any) -> str:
        key = self._plain(name)
        key = self.same.get(key, key)
        # Other collections use names such as "abyss-locker"; one candidate is needed here as well.
        return key if key in self.names else self.bases.get(_group_base(str(name or "")), key)

    def spellings(self, key: str) -> List[str]:
        return list(dict.fromkeys(n for names in self.names.get(key, {}).values() for n in names))

    def display(self, key: str) -> str:
        if key in _DISPLAY:
            return _DISPLAY[key]
        names = self.spellings(key) or [key]
        cased = [n for n in names if n != n.lower()]
        if cased:
            return min(cased, key=len)
        return re.sub(r"[^\W\d_]+", lambda m: m[0].capitalize(), min(names, key=lambda n: (-n.count(" "), len(n))))

    def aliases(self, key: str) -> List[str]:
        shown = _alnum(self.display(key))
        found = {_alnum(n): n for n in self.spellings(key)}
        found.update({alias: "BlackCat" if alias == "blackcat" else alias for alias, target in _KNOWN_ALIASES.items() if target == key and alias in found})
        return [n for k, n in found.items() if k != shown]


# ---- Victims ----
_LEGAL = re.compile(r"[\s,.]+(?:inc|incorporated|llc|ltd|limited|corp|corporation|co|company|gmbh|ag|sa|spa|srl|bv|nv|plc|pty|llp|lp|sas|sl|kg|oy|ab|as)\.?$", re.I)
_DOMAIN = re.compile(r"(?:https?://)?(?:www\.)?((?:[a-z0-9-]+\.)+[a-z]{2,24})/?", re.I)


def _name_key(name: str) -> str:
    text = name.strip()
    for _ in range(3):
        text = _LEGAL.sub("", text)
    return _alnum(text)


def _domain(value: Any) -> str:
    match = _DOMAIN.fullmatch(str(value or "").strip())
    return match[1].lower() if match else ""


def _hidden(name: str) -> bool:
    """Names that the group censored cannot identify a victim."""
    return bool(re.search(r"[*_]{2,}|\?{2,}|#\s*\d+\s*$|^(?:company|deleted|unknown|redacted|victim)\b", name, re.I))


def _day(value: Any) -> str:
    when = rm._parse_date(value)
    return when.date().isoformat() if when else ""


def _observation(raw: Dict[str, Any], source: str) -> Optional[Dict[str, Any]]:
    row = rm.normalize_victim(raw, source)
    if not row.get("name") or not row.get("group"):
        return None
    code, name, region = country_of(raw.get("country") or raw.get("country_code"))
    press = raw.get("press")
    press = press.get("link") or press.get("url") or "" if isinstance(press, dict) else str(press or "")
    stealer = raw.get("infostealer")
    clean = lambda v: "" if str(v or "").strip().lower() in _UNKNOWN else str(v).strip()
    reported = row["discovered_at"] or row["published_at"]
    return {
        "source": source, "id": row["raw_provider_id"], "name": row["name"], "group": row["group"], "reported_at": reported,
        "attack_at": row["attack_at"], "domain": _domain(row["website"]) or _domain(row["name"]), "country_code": code, "country": name, "region": region,
        "sector": sector_of(raw.get("activity") or raw.get("sector")), "description": clean(row["description"])[:1500],
        "url": row["permalink"] if "ransomware.live/" in row["permalink"] else "", "screenshot": clean(row["screenshot"]), "press": clean(press),
        "infostealer": bool(stealer) and str(stealer).lower() not in _UNKNOWN, "data_size": clean(raw.get("data_size")),
    }


def _evidence(observations: List[Dict[str, Any]]) -> List[str]:
    kinds = (("screenshot", "Leak page screenshot"), ("press", "Press report"), ("infostealer", "Infostealer data"))
    return [label for field, label in kinds if any(o[field] for o in observations)]


def _record(observations: List[Dict[str, Any]], groups: Groups) -> Dict[str, Any]:
    observations = sorted(observations, key=lambda o: (o["reported_at"] or "9999", o["source"]))
    first = lambda field: next((o[field] for o in observations if o[field]), "")
    located = next((o for o in observations if o["country_code"] or o["country"]), {})
    # RansomLook watches the leak sites and names the site; Ransomware.live is used when RansomLook has no record.
    lead = next((o for o in observations if o["source"] == RL), observations[0])
    key = groups.key(lead["group"])
    named = list(dict.fromkeys(groups.key(o["group"]) for o in observations))
    conflicts = [{"field": "Group", "values": [{"source": o["source"], "value": groups.display(groups.key(o["group"]))} for o in observations]}] if len(named) > 1 else []
    for field, label in (("country", "Country"), ("sector", "Sector")):
        values = {o[field] for o in observations if o[field]}
        if len(values) > 1:
            conflicts.append({"field": label, "values": [{"source": o["source"], "value": o[field]} for o in observations if o[field]]})
    name = max((o["name"] for o in observations if o["source"] == lead["source"]), key=len)
    if _domain(name):  # an organization name says more than its address
        name = next((o["name"] for o in observations if not _domain(o["name"])), name)
    return {
        "id": hashlib.sha1("|".join([key, _name_key(name), observations[0]["reported_at"][:10]]).encode()).hexdigest()[:16],
        "name": name, "domain": first("domain"), "group": groups.display(key), "group_key": key,
        "group_keys": named, "country": located.get("country", ""), "country_code": located.get("country_code", ""), "region": located.get("region", ""),
        "sector": first("sector"), "reported_at": observations[0]["reported_at"], "attack_at": first("attack_at"), "description": first("description"),
        "evidence": _evidence(observations), "sources": list(dict.fromkeys(o["source"] for o in observations)), "conflicts": conflicts, "observations": observations,
    }


def consolidate(observations: List[Dict[str, Any]], groups: Groups) -> List[Dict[str, Any]]:
    """One record for each claimed victim.

    The same group, the same organization name or web address and dates close to
    each other make one claim. A later claim against the same victim is a new
    record. Reports that name different groups are joined only when each comes
    from another source within a few days; the disagreement stays visible.
    """
    def days_apart(a: Dict[str, Any], b: Dict[str, Any]) -> float:
        one, two = rm._parse_date(a["reported_at"]), rm._parse_date(b["reported_at"])
        return abs((one - two).total_seconds()) / 86400 if one and two else 9999

    clusters: List[List[Dict[str, Any]]] = []
    index: Dict[Tuple[str, str], List[int]] = defaultdict(list)
    for item in sorted(observations, key=lambda o: o["reported_at"] or ""):
        group = groups.key(item["group"])
        name = item["name"].strip().lower() if _hidden(item["name"]) else _name_key(item["name"]) or item["name"].strip().lower()
        keys = [(group, f"n:{name}")] + ([(group, f"d:{item['domain']}")] if item["domain"] else [])
        # A source that lists two names for one website means two claims, so a website alone only joins different sources.
        match = next((i for k in keys for i in reversed(index[k]) if days_apart(clusters[i][-1], item) <= SAME_CLAIM_DAYS
                      and (k[1].startswith("n:") or item["source"] not in {o["source"] for o in clusters[i]})), None)
        if match is None:
            match = len(clusters)
            clusters.append([])
        clusters[match].append(item)
        for k in keys:
            if match not in index[k][-3:]:
                index[k].append(match)

    # Reports with different group names.
    single: Dict[str, List[int]] = defaultdict(list)
    for i, cluster in enumerate(clusters):
        if len({o["source"] for o in cluster}) == 1 and not _hidden(cluster[0]["name"]):
            for k in {_name_key(cluster[0]["name"]), cluster[0]["domain"]} - {""}:
                if len(k) >= 6:
                    single[k].append(i)
    gone = set()
    for candidates in single.values():
        candidates = [i for i in candidates if i not in gone and clusters[i]]
        if len(candidates) == 2:
            a, b = (clusters[i] for i in candidates)
            if a[0]["source"] != b[0]["source"] and len({o["source"] for o in a + b}) == 2 and days_apart(a[0], b[0]) <= CONFLICT_DAYS:
                a.extend(b)
                gone.add(candidates[1])
    records = [_record(cluster, groups) for i, cluster in enumerate(clusters) if i not in gone]
    return sorted(records, key=lambda r: (r["reported_at"], r["name"]), reverse=True)


# ---- Loading ----
def _folder(scope: str) -> str:
    return os.path.join(rm.RESTRICTED, scope) if scope else "providers"


def _saved(provider: str, path: str, params: Optional[Dict[str, Any]] = None, kind: str = "json", scope: str = "") -> Tuple[Any, str]:
    """The saved answer. API-PRO answers exist only for the scope that asked."""
    if provider == RW and not scope:
        return None, ""
    snapshot_id = rm._snapshot_identity(kind, provider, path, params or {})
    if scope and not may_cache_on_disk():
        envelope = _MEMORY.get(scope, {}).get(snapshot_id) or {}
    else:
        envelope = rm._load_snapshot(_folder(scope), snapshot_id) or {}
    return envelope.get("data"), envelope.get("fetched_at", "")


def _keep(provider: str, path: str, params: Dict[str, Any], data: Any, kind: str = "json", scope: str = "") -> str:
    """Saves complete lists once instead of one copy for each day."""
    snapshot_id, fetched = rm._snapshot_identity(kind, provider, path, params), rm._utc_text()
    if provider == RW and not scope:
        return fetched
    envelope = {"version": 1, "kind": kind, "provider": provider, "path": path, "params": params, "fetched_at": fetched, "data": data}
    if scope and not may_cache_on_disk():
        _MEMORY.setdefault(scope, {})[snapshot_id] = envelope
    else:
        with rm._SNAPSHOT_LOCK:
            rm._atomic_json_write(rm._snapshot_paths(_folder(scope), snapshot_id)[0], envelope)
    return fetched


def _age(stamp: str) -> float:
    when = rm._parse_date(stamp)
    return (rm._now() - when).total_seconds() if when else float("inf")


_MESSAGES = ((("auth_error",), "Ransomware.live refused the API key or your plan does not include this data. Check the key in Settings."), (("rate_limited",), "The request limit was reached."), (("timeout",), "The source did not answer in time."), (("missing_key",), "Add a Ransomware.live API key in Settings."))


def _problem(data: Any) -> Dict[str, Any]:
    """A readable reason, without the raw provider error."""
    flags = data if isinstance(data, dict) else {}
    return {"missing_key": bool(flags.get("missing_key")), "auth_error": bool(flags.get("auth_error")), "message": next((text for names, text in _MESSAGES if any(flags.get(n) for n in names)), "The source did not answer.")}


def _failed(data: Any) -> bool:
    return isinstance(data, dict) and (data.get("status") == "error" or bool(data.get("error")))


def _request(base: str, path: str, params: Optional[Dict[str, Any]] = None, key: str = "", timeout: int = 40) -> Any:
    headers = {"Accept": "application/json", "User-Agent": rm.USER_AGENT, **({"X-API-KEY": key} if key else {})}
    try:
        response = requests.get(f"{base}{path}", params=params or {}, headers=headers, timeout=timeout)
    except requests.exceptions.Timeout:
        return {"error": True, "timeout": True}
    except requests.exceptions.RequestException:
        return {"error": True}
    if response.status_code == 200:
        try:
            return response.json()
        except ValueError:
            return {"error": True}
    return {"error": True, "auth_error": response.status_code in {401, 403}, "rate_limited": response.status_code == 429, "not_found": response.status_code == 404}


def _status(name: str, ok: bool, fetched: str, records: int, problem: Any = None, unit: str = "records", detail: str = "") -> Dict[str, Any]:
    out = {"provider": name, "status": "ok" if ok else "snapshot" if records else "error", "fetched_at": fetched, "records": records, "unit": unit, "message": detail}
    if not ok:
        reason = _problem(problem)
        out.update(missing_key=reason["missing_key"], auth_error=reason["auth_error"], message=reason["message"] + (" Saved data is shown." if records else ""))
        if reason["missing_key"] and not records:
            out["status"] = "not_configured"
    return out


def _load_posts(force: bool, offline: bool = False) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """All RansomLook claims. The full list is loaded daily, new claims in between."""
    data, fetched = _saved(RL, "/posts/all")
    posts: List[Dict[str, Any]] = data if isinstance(data, list) else []
    problem = None
    if offline:
        pass
    elif not posts or _age(fetched) > FULL_SECONDS:
        fresh = _request(rm.RANSOMLOOK_BASE, "/posts", {"days": ALL_DAYS}, timeout=60)
        rows = [] if _failed(fresh) else [p for p in rm._listify(fresh) if isinstance(p, dict) and p.get("post_title")]
        if len(rows) >= len(posts) * 0.5 and rows:  # a much shorter list is an incomplete answer
            posts, problem = rows, None
            fetched = _keep(RL, "/posts/all", {}, posts)
        else:
            problem = fresh if _failed(fresh) else {"error": True}
    elif force or _age(fetched) > FRESH_SECONDS:
        fresh = _request(rm.RANSOMLOOK_BASE, "/posts", {"days": max(7, int(_age(fetched) / 86400) + 2)})
        if _failed(fresh):
            problem = fresh
        else:
            known = {(p.get("group_name"), p.get("post_title"), str(p.get("discovered"))) for p in posts}
            added = [p for p in rm._listify(fresh) if isinstance(p, dict) and p.get("post_title") and (p.get("group_name"), p.get("post_title"), str(p.get("discovered"))) not in known]
            posts = posts + added
            _STATE["posts_checked"] = rm._utc_text()
    stamp = max(fetched, _STATE.get("posts_checked", "")) if posts else ""
    return posts, _status(RL, problem is None and bool(posts), stamp, len(posts), problem, "claims")


_RW_FIELDS = ("id", "victim", "post_title", "name", "group", "group_name", "attackdate", "attack_date", "discovered", "country", "country_code", "activity", "sector", "website", "domain",
              "screenshot", "press", "permalink", "url", "source_url", "description", "data_size", "claim_url")


def _slim(row: Dict[str, Any]) -> Dict[str, Any]:
    out = {k: row[k] for k in _RW_FIELDS if row.get(k)}
    out["infostealer"] = bool(row.get("infostealer"))  # the data itself can name accounts
    return out


def _month(offset: int) -> Dict[str, str]:
    today = rm._now().date()
    index = today.year * 12 + today.month - 1 - offset
    return {"year": str(index // 12), "month": f"{index % 12 + 1:02d}"}


def _month_final(params: Dict[str, str], fetched: str) -> bool:
    """A month that was loaded after it had ended for a week does not change any more."""
    year, month = int(params["year"]), int(params["month"])
    end = datetime(year + month // 12, month % 12 + 1, 1, tzinfo=timezone.utc)
    when = rm._parse_date(fetched)
    return bool(when and when > end + timedelta(days=7))


def _fetch_month(params: Dict[str, str], acc: Access) -> Any:
    data = _request(rm.RWLIVE_PRO_BASE, "/victims/", params, acc.key, timeout=60)
    if not _failed(data):
        _keep(RW, "/victims/month", params, [_slim(v) for v in rm._listify(data) if isinstance(v, dict)], scope=acc.scope)
    return data


def _load_live(force: bool, acc: Access, offline: bool = False) -> Tuple[List[Dict[str, Any]], Dict[str, Any], bool]:
    """Ransomware.live claims of this access: whole months and the newest claims."""
    problem: Any = None if acc.key else {"missing_key": True}
    key = "" if offline else acc.key
    recent, recent_at = _saved(RW, "/victims/recent", scope=acc.scope)
    if key and (force or _age(recent_at) > FRESH_SECONDS):
        fresh = _request(rm.RWLIVE_PRO_BASE, "/victims/recent", {"order": "discovered"}, key)
        if _failed(fresh):
            problem = fresh
        else:
            recent = [_slim(v) for v in rm._listify(fresh) if isinstance(v, dict)]
            recent_at = _keep(RW, "/victims/recent", {}, recent, scope=acc.scope)
    rows, missing = list(recent or []), False
    for offset in range(MONTHS):
        params = _month(offset)
        data, fetched = _saved(RW, "/victims/month", params, scope=acc.scope)
        wanted = not _month_final(params, fetched) and _age(fetched) > FULL_SECONDS
        if key and wanted and problem is None and offset < 2:
            fresh = _fetch_month(params, acc)
            if _failed(fresh):
                problem = fresh
            else:
                data, fetched = _saved(RW, "/victims/month", params, scope=acc.scope)
        elif wanted and offset >= 2:
            missing = True
        rows.extend(data or [])
        recent_at = max(recent_at, fetched)
    if _problem(problem)["auth_error"]:  # saved records end with the access
        forget(acc.scope)
        _DENIED.add(acc.scope)
        rows, recent_at = [], ""
    elif key and problem is None:
        _DENIED.discard(acc.scope)
    unique: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        unique.setdefault(str(row.get("id") or f"{row.get('victim') or row.get('name')}|{row.get('group')}"), row)
    status = _status(RW, problem is None, recent_at, len(unique), problem, "claims")
    if acc.key:
        status.update(restricted=True, access="shared" if acc.shared else "own")
    return list(unique.values()), status, bool(key and missing and problem is None)


def _load_names(force: bool, acc: Access, offline: bool = False) -> Tuple[List[str], List[Dict[str, Any]]]:
    out = []
    for provider, base, use in ((RL, rm.RANSOMLOOK_BASE, True), (RW, rm.RWLIVE_PRO_BASE, bool(acc.key))):
        scope = acc.scope if provider == RW else ""
        data, fetched = _saved(provider, "/groups", scope=scope)
        if use and not offline and (force or _age(fetched) > FULL_SECONDS):
            fresh = _request(base, "/groups", key=acc.key if provider == RW else "")
            if not _failed(fresh):
                # The answer of Ransomware.live repeats the account name of the key owner.
                data = fresh if isinstance(fresh, list) else {"groups": rm._listify(fresh)}
                _keep(provider, "/groups", {}, data, scope=scope)
            elif _problem(fresh)["auth_error"]:
                data = None
        out.append([g for g in rm._listify(data) if g])
    return [g if isinstance(g, str) else rm._safe_text(g) for g in out[0]], [g for g in out[1] if isinstance(g, dict)]


def _build(force: bool, acc: Access, offline: bool = False) -> Dict[str, Any]:
    with ThreadPoolExecutor(max_workers=3) as pool:
        posts_job, live_job, names_job = pool.submit(_load_posts, force, offline), pool.submit(_load_live, force, acc, offline), pool.submit(_load_names, force, acc, offline)
        (posts, posts_status), (live, live_status, backfill), (rl_names, rw_groups) = posts_job.result(), live_job.result(), names_job.result()
    if live_status.get("auth_error"):
        rw_groups = []
        forget(acc.scope)  # also the list of groups that arrived at the same time
    observations = [o for o in (_observation(p, RL) for p in posts) if o] + [o for o in (_observation(v, RW) for v in live) if o]
    names = {RL: list(dict.fromkeys([*rl_names, *(o["group"] for o in observations if o["source"] == RL)])),
             RW: list(dict.fromkeys([*(rm._safe_text(g.get("group") or g.get("name")) for g in rw_groups), *(o["group"] for o in observations if o["source"] == RW)]))}
    groups = Groups({source: [n for n in found if n] for source, found in names.items()})
    victims = consolidate(observations, groups)
    live_dates = sorted(o["reported_at"][:10] for o in observations if o["source"] == RW and o["reported_at"])
    return {"victims": victims, "groups": groups, "group_rows": _group_rows(victims, groups, rw_groups, bool(posts)), "sources": [posts_status, live_status], "built": time.time(),
            "live_since": live_dates[0] if live_dates else "", "backfill": backfill}


def _remember_set(scope: str, data: Dict[str, Any]) -> Dict[str, Any]:
    _SETS.pop(scope, None)
    _SETS[scope] = data
    _STORED.pop(scope, None)
    for old in [s for s in _SETS if s][:-MOST_SETS]:  # the public set always stays
        _SETS.pop(old, None)
        _MEMORY.pop(old, None)
    return data


def dataset(force: bool = False, key: Any = "") -> Dict[str, Any]:
    acc = access(key)
    current = _SETS.get(acc.scope)
    if current and not force:
        age = time.time() - current["built"]
        if age < FRESH_SECONDS:
            return current
        if age < FULL_SECONDS / 4:  # answer now, update for the next request
            if not _UPDATING.locked():
                threading.Thread(target=_update, args=(acc,), name="ransomware-update", daemon=True).start()
            return current
    with _LOCK:
        if not force and _SETS.get(acc.scope) is not current:
            return _SETS[acc.scope]  # another request loaded it while this one waited
        fresh = _remember_set(acc.scope, _build(force, acc))
    if fresh["backfill"]:
        threading.Thread(target=_load_older_months, args=(acc,), name="ransomware-history", daemon=True).start()
    return fresh


def stored_claims(key: Any = None) -> List[Dict[str, Any]]:
    """Claims that are already on this computer. Sends no request.

    Without `key` the caller saves or shows the claims for everybody, so it gets only what this deployment may save."""
    acc = storable_access() if key is None else access(key)
    if acc.scope in _SETS:
        return _SETS[acc.scope]["victims"]
    stamps = (rm.SNAPSHOT_DIR, _saved_at(RL, "/posts/all"), _saved_at(RW, "/victims/recent", acc.scope))
    known = _STORED.get(acc.scope)
    if not known or known[0] != stamps:
        known = _STORED[acc.scope] = (stamps, _build(False, acc, offline=True)["victims"])
    return known[1]


def _saved_at(provider: str, path: str, scope: str = "") -> float:
    if provider == RW and (not scope or not may_cache_on_disk()):
        return 0
    try:
        return os.path.getmtime(rm._snapshot_paths(_folder(scope), rm._snapshot_identity("json", provider, path, {}))[0])
    except OSError:
        return 0


def refresh_if_old(key: Any = "") -> None:
    """Waits for the newest claims, where `dataset` would answer with older data first."""
    acc = access(key)
    current = _SETS.get(acc.scope)
    if current and time.time() - current["built"] >= FRESH_SECONDS:
        _update(acc)


def _update(acc: Access) -> None:
    if _UPDATING.acquire(blocking=False):
        try:
            fresh = _build(False, acc)
            if acc.scope in _SETS:  # the access can end while the sources answer
                _remember_set(acc.scope, fresh)
        except Exception:
            logger.exception("Ransomware claims could not be updated")
        finally:
            _UPDATING.release()


def _load_older_months(acc: Access) -> None:
    """Loads the months for the yearly comparison once, after the page has been answered."""
    if not _BACKFILL.acquire(blocking=False):
        return
    try:
        for offset in range(2, MONTHS):
            params = _month(offset)
            if acc.scope not in _SETS:  # the key was replaced or removed
                return
            if not _month_final(params, _saved(RW, "/victims/month", params, scope=acc.scope)[1]) and _failed(_fetch_month(params, acc)):
                break
        with _LOCK:
            if acc.scope in _SETS:
                _remember_set(acc.scope, {**_build(False, acc), "backfill": False})
    except Exception:
        logger.exception("Older ransomware claims could not be loaded")
    finally:
        _BACKFILL.release()


# ---- Periods, coverage and counts ----
def _period(days: Any) -> Dict[str, Any]:
    """Whole days up to now, and the same number of days before them, ending at the same time of day."""
    days = max(1, min(int(days or 30), 366))
    now = rm._now()
    start = (now - timedelta(days=days - 1)).replace(hour=0, minute=0, second=0, microsecond=0)
    span = timedelta(days=days)
    return {"days": days, "start": start, "end": now, "previous_start": start - span, "previous_end": now - span}


def _between(rows: List[Dict[str, Any]], start: datetime, end: datetime) -> List[Dict[str, Any]]:
    low, high = start.isoformat().replace("+00:00", "Z"), end.isoformat().replace("+00:00", "Z")
    return [r for r in rows if low <= r["reported_at"] <= high]


def _shown(period: Dict[str, Any]) -> Dict[str, Any]:
    return {"days": period["days"], "start": period["start"].date().isoformat(), "end": period["end"].date().isoformat(),
            "previous_start": period["previous_start"].date().isoformat(), "previous_end": period["previous_end"].date().isoformat()}


def _coverage(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    known = {"country": sum(bool(r["country"]) for r in rows), "sector": sum(bool(r["sector"]) for r in rows), "evidence": sum(bool(r["evidence"]) for r in rows)}
    return {"total": len(rows), **known, "both_sources": sum(len(r["sources"]) > 1 for r in rows),
            "sources": [{"name": name, "count": sum(name in r["sources"] for r in rows)} for name in (RL, RW)],
            "reports": sum(len(r["observations"]) for r in rows), "conflicts": sum(bool(r["conflicts"]) for r in rows)}


def _ranked(rows: List[Dict[str, Any]], field: str, limit: int = 0) -> List[Dict[str, Any]]:
    counts = Counter(r[field] for r in rows if r[field])
    total = sum(counts.values())
    return [{"name": name, "count": n, "share": n / total} for name, n in counts.most_common(limit or None)]


def _countries(rows: List[Dict[str, Any]], limit: int = 0) -> List[Dict[str, Any]]:
    counts = Counter((r["country_code"], r["country"], r["region"]) for r in rows if r["country"])
    total = sum(counts.values())
    return [{"country_code": code, "name": name, "region": region or "Unknown", "count": n, "share": n / total} for (code, name, region), n in counts.most_common(limit or None)]


def _groups_in(rows: List[Dict[str, Any]], limit: int = 0) -> List[Dict[str, Any]]:
    counts = Counter((r["group_key"], r["group"]) for r in rows)
    return [{"key": key, "name": name, "count": n, "share": n / len(rows)} for (key, name), n in counts.most_common(limit or None)]


def _row(record: Dict[str, Any]) -> Dict[str, Any]:
    return {k: record[k] for k in ("id", "name", "domain", "group", "group_key", "country", "country_code", "region", "sector", "reported_at", "evidence", "sources")} | {"conflict": bool(record["conflicts"])}


def _daily(rows: List[Dict[str, Any]], start: datetime, days: int) -> List[int]:
    counts = Counter(r["reported_at"][:10] for r in rows)
    return [counts.get((start + timedelta(days=i)).date().isoformat(), 0) for i in range(days)]


def _result(data: Dict[str, Any], **content: Any) -> Dict[str, Any]:
    stamps = [s["fetched_at"] for s in data["sources"] if s["fetched_at"]]
    return {"sources": data["sources"], "updated_at": max(stamps, default=""), "live_since": data["live_since"], **content}


# ---- Groups ----
def _group_rows(victims: List[Dict[str, Any]], groups: Groups, rw_groups: List[Dict[str, Any]], posts_loaded: bool) -> Dict[str, Dict[str, Any]]:
    by_group: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for record in victims:
        by_group[record["group_key"]].append(record)
    reported: Dict[str, int] = defaultdict(int)
    alternatives: Dict[str, List[str]] = defaultdict(list)
    for item in rw_groups:
        key = groups.key(item.get("group") or item.get("name"))
        try:
            reported[key] += int(item.get("victims") or 0)
        except (TypeError, ValueError):
            pass
        if item.get("altname"):
            alternatives[key].append(rm._safe_text(item["altname"], 120))
    rows = {}
    for key in set(groups.names) | set(by_group):
        records = by_group.get(key, [])
        names = groups.names.get(key, {})
        dates = [r["reported_at"] for r in records if r["reported_at"]]
        last, first = max(dates, default=""), min(dates, default="")
        counts = {RL: sum(RL in r["sources"] for r in records) if RL in names and posts_loaded else None, RW: reported.get(key) if RW in names and key in reported else None}
        known = [n for n in (len(records) or None, *counts.values()) if n is not None]
        age = _age(last) / 86400
        status = "Unknown" if not last else "Active" if age <= ACTIVE_DAYS else "Quiet" if age <= QUIET_DAYS else "Inactive"
        rows[key] = {"key": key, "name": groups.display(key), "aliases": list({_alnum(a): a for a in [*groups.aliases(key), *alternatives.get(key, [])] if _alnum(a) != _alnum(groups.display(key))}.values()), "status": status, "total": max(known, default=None),
                     "source_counts": counts, "first_seen": first, "last_activity": last, "sources": [s for s in (RL, RW) if s in names]}
    return rows


def _recent_counts(data: Dict[str, Any], period: Dict[str, Any]) -> Counter:
    return Counter(r["group_key"] for r in _between(data["victims"], period["start"], period["end"]))


def _page(rows: List[Any], params: Dict[str, Any], default: int = 25) -> Tuple[List[Any], Dict[str, int]]:
    return rm._paginate(rows, params.get("page") or 1, params.get("page_size") or default)


def _sorted(rows: List[Dict[str, Any]], sort: str, fields: Dict[str, Any], default: str) -> List[Dict[str, Any]]:
    """Sorts by one column. Rows without a value always come last."""
    name, _, direction = (sort or default).rpartition("_")
    if name not in fields:
        name, _, direction = default.rpartition("_")
    value = fields[name] if callable(fields[name]) else (lambda r, f=fields[name]: r.get(f))
    have = [r for r in rows if value(r) not in (None, "", [])]
    rest = [r for r in rows if value(r) in (None, "", [])]
    return sorted(have, key=lambda r: v.lower() if isinstance(v := value(r), str) else v, reverse=direction == "desc") + rest


def groups_page(params: Dict[str, Any]) -> Dict[str, Any]:
    data = dataset(params.get("force_refresh"), params.get("rwlive_key", ""))
    period = _period(params.get("days"))
    recent = _recent_counts(data, period)
    everything = [{**g, "recent": recent.get(g["key"], 0) if g["last_activity"] or g["total"] == 0 else None} for g in data["group_rows"].values()]
    q, status, source = (_text(params, k) for k in ("q", "status", "source"))
    rows = [g for g in everything if (not q or q in " ".join([g["name"], *g["aliases"], *data["groups"].spellings(g["key"])]).lower() or (_alnum(q) and _alnum(q) in g["key"]))
            and (not status or g["status"].lower() == status) and (not source or source in [s.lower() for s in g["sources"]])]
    rows.sort(key=lambda g: (-(g["total"] or 0), g["name"].lower()))
    rows = _sorted(rows, params.get("sort", ""), {"name": "name", "total": "total", "recent": "recent", "last": "last_activity", "status": "status"}, "recent_desc")
    page, pagination = _page(rows, params)
    return _result(data, period=_shown(period), groups=page, pagination=pagination, statuses=dict(Counter(g["status"] for g in everything)), total=len(everything), rules={"active": ACTIVE_DAYS, "quiet": QUIET_DAYS})


def _text(params: Dict[str, Any], name: str) -> str:
    return rm._safe_text(params.get(name), 200).lower()


# ---- Overview, victims, trends, regions ----
def overview_page(params: Dict[str, Any]) -> Dict[str, Any]:
    data = dataset(params.get("force_refresh"), params.get("rwlive_key", ""))
    period = _period(params.get("days"))
    now, before = _between(data["victims"], period["start"], period["end"]), _between(data["victims"], period["previous_start"], period["previous_end"])
    countries, sectors = _countries(now), _ranked(now, "sector")
    return _result(data, period=_shown(period), metrics={"victims": len(now), "previous_victims": len(before), "groups": len({r["group_key"] for r in now}), "new_groups": len(_new_groups(data, period)), "countries": len(countries), "sectors": len(sectors)},
                   coverage=_coverage(now), timeline={"start": _shown(period)["start"], "values": _daily(now, period["start"], period["days"])},
                   countries=countries, groups=_groups_in(now, 10), sectors=sectors, recent=[_row(r) for r in now[:8]])


def _new_groups(data: Dict[str, Any], period: Dict[str, Any]) -> List[Dict[str, Any]]:
    start = period["start"].isoformat().replace("+00:00", "Z")
    return sorted(({k: g[k] for k in ("key", "name", "first_seen", "total")} for g in data["group_rows"].values() if g["first_seen"] and g["first_seen"] >= start), key=lambda g: g["first_seen"], reverse=True)


def _dates(params: Dict[str, Any]) -> Tuple[Dict[str, Any], datetime, datetime, bool]:
    """The chosen dates, or the time range when no dates are chosen."""
    period = _period(params.get("days"))
    low, high = (rm._parse_date(params.get(k)) for k in ("date_from", "date_to"))
    if not low and not high:
        return _shown(period), period["start"], period["end"], False
    start = low or datetime(2019, 1, 1, tzinfo=timezone.utc)
    end = high.replace(hour=23, minute=59, second=59) if high else period["end"]
    return {"start": start.date().isoformat() if low else "", "end": end.date().isoformat()}, start, end, True


def _filter(rows: List[Dict[str, Any]], params: Dict[str, Any], groups: Groups) -> List[Dict[str, Any]]:
    q, region, sector, source, evidence = (_text(params, k) for k in ("q", "region", "sector", "source", "evidence"))
    group = groups.key(params.get("group")) if params.get("group") else ""
    code, name, _ = country_of(params.get("country"))
    out = []
    for r in rows:
        if group and group not in r["group_keys"] or region and r["region"].lower() != region or sector and r["sector"].lower() != sector:
            continue
        if (code or name) and (r["country_code"] != code if code else r["country"].lower() != name.lower()):
            continue
        if source == "both" and len(r["sources"]) < 2 or source and source != "both" and source not in [s.lower() for s in r["sources"]]:
            continue
        if evidence == "yes" and not r["evidence"] or evidence == "no" and r["evidence"]:
            continue
        if q and q not in " ".join([r["name"], r["domain"], r["group"], r["country"], r["sector"], *(f"{o['name']} {o['group']} {o['domain']}" for o in r["observations"])]).lower():
            continue
        out.append(r)
    return out


def victims_page(params: Dict[str, Any]) -> Dict[str, Any]:
    data = dataset(params.get("force_refresh"), params.get("rwlive_key", ""))
    if params.get("id"):
        record = next((r for r in data["victims"] if r["id"] == params["id"]), None)
        if not record:
            raise KeyError("This victim record is not available any more.")
        return _result(data, victim=record)
    shown, start, end, custom = _dates(params)
    rows = _between(data["victims"], start, end)
    facets = {"groups": [{"value": g["key"], "label": g["name"], "count": g["count"]} for g in sorted(_groups_in(rows), key=lambda g: g["name"].lower())],
              "countries": [{"value": c["country_code"] or c["name"], "label": c["name"], "region": c["region"], "count": c["count"]} for c in sorted(_countries(rows), key=lambda c: c["name"])],
              "regions": sorted({r["region"] for r in rows if r["region"]}), "sectors": sorted({r["sector"] for r in rows if r["sector"]})}
    found = _filter(rows, params, data["groups"])
    found = _sorted(found, params.get("sort", ""), {"name": "name", "group": "group", "country": "country", "sector": "sector", "date": "reported_at", "evidence": lambda r: len(r["evidence"]) or None, "sources": lambda r: len(r["sources"])}, "date_desc")
    page, pagination = _page(found, params)
    return _result(data, period={**shown, "custom": custom}, victims=[_row(r) for r in page], pagination=pagination, coverage=_coverage(found), facets=facets)


def trends_page(params: Dict[str, Any]) -> Dict[str, Any]:
    data = dataset(params.get("force_refresh"), params.get("rwlive_key", ""))
    period = _period(params.get("days"))
    now, before = _between(data["victims"], period["start"], period["end"]), _between(data["victims"], period["previous_start"], period["previous_end"])
    current, previous = Counter(r["group_key"] for r in now), Counter(r["group_key"] for r in before)
    everything = [{"key": k, "name": data["groups"].display(k), "current": current[k], "previous": previous[k], "change": current[k] - previous[k],
                   "percent": round((current[k] - previous[k]) / previous[k] * 100, 1) if previous[k] else None} for k in set(current) | set(previous)]
    everything.sort(key=lambda g: (-g["current"], -g["previous"], g["name"].lower()))
    q = _text(params, "q")
    rows = [g for g in everything if not q or q in g["name"].lower() or (_alnum(q) and _alnum(q) in g["key"])]
    rows = _sorted(rows, params.get("sort", ""), {"name": "name", "current": "current", "previous": "previous", "change": "change", "percent": "percent"}, "current_desc")
    page, pagination = _page(rows, params, 15)
    new = _new_groups(data, period)
    return _result(data, period=_shown(period), metrics={"current": len(now), "previous": len(before), "change": len(now) - len(before), "percent": round((len(now) - len(before)) / len(before) * 100, 1) if before else None,
                                                         "active_groups": len(current), "previous_groups": len(previous), "new_groups": len(new)},
                   timeline={"current": _daily(now, period["start"], period["days"]), "previous": _daily(before, period["previous_start"], period["days"])},
                   top=everything[:10], increases=sorted((g for g in everything if g["change"] > 0), key=lambda g: -g["change"])[:6], decreases=sorted((g for g in everything if g["change"] < 0), key=lambda g: g["change"])[:6],
                   new_groups=new[:10], countries=_countries(now, 5), sectors=_ranked(now, "sector", 5), coverage=_coverage(now), previous_coverage=_coverage(before), groups=page, pagination=pagination)


def regions_page(params: Dict[str, Any]) -> Dict[str, Any]:
    data = dataset(params.get("force_refresh"), params.get("rwlive_key", ""))
    period = _period(params.get("days"))
    rows = _between(data["victims"], period["start"], period["end"])
    countries, located = _countries(rows), [r for r in rows if r["region"]]
    selected = None
    if params.get("country") or params.get("region"):
        code, name, region = country_of(params.get("country"))
        region = region if params.get("country") else next((r["region"] for r in rows if r["region"].lower() == _text(params, "region")), params.get("region"))
        inside = _filter(rows, {k: params.get(k) for k in ("country", "region")}, data["groups"])
        selected = {"country_code": code, "country": name, "region": region, "total": len(inside), "share": len(inside) / max(1, sum(c["count"] for c in countries)), "groups": _groups_in(inside, 6), "sectors": _ranked(inside, "sector", 6),
                    "recent": [_row(r) for r in inside[:6]], "coverage": _coverage(inside)}
    return _result(data, period=_shown(period), countries=countries, regions=_ranked(located, "region"), coverage=_coverage(rows), selected=selected)


# ---- Group dossier ----
def _group_detail(key: str, data: Dict[str, Any], api_key: Any, force: bool) -> Dict[str, Any]:
    """Text, sites and techniques that only the group pages of the sources contain."""
    out: Dict[str, Any] = {"descriptions": [], "infrastructure": [], "ttps": [], "vulnerabilities": [], "tools": [], "links": [], "checked": []}
    acc, names = access(api_key), data["groups"].names.get(key, {})
    for name in names.get(RL, [])[:3]:
        path = f"/group/{urllib.parse.quote(name, safe='')}"
        saved, fetched = _saved(RL, f"{path}#profile")
        if force or _age(fetched) > FULL_SECONDS:
            fresh = _request(rm.RANSOMLOOK_BASE, path, timeout=30)
            if not _failed(fresh) and isinstance(fresh, list) and fresh and isinstance(fresh[0], dict):
                saved = {k: fresh[0].get(k) for k in ("meta", "profile", "raas", "private")} | {"locations": [{k: v for k, v in loc.items() if k in {"slug", "fqdn", "title", "available", "updated", "lastscrape", "type", "chat", "fs", "admin"}} for loc in fresh[0].get("locations") or [] if isinstance(loc, dict)]}
                fetched = _keep(RL, f"{path}#profile", {}, saved)
        if isinstance(saved, dict):
            if rm._safe_text(saved.get("meta")):
                out["descriptions"].append({"source": RL, "text": rm._safe_text(saved["meta"], 6000)})
            out["infrastructure"] += [rm.normalize_infrastructure(loc, name, RL) for loc in saved.get("locations") or []]
            out["links"] += [{"source": RL, "title": u, "url": u} for u in (saved.get("profile") or []) if str(u).startswith("https://")]
        out["links"].append({"source": RL, "title": f"RansomLook: {name}", "url": f"https://www.ransomlook.io/group/{urllib.parse.quote(name)}"})
        out["checked"].append({"source": RL, "fetched_at": fetched, "ok": isinstance(saved, dict)})
    for name in names.get(RW, [])[:2]:
        slug = urllib.parse.quote(name.lower(), safe="")
        saved, fetched = _saved(RW, f"/groups/{slug}", scope=acc.scope)
        if acc.key and (force or _age(fetched) > FULL_SECONDS):
            fresh = rm.query_ransomware_live_group(name.lower(), acc.key) if rm.query_ransomware_live_group else {"error": True}
            if isinstance(fresh, dict) and not fresh.get("error") and fresh.get("groups"):
                saved = {k: fresh["groups"][0].get(k) for k in ("description", "infrastructure", "ttps", "vulnerabilities", "tools")}
                fetched = _keep(RW, f"/groups/{slug}", {}, saved, scope=acc.scope)
            elif _problem(fresh)["auth_error"]:
                saved, fetched = None, _keep(RW, f"/groups/{slug}", {}, None, scope=acc.scope)
        if isinstance(saved, dict):
            if rm._safe_text(saved.get("description")):
                out["descriptions"].append({"source": RW, "text": rm._safe_text(saved["description"], 6000)})
            for site in saved.get("infrastructure") or []:
                if isinstance(site, dict) and site.get("value"):
                    out["infrastructure"].append(rm.normalize_infrastructure({**site, "address": site["value"]}, name, RW))
            out["ttps"] += saved.get("ttps") or []
            out["vulnerabilities"] += saved.get("vulnerabilities") or []
            raw_tools = saved.get("tools")
            if isinstance(raw_tools, list):
                for entry in raw_tools:
                    if isinstance(entry, dict):
                        out["tools"].append({**entry, "source": RW})
                    elif isinstance(entry, str) and entry.strip():
                        out["tools"].append({"name": entry.strip(), "source": RW})
            elif isinstance(raw_tools, dict):
                for cat, names_list in raw_tools.items():
                    if isinstance(names_list, list):
                        for tool_name in names_list:
                            if str(tool_name or "").strip():
                                out["tools"].append({"name": str(tool_name).strip(), "category": str(cat), "source": RW})
        out["links"].append({"source": RW, "title": f"Ransomware.live: {name}", "url": f"https://www.ransomware.live/group/{slug}"})
        out["checked"].append({"source": RW, "fetched_at": fetched, "ok": isinstance(saved, dict)})
    sites: Dict[str, Dict[str, Any]] = {}
    for site in out["infrastructure"]:
        if site and site["address"]:
            known = sites.setdefault(site["address"].rstrip("/").lower(), site)
            known["sources"] = rm._merge_sources(known["sources"], site["source"])
            if known["status"] == "UNKNOWN":
                known["status"] = site["status"]
    out["infrastructure"] = sorted(sites.values(), key=lambda s: ({"ACTIVE": 0, "INACTIVE": 1}.get(s["status"], 2), s["address"]))
    return out


def group_profile(params: Dict[str, Any]) -> Dict[str, Any]:
    api_key = access(params.get("rwlive_key", ""))
    data = dataset(False, api_key)
    key = data["groups"].key(params.get("group") or params.get("q"))
    group = data["group_rows"].get(key)
    if not group:
        raise KeyError("No source lists this ransomware group.")
    period = _period(params.get("days"))
    records = [r for r in data["victims"] if key in r["group_keys"]]
    recent = _between(records, period["start"], period["end"])
    months = [_month(i) for i in range(23, -1, -1)]
    by_month = Counter(r["reported_at"][:7] for r in records)
    detail = _group_detail(key, data, api_key, bool(params.get("force_refresh")))
    notes = [n for n in notes_dataset()["notes"] if key in {data["groups"].key(g) for g in n["groups"]}]
    wallet_data = wallets_dataset(wait=False, names=data["groups"])
    wallets = [w for w in wallet_data["wallets"] if key in w["group_keys"]]
    try:
        import cti_query as cti_q
        cti_found = cti_q.query_cti_articles(group["name"], limit=8)
        cti_mentions = {"total": cti_found.get("total", 0), "articles": [
            {"id": a["id"], "title": a["title"], "source": a.get("source", ""), "published": a.get("published", "")}
            for a in (cti_found.get("results") or [])[:8]
        ]}
    except Exception:
        cti_mentions = {"total": 0, "articles": []}
    return _result(data, period=_shown(period), group={**group, "recent": len(recent)}, spellings={s: names for s, names in data["groups"].names.get(key, {}).items()}, **detail,
                   timeline={"months": [f"{m['year']}-{m['month']}" for m in months], "values": [by_month.get(f"{m['year']}-{m['month']}", 0) for m in months]},
                   countries=_countries(records, 10), sectors=_ranked(records, "sector", 10), coverage=_coverage(records), victims=[_row(r) for r in records[:10]],
                   notes=[_note_row(n, data["groups"]) for n in notes[:20]], note_count=len(notes), wallets=wallets[:10], wallet_count=len(wallets),
                   wallets_loaded=bool(wallet_data.get("loaded", True)), cti_mentions=cti_mentions,
                   rules={"active": ACTIVE_DAYS, "quiet": QUIET_DAYS})


# ---- Ransom notes ----
_NOTE_LIMIT = 200_000
_NOTE_SKIP = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".pdf", ".zip", ".7z", ".rar", ".exe", ".dll")


def _note_text(value: Any) -> str:
    """The note as published. Spaces and drawings are kept; only characters that no viewer can show are removed."""
    text = value.decode("utf-8", "replace") if isinstance(value, bytes) else str(value or "")
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "").strip("\n")[:_NOTE_LIMIT]


def _threatlabz_archive(force: bool) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """The public collection as one download. It is read in memory; nothing is unpacked or run."""
    data, fetched = _saved(TL, "/archive")
    problem = None
    if force and _age(fetched) > 3600 or not data or _age(fetched) > FULL_SECONDS:
        url = f"https://codeload.github.com/{rm.THREATLABZ_NOTES_REPO}/tar.gz/refs/heads/{urllib.parse.quote(rm.THREATLABZ_NOTES_BRANCH)}"
        try:
            with requests.get(url, headers={"User-Agent": rm.USER_AGENT}, timeout=40, stream=True) as response:
                response.raise_for_status()
                body = response.raw.read(40_000_001, decode_content=False)
            if len(body) > 40_000_000:
                raise ValueError("archive too large")
            rows = []
            with tarfile.open(fileobj=io.BytesIO(body), mode="r:gz") as archive:
                for member in archive:
                    path = member.name.split("/", 1)[-1]
                    if member.isfile() and 0 < member.size <= 1_000_000 and path.count("/") >= 1 and not path.startswith(".") and not path.lower().endswith(_NOTE_SKIP):
                        raw = archive.extractfile(member).read()
                        encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"
                        rows.append({"path": path, "text": _note_text(raw.decode(encoding, "replace")), "size": member.size})
            if rows:
                data, fetched = rows, _keep(TL, "/archive", {}, rows)
        except (requests.exceptions.RequestException, tarfile.TarError, ValueError, OSError) as exc:
            logger.warning("ThreatLabz notes were not loaded: %s", type(exc).__name__)
            problem = {"error": True}
    rows = data or []
    return rows, _status(TL, problem is None and bool(rows), fetched, len(rows), problem, "notes")


def _note(identity: str, filename: str, group: str, text: str, source: str, **more: Any) -> Dict[str, Any]:
    return {"id": identity, "filename": filename, "filenames": [filename], "groups": [group] if group else [], "content": text, "sources": [source], "is_custom": False, "date": "", "references": [], "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest() if text else "", "size": len(text.encode("utf-8")), **more}


def notes_dataset(force: bool = False) -> Dict[str, Any]:
    with _LOCK:
        cached = _STATE.get("notes")
        if not cached or force or time.time() - cached["built"] > FRESH_SECONDS:
            recent, fetched = _saved(RL, "/notes/recent", {"number": 1000})
            problem = None
            if force or _age(fetched) > FULL_SECONDS:
                fresh = _request(rm.RANSOMLOOK_BASE, "/notes/recent", {"number": 1000})
                if _failed(fresh):
                    problem = fresh
                else:
                    known = {n.get("id"): n for n in rm._listify(recent) if isinstance(n, dict)}  # the source returns only the newest notes
                    known.update({n["id"]: n for n in rm._listify(fresh) if isinstance(n, dict) and n.get("id")})
                    recent = list(known.values())
                    fetched = _keep(RL, "/notes/recent", {"number": 1000}, recent)
            rl = [n for n in rm._listify(recent) if isinstance(n, dict) and (n.get("title") or n.get("content"))]
            archive, archive_status = _threatlabz_archive(force)
            rows = []
            for n in rl:
                groups = [rm._safe_text(g, 160) for g in n.get("groups") or [] if g] or [""]
                note = _note(f"rl:{n.get('id')}", rm._safe_text(n.get("title"), 400) or "Untitled", groups[0], _note_text(n.get("content")), RL, date=rm._date_text(n.get("updated_at")), date_kind="Updated at the source")
                note["groups"] = [g for g in groups if g]
                note["references"] = [{"source": RL, "url": f"https://www.ransomlook.io/group/{urllib.parse.quote(g)}", "title": f"RansomLook: {g}"} for g in note["groups"][:3]]
                rows.append(note)
            for n in archive:
                group, filename = n["path"].split("/", 1)
                rows.append(_note(f"tl:{hashlib.sha1(n['path'].encode()).hexdigest()[:16]}", filename, group, n["text"], TL, references=[{"source": TL, "url": rm._github_blob_url(n["path"]), "title": f"ThreatLabz: {n['path']}"}]))
            merged: Dict[str, Dict[str, Any]] = {}
            for note in rows:
                same = merged.setdefault(note["sha256"] or note["id"], note)
                if same is not note:  # identical text: one artifact, every name, group and source kept
                    for field in ("filenames", "groups", "sources"):
                        same[field] = list(dict.fromkeys([*same[field], *note[field]]))
                    same["references"] += note["references"]
                    if not same["date"] and note["date"]:
                        same["date"], same["date_kind"] = note["date"], note.get("date_kind", "")
            cached = {"notes": list(merged.values()), "sources": [_status(RL, problem is None and bool(rl), fetched, len(rl), problem, "notes"), archive_status], "copies": len(rows) - len(merged), "built": time.time()}
            _STATE["notes"] = cached
    own, status = [], {"provider": OWN, "status": "ok", "fetched_at": "", "records": 0, "unit": "notes", "message": ""}
    if rm.ransom_notes_db:
        try:
            for n in rm.ransom_notes_db.get_all_custom_notes_for_monitor():
                stamp = datetime.fromtimestamp(n["created_at"], timezone.utc).isoformat() if n.get("created_at") else n["discovered_at"]
                own.append(_note(n["id"], n["filename"], n["group"], n["note"], OWN, is_custom=True, date=stamp, date_kind="Added to MANTIS", custom={k: n.get(k) for k in ("family", "contact_email", "contact_onion", "contact_matrix", "ransom_amount", "crypto_wallet", "analyst_notes", "tags", "discovered_at", "updated_at", "author")}))
            status["records"] = len(own)
        except Exception:
            logger.exception("Saved ransom notes could not be read")
            status.update(status="error", message="Your saved notes could not be read.")
    return {"notes": own + cached["notes"], "sources": [*cached["sources"], status], "copies": cached["copies"]}


def _note_row(note: Dict[str, Any], names: Groups) -> Dict[str, Any]:
    groups = list({names.key(g): names.display(names.key(g)) if names.names.get(names.key(g)) else g for g in note["groups"]}.items())
    out = {k: v for k, v in note.items() if k not in {"content", "groups"}}
    return {**out, "groups": [{"key": k, "name": n, "listed": k in names.names} for k, n in groups], "preview": re.sub(r"\s+", " ", note["content"]).strip()[:240]}


def notes_page(params: Dict[str, Any]) -> Dict[str, Any]:
    claims = dataset(False, params.get("rwlive_key", ""))
    found = notes_dataset(bool(params.get("force_refresh")))
    if params.get("id"):
        note = next((n for n in found["notes"] if n["id"] == params["id"]), None)
        if not note:
            raise KeyError("This ransom note is not available any more.")
        same = {_alnum(n) for n in note["filenames"]}
        key = {claims["groups"].key(g) for g in note["groups"]}
        variants = [_note_row(n, claims["groups"]) for n in found["notes"] if n is not note and key & {claims["groups"].key(g) for g in n["groups"]} and same & {_alnum(f) for f in n["filenames"]}]
        return {"sources": found["sources"], "note": {**_note_row(note, claims["groups"]), "content": note["content"]}, "variants": variants[:10]}
    q, source = _text(params, "q"), _text(params, "source")
    group = claims["groups"].key(params.get("group")) if params.get("group") else ""
    rows = [_note_row(n, claims["groups"]) for n in found["notes"] if (not source or source in [s.lower() for s in n["sources"]]) and (not group or group in {claims["groups"].key(g) for g in n["groups"]})
            and (not q or q in " ".join([*n["filenames"], *n["groups"], *(claims["groups"].display(claims["groups"].key(g)) for g in n["groups"]), n["content"], *(str(v) for v in (n.get("custom") or {}).values())]).lower())]
    facets = Counter((g["key"], g["name"]) for n in found["notes"] for g in _note_row(n, claims["groups"])["groups"])
    rows = _sorted(rows, params.get("sort", ""), {"name": "filename", "group": lambda n: n["groups"][0]["name"] if n["groups"] else "", "source": lambda n: n["sources"][0], "date": "date"}, "date_desc")
    page, pagination = _page(rows, params)
    return {"sources": found["sources"], "notes": page, "pagination": pagination, "total": len(found["notes"]), "copies": found["copies"], "updated_at": max((s["fetched_at"] for s in found["sources"]), default=""),
            "facets": {"groups": [{"value": k, "label": n, "count": c} for (k, n), c in sorted(facets.items(), key=lambda x: x[0][1].lower())], "sources": [s["provider"] for s in found["sources"] if s["records"]]}}


# ---- Wallets ----
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
CURRENCIES = {
    "bitcoin": ("Bitcoin", "BTC", "https://mempool.space/address/"), "ethereum": ("Ethereum", "ETH", "https://etherscan.io/address/"), "litecoin": ("Litecoin", "LTC", "https://litecoinspace.org/address/"),
    "monero": ("Monero", "XMR", ""), "dogecoin": ("Dogecoin", "DOGE", "https://dogechain.info/address/"), "dash": ("Dash", "DASH", "https://blockchair.com/dash/address/"),
    "tron": ("Tron", "TRX", "https://tronscan.org/#/address/"), "zcash": ("Zcash", "ZEC", "https://blockchair.com/zcash/address/"), "bitcoin-cash": ("Bitcoin Cash", "BCH", "https://blockchair.com/bitcoin-cash/address/"),
}


def _base58check(address: str, versions: Tuple[int, ...]) -> bool:
    number = 0
    for ch in address:
        if ch not in _B58:
            return False
        number = number * 58 + _B58.index(ch)
    raw = number.to_bytes(25, "big") if number < 1 << 200 else b""
    zeros = len(address) - len(address.lstrip("1"))
    return bool(raw) and raw[0] in versions and (raw[0] != 0 or zeros >= 1) and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def _bech32(address: str, prefix: str) -> bool:
    if address not in {address.lower(), address.upper()}:
        return False
    text = address.lower()
    if not text.startswith(prefix + "1") or not 14 <= len(text) <= 90 or any(c not in _BECH for c in text[len(prefix) + 1:]):
        return False
    values = [ord(c) >> 5 for c in prefix] + [0] + [ord(c) & 31 for c in prefix] + [_BECH.index(c) for c in text[len(prefix) + 1:]]
    check = 1
    for value in values:
        top = check >> 25
        check = (check & 0x1FFFFFF) << 5 ^ value
        for i, gen in enumerate((0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)):
            check ^= gen if top >> i & 1 else 0
    return check == (1 if _BECH.index(text[len(prefix) + 1]) == 0 else 0x2BC830A3)


def wallet_check(address: str, chain: str) -> Optional[bool]:
    """True or False for networks whose format MANTIS knows, otherwise None."""
    if chain == "bitcoin":
        return _bech32(address, "bc") if address.lower().startswith("bc1") else _base58check(address, (0, 5))
    if chain == "litecoin":
        return _bech32(address, "ltc") if address.lower().startswith("ltc1") else _base58check(address, (48, 50, 5))
    if chain in {"dogecoin", "dash", "tron"}:
        return _base58check(address, {"dogecoin": (30, 22), "dash": (76, 16), "tron": (65,)}[chain])
    if chain == "ethereum":
        return bool(re.fullmatch(r"0x[0-9a-fA-F]{40}", address))
    if chain == "monero":
        return bool(re.fullmatch(rf"[48][{_B58}]{{94}}|4[{_B58}]{{105}}", address))
    return None


def _chain_of(address: str) -> str:
    return next((c for c in ("bitcoin", "ethereum", "monero", "litecoin", "tron", "dogecoin", "dash") if wallet_check(address, c)), "")


def _wallet_files(force: bool) -> Tuple[List[Tuple[str, Any]], str, int, Any]:
    listed, fetched = _saved(RL, "/crypto/")
    problem = None
    if force or _age(fetched) > FULL_SECONDS:
        fresh = _request(rm.RANSOMLOOK_BASE, "/crypto/")
        if _failed(fresh):
            problem = fresh
        else:
            listed, fetched = fresh, _keep(RL, "/crypto/", {}, fresh)
    names = [rm._safe_text(g.get("name") if isinstance(g, dict) else g) for g in rm._listify(listed)]

    def one(name: str) -> Tuple[str, Any]:
        path = f"/crypto/{urllib.parse.quote(name, safe='')}"
        saved, at = _saved(RL, path)
        if saved is None or force and _age(at) > 3600 or _age(at) > 7 * 86400:
            fresh = _request(rm.RANSOMLOOK_BASE, path, timeout=30)
            if not _failed(fresh):
                _keep(RL, path, {}, fresh)
                saved = fresh
        return name, saved

    with ThreadPoolExecutor(max_workers=8, thread_name_prefix="ransom-wallets") as pool:
        files = list(pool.map(one, names))
    return files, fetched, sum(saved is None for _, saved in files), problem


def _own_wallets() -> List[Dict[str, Any]]:
    try:
        notes = rm.ransom_notes_db.get_all_custom_notes_for_monitor() if rm.ransom_notes_db else []
    except Exception:
        return []
    return [{"address": word, "blockchain": _chain_of(word), "group": n["group"], "note": n["id"], "filename": n["filename"], "created_at": n["discovered_at"]}
            for n in notes for word in re.split(r"[\s,;|]+", n.get("crypto_wallet") or "") if _chain_of(word)]


def _build_wallets(force: bool) -> Dict[str, Any]:
    files, fetched, missing, problem = _wallet_files(force)
    wallets: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def add(raw: Dict[str, Any], group: str, chain: str, source: str, reference: Dict[str, str]) -> None:
        address = str(raw.get("address") or "").strip()
        if not address:
            return
        # Bech32 and hexadecimal addresses ignore case; all others depend on it.
        plain = address.lower() if re.match(r"(?i)(bc1|ltc1|0x)", address) else address
        row = wallets.setdefault((chain, plain), {"id": hashlib.sha1(f"{chain}|{plain}".encode()).hexdigest()[:16], "address": address, "chain": chain, "group_names": [], "transactions": None, "last_transaction": "", "amount": None, "amount_usd": None,
                                                  "collected_at": "", "checked_at": "", "sources": [], "references": [], "labels": [], "valid": wallet_check(address, chain)})
        if group not in row["group_names"] and _alnum(group) not in {"unlabeled", "unlabelled", "unknown"}:
            row["group_names"].append(group)
        # Without a transaction answer the source reports 0 as a placeholder.
        if raw.get("tx_count") is not None and ("balance" in raw or raw.get("tx_count")):
            row["transactions"] = max(row["transactions"] or 0, int(raw["tx_count"]))
        row["last_transaction"] = max(row["last_transaction"], rm._date_text(raw.get("last_tx_time")))
        if raw.get("balance") and chain == "bitcoin":
            row["amount"], row["amount_usd"] = raw["balance"] / 1e8, raw.get("balanceUSD")
        created = rm._date_text(raw.get("createdAt") or raw.get("created_at"))
        row["collected_at"] = min(filter(None, [row["collected_at"], created]), default="")
        row["checked_at"] = max(row["checked_at"], rm._date_text(raw.get("updated_at")))
        if raw.get("label") and raw["label"] not in row["labels"]:
            row["labels"].append(rm._safe_text(raw["label"], 200))
        row["sources"] = rm._merge_sources(row["sources"], source)
        if reference not in row["references"]:
            row["references"].append(reference)

    for name, saved in files:
        for chain, rows in ((saved or {}).get("by_chain") or {}).items() if isinstance(saved, dict) else []:
            for raw in rows if isinstance(rows, list) else []:
                if isinstance(raw, dict):
                    origin = "Ransomwhere" if "ransomwhe" in str(raw.get("source")).lower() else RL
                    add(raw, name, str(chain).lower(), origin, {"source": RL, "title": f"RansomLook wallets: {name}", "url": f"https://www.ransomlook.io/crypto/{urllib.parse.quote(name)}"})
    status = _status(RL, problem is None and not missing and bool(files), fetched, len(wallets), problem, "wallets", "Includes the public Ransomwhere data set.")
    if missing and problem is None:
        status.update(status="partial", message=f"{missing} of {len(files)} groups did not answer.")
    return {"wallets": wallets, "add": add, "sources": [status], "built": time.time(), "groups": len(files)}


def wallets_dataset(force: bool = False, wait: bool = True, names: Optional[Groups] = None) -> Dict[str, Any]:
    cached = _STATE.get("wallets")
    if not wait and not cached:  # the dossier does not wait for 130 answers
        threading.Thread(target=wallets_dataset, kwargs={"names": names}, daemon=True, name="ransom-wallets-load").start()
        return {"wallets": [], "sources": [], "groups": 0, "loaded": False}
    names = names or dataset()["groups"]
    with _LOCK:
        cached = _STATE.get("wallets")
        if not cached or force or time.time() - cached["built"] > FULL_SECONDS:
            cached = _STATE["wallets"] = _build_wallets(force)
        rows = {k: {**w, "group_names": list(w["group_names"]), "sources": list(w["sources"]), "references": list(w["references"])} for k, w in cached["wallets"].items()}
    own = _own_wallets()
    for raw in own:
        plain = raw["address"].lower() if re.match(r"(?i)(bc1|ltc1|0x)", raw["address"]) else raw["address"]
        row = rows.setdefault((raw["blockchain"], plain), {"id": hashlib.sha1(f"{raw['blockchain']}|{plain}".encode()).hexdigest()[:16], "address": raw["address"], "chain": raw["blockchain"], "group_names": [], "transactions": None, "last_transaction": "", "amount": None,
                                                           "amount_usd": None, "collected_at": rm._date_text(raw["created_at"]), "checked_at": "", "sources": [], "references": [], "labels": [], "valid": True})
        row["group_names"] = list(dict.fromkeys([*row["group_names"], raw["group"]]))
        row["sources"] = rm._merge_sources(row["sources"], OWN)
        row["references"].append({"source": OWN, "title": f"Your ransom note {raw['filename']}", "note": raw["note"]})
    out = []
    for row in rows.values():
        label, symbol, explorer = CURRENCIES.get(row["chain"], (row["chain"].title(), "", ""))
        groups = list({names.key(g): names.display(names.key(g)) if names.names.get(names.key(g)) else g.replace("-", " ").title() for g in row["group_names"] if names.key(g)}.items())
        out.append({**row, "currency": label, "symbol": symbol, "explorer": f"{explorer}{urllib.parse.quote(row['address'])}" if explorer and row["valid"] is not False else "",
                    "groups": [{"key": k, "name": n, "listed": k in names.names} for k, n in groups], "group_keys": [k for k, _ in groups]})
    sources = cached["sources"] + ([{"provider": OWN, "status": "ok", "fetched_at": "", "records": len(own), "unit": "wallets", "message": "From your ransom notes."}] if own else [])
    return {"wallets": out, "sources": sources, "groups": cached["groups"]}


def wallets_page(params: Dict[str, Any]) -> Dict[str, Any]:
    names = dataset(False, params.get("rwlive_key", ""))["groups"]
    found = wallets_dataset(bool(params.get("force_refresh")), names=names)
    everything = found["wallets"]
    if params.get("id"):
        wallet = next((w for w in everything if w["id"] == params["id"]), None)
        if not wallet:
            raise KeyError("This wallet record is not available any more.")
        return {"sources": found["sources"], "wallet": wallet}
    q, source, currency = _text(params, "q"), _text(params, "source"), _text(params, "currency")
    group = names.key(params.get("group")) if params.get("group") else ""
    rows = [w for w in everything if (not currency or w["chain"] == currency) and (not group or group in w["group_keys"]) and (not source or source in [s.lower() for s in w["sources"]])
            and (not q or q in " ".join([w["address"], w["currency"], w["symbol"], *(g["name"] for g in w["groups"]), *w["group_names"]]).lower())]
    rows = _sorted(rows, params.get("sort", ""), {"currency": "currency", "group": lambda w: w["groups"][0]["name"] if w["groups"] else "", "transactions": "transactions", "last": "last_transaction", "source": lambda w: w["sources"][0]}, "last_desc")
    page, pagination = _page(rows, params)
    groups = Counter((g["key"], g["name"]) for w in everything for g in w["groups"])
    return {"sources": found["sources"], "wallets": page, "pagination": pagination, "total": len(everything), "updated_at": max((s["fetched_at"] for s in found["sources"]), default=""),
            "facets": {"currencies": [{"value": c, "label": CURRENCIES.get(c, (c.title(),))[0], "count": n} for c, n in Counter(w["chain"] for w in everything).most_common()],
                       "groups": [{"value": k, "label": n, "count": c} for (k, n), c in sorted(groups.items(), key=lambda x: x[0][1].lower())], "sources": sorted({s for w in everything for s in w["sources"]})}}


# ---- Entry points ----
PAGES = {"overview": overview_page, "victims": victims_page, "groups": groups_page, "group-profile": group_profile, "trends": trends_page, "regions": regions_page, "ransom-notes": notes_page, "crypto": wallets_page}


def refresh_all(key: Any = "") -> Dict[str, str]:
    """The daily update. One failed source does not stop the others."""
    out = {}
    try:
        _prune_scopes()
    except OSError:
        logger.exception("Unused Ransomware.live answers could not be removed")
    for name, job in (("claims", lambda: dataset(True, key)), ("notes", lambda: notes_dataset(True)), ("wallets", lambda: wallets_dataset(True))):
        try:
            job()
            out[name] = "ok"
        except Exception:
            logger.exception("Ransomware update failed for %s", name)
            out[name] = "error"
    return out


# Shapes that other modules expect.
def legacy_victims(days: int, key: Any = "") -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    data = dataset(False, key)
    since = (rm._now() - timedelta(days=max(1, min(int(days or 30), 731)))).isoformat().replace("+00:00", "Z")
    rows = []
    for r in data["victims"]:
        if r["reported_at"] < since:
            break
        link = next((o["url"] for o in r["observations"] if o["url"]), "")
        rows.append({**{k: r[k] for k in ("id", "name", "domain", "group", "country", "country_code", "sector", "attack_at", "description", "sources")}, "region": r["region"] or "Unknown", "website": r["domain"], "discovered_at": r["reported_at"], "published_at": "",
                     "source": ", ".join(r["sources"]), "permalink": link, "source_url": link, "screenshot": next((o["screenshot"] for o in r["observations"] if o["screenshot"]), ""), "press": next((o["press"] for o in r["observations"] if o["press"]), "")})
    return rows, legacy_sources(data["sources"])


def legacy_sources(sources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{**s, "status": "error" if s["status"] == "not_configured" else s["status"]} for s in sources]


def legacy_groups(days: int, key: Any = "") -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    data = dataset(False, key)
    recent = _recent_counts(data, _period(days))
    return [{"id": g["key"], "name": (data["groups"].spellings(g["key"]) or [g["name"]])[0], "aliases": g["aliases"], "status": g["status"].upper(), "description": "", "first_seen": g["first_seen"], "last_seen": g["last_activity"], "victim_count": g["total"],
             "recent_victim_count": recent.get(g["key"], 0), "infrastructure_count": 0, "source": ", ".join(g["sources"]), "sources": g["sources"]}
            for g in sorted(data["group_rows"].values(), key=lambda g: (-recent.get(g["key"], 0), -(g["total"] or 0)))], legacy_sources(data["sources"])
