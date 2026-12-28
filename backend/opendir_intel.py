"""Intelligence view of one web directory for OpenDir Hunt. Nothing here sends a request.

The view is built when a record is read, from saved metadata and from local datasets. Every statement names its evidence
class, so that a claim of a provider, an observation of MANTIS and a similar name never look alike.
The contract is described in docs/planning/opendir-hunt-revamp/RESULT-CONTRACT.md.
"""
from __future__ import annotations

import datetime as dt
import functools
import hashlib
import json
import posixpath
import re
import threading
import urllib.parse
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Tuple

import ai_pivot_policy
from ai_provider_normalizers import is_withheld, may_export, may_store
from ioc_text import defang_ioc

CONTRACT = "opendir-2"

# ---- Evidence classes ----
PROVIDER, OBSERVED, LOCAL, UNVERIFIED, UNKNOWN = "provider_reported", "observed_metadata", "local_intelligence", "unverified_association", "unknown"
EVIDENCE_CLASSES = {
    PROVIDER: "Reported by a provider. MANTIS did not check it.",
    OBSERVED: "Read by MANTIS from the directory listing or its address.",
    LOCAL: "Listed in a dataset on this MANTIS. The dataset states it, not this directory.",
    UNVERIFIED: "Only a name or a pattern is equal. This does not show a relation.",
    UNKNOWN: "Nothing in the available records answers this.",
}

# ---- Artifacts ----
CATEGORIES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "executable": ("Program or library", (".exe", ".dll", ".sys", ".scr", ".com", ".cpl", ".ocx", ".elf", ".so", ".bin", ".out", ".run", ".o", ".ko", ".dylib", ".beacon")),
    "installer": ("Installer or app package", (".msi", ".msix", ".appx", ".apk", ".aab", ".ipa", ".dmg", ".pkg", ".jar", ".war")),
    "script": ("Script", (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".jse", ".wsf", ".sh", ".py", ".pl", ".rb", ".lua", ".au3")),
    "web_file": ("Web page or web script", (".php", ".php3", ".php4", ".php5", ".phtml", ".asp", ".aspx", ".jsp", ".jspx", ".cgi", ".js", ".html", ".htm", ".css", ".svg", ".woff", ".woff2")),
    "shortcut": ("Shortcut or help file", (".lnk", ".hta", ".chm", ".url", ".library-ms", ".scf")),
    "archive": ("Archive", (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".zst", ".cab", ".ace")),
    "disk_image": ("Disk image", (".iso", ".img", ".vhd", ".vhdx", ".vmdk", ".qcow2")),
    "package": ("Software package", (".deb", ".udeb", ".rpm", ".whl", ".gem", ".crate", ".nupkg", ".egg", ".pom")),
    "signature": ("Signature or checksum", (".asc", ".sig", ".sha1", ".sha256", ".sha512", ".md5")),
    "database": ("Database", (".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".sql")),
    "key_material": ("Key or certificate file", (".pem", ".key", ".ppk", ".pfx", ".p12", ".kdbx", ".jks", ".keystore")),
    "backup": ("Backup or memory dump", (".bak", ".old", ".backup", ".dmp", ".dump", ".swp")),
    "log": ("Log", (".log",)),
    "config": ("Configuration or data", (".json", ".xml", ".ini", ".cfg", ".conf", ".config", ".yaml", ".yml", ".toml", ".env", ".dat", ".properties")),
    "document": ("Document", (".pdf", ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".rtf", ".odt", ".csv", ".eml", ".msg", ".pst")),
    "text": ("Text", (".txt", ".md", ".rst", ".nfo")),
    "media": ("Image, audio or video", (".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".mp3", ".mp4", ".mkv", ".avi", ".wav", ".mov")),
    "source_code": ("Source code", (".c", ".cc", ".cpp", ".h", ".hpp", ".cs", ".go", ".rs", ".java", ".ts", ".swift", ".asm")),
}
_BY_EXTENSION = {ext: name for name, (_, exts) in CATEGORIES.items() for ext in exts}

# Files that can hold secrets or private data. MANTIS keeps only metadata of them and gives no address to open.
_SENSITIVE = (
    ("credentials", "can hold passwords or access keys", re.compile(r"(?i)^(\.env(\..+)?|\.netrc|\.pgpass|\.git-credentials|\.htpasswd|\.my\.cnf|credentials?(\.\w+)?|passwd|shadow|wp-config\.php.*|web\.config|logins\.json|login data|.*passwords?.*\.(txt|csv|xlsx?|json|docx?)|unattend\.xml)$")),
    ("private_key", "can hold private keys", re.compile(r"(?i)^(id_(rsa|dsa|ecdsa|ed25519)(\.bak|\.old)?|.*\.(ppk|pfx|p12|kdbx|jks|keystore)|.*(private|server|client|privkey).*\.(pem|key))$")),
    ("wallet", "can hold a cryptocurrency wallet", re.compile(r"(?i)^wallet\.(dat|json|aes)$")),
    ("repository", "can hold the source and history of a project", re.compile(r"(?i)^\.(git|svn|hg)$")),
    ("history", "can hold typed commands", re.compile(r"(?i)^\.(bash|zsh|python|mysql|psql|sh)_history$")),
    ("database", "can hold stored records", re.compile(r"(?i)^.*\.(sql|sqlite3?|mdb|accdb|db)(\.(gz|zip|bz2|xz))?$")),
    ("backup", "can hold a copy of private data", re.compile(r"(?i)^.*\.(bak|dmp|dump|backup|pst)$")),
)
_PERSONAL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_HASH_NAME = re.compile(r"(?i)(?<![0-9a-f])([0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])")
_CVE = re.compile(r"(?i)(?<![a-z0-9])CVE[-_ ]?((?:19|20)\d{2})[-_ ](\d{4,7})(?!\d)")
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256"}


def _extension(name: str) -> str:
    base = str(name or "").lower()
    return posixpath.splitext(base)[1] or (base if base.startswith(".") else "")


def artifact(row: Dict[str, Any], now: Optional[dt.datetime] = None) -> Dict[str, Any]:
    """Metadata of one listed name. The name says what a file claims to be, never what it does."""
    name, is_dir = str(row.get("name") or ""), bool(row.get("is_dir"))
    ext = _extension(name)
    category = "folder" if is_dir else _BY_EXTENSION.get(ext, "unknown")
    kind = next(((k, why) for k, why, rx in _SENSITIVE if rx.match(name) and (not is_dir or k == "repository")), None)
    found = _HASH_NAME.search(name)
    listed = str(row.get("modified_at") or "").rstrip("Z") or None
    odd = False
    if listed:
        try:
            when = dt.datetime.fromisoformat(listed)
            odd = when.year < 1995 or when > (now or dt.datetime.now(dt.timezone.utc)).replace(tzinfo=None) + dt.timedelta(days=2)
        except ValueError:
            listed = None
    shown = _PERSONAL.sub("[address removed]", name)
    url = str(row.get("url") or "")
    return {
        "id": row.get("id"), "name": shown, "name_redacted": shown != name, "is_dir": is_dir, "extension": "" if is_dir else ext,
        "category": category, "category_label": "Folder" if is_dir else CATEGORIES[category][0] if category in CATEGORIES else "Unknown type",
        "category_basis": "listing" if is_dir else "file name extension" if category != "unknown" else "unknown",
        "size": row.get("size") if isinstance(row.get("size"), int) else None,
        "reported_hash": row.get("reported_hash") or None,  # {"type", "value", "source"}: only when a source states a hash of the content
        "hash_in_name": {"type": _HASH_KIND[len(found[1])], "value": found[1].lower(), "status": "Not verified. The name looks like a hash, the content was not read."} if found and not is_dir else None,
        "listed_modified": listed, "listed_modified_note": "Date of the server listing without a time zone. The operator can set it freely." + (" It is not plausible." if odd else "") if listed else "",
        "first_recorded": row.get("first_seen") or None, "last_recorded": row.get("last_seen") or None,
        "no_longer_listed_since": row.get("removed_at") or None,
        "sensitive": {"kind": kind[0], "reason": f"By its name, this file {kind[1]}."} if kind else None,
        "handling": "metadata_only", "defanged": "" if kind else defang_ioc(url),
        "verification": "listed" if not row.get("removed_at") else "no_longer_listed",
    }


def artifacts(row: Dict[str, Any], files: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    items = [artifact(f) for f in files]
    for a in items:  # the last check did not read this name, and not a complete listing either
        if a["verification"] == "listed" and row.get("last_checked") and str(a["last_recorded"] or "") < row["last_checked"]:
            a["verification"] = "unknown"
    return items


def artifact_summary(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    present = [a for a in items if a["verification"] != "no_longer_listed"]
    files = [a for a in present if not a["is_dir"]]
    counts = Counter(a["category"] for a in files)
    dates = sorted(a["listed_modified"] for a in files if a["listed_modified"] and "not plausible" not in a["listed_modified_note"])
    return {
        "files": len(files), "no_longer_listed": len(items) - len(present),
        "categories": [{"category": c, "label": CATEGORIES[c][0] if c in CATEGORIES else "Unknown type", "count": n} for c, n in counts.most_common()],
        "sensitive": [{"kind": k, "count": n} for k, n in Counter(a["sensitive"]["kind"] for a in present if a["sensitive"]).most_common()],
        "listed_dates": {"oldest": dates[0], "newest": dates[-1]} if dates else None,
        "total_size": sum(a["size"] for a in files if a["size"]) if any(a["size"] for a in files) else None,
        "without_size": sum(a["size"] is None for a in files),
    }


ARTIFACT_STATES = {
    "available": "Files listed", "partial": "Files listed, not complete", "earlier": "Files from an earlier check",
    "empty": "The listing was empty", "unavailable": "No listing was read, so the files are unknown"}


def artifact_state(row: Dict[str, Any], items: List[Dict[str, Any]], incomplete: bool) -> Dict[str, str]:
    """An empty listing is an observation. A listing that nobody read is unknown, and never counts as empty."""
    if row.get("status") == "verified":
        state = "partial" if incomplete else "available" if any(a["verification"] != "no_longer_listed" for a in items) else "empty"
    else:
        state = "earlier" if items else "unavailable"
    return {"state": state, "state_label": ARTIFACT_STATES[state]}


# ---- Role ----
_MIRROR_HOSTS = ("debian.org", "ubuntu.com", "kernel.org", "centos.org", "fedoraproject.org", "apache.org", "gnu.org", "pypi.org", "pythonhosted.org", "maven.org", "r-project.org", "archlinux.org", "freebsd.org", "openbsd.org", "netbsd.org",
                 "opensuse.org", "mozilla.org", "videolan.org", "alpinelinux.org", "rockylinux.org", "almalinux.org", "kali.org", "nodejs.org", "python.org", "postgresql.org", "mariadb.org", "cpan.org", "ctan.org", "raspbian.org")
_MIRROR_PATHS = {"ubuntu", "ubuntu-releases", "debian", "debian-cd", "debian-security", "centos", "centos-stream", "epel", "fedora", "pypi", "maven", "maven2", "cran", "ctan", "cpan", "gnu", "apache", "archlinux", "alpine", "opensuse", "kali", "rocky", "almalinux", "raspbian", "freebsd"}
_MIRROR_FILES = {"release", "release.gpg", "inrelease", "packages", "packages.gz", "packages.xz", "sources.gz", "repomd.xml", "maven-metadata.xml", "sha256sums", "sha512sums", "md5sums", "ls-lr.gz", "apkindex.tar.gz"}
_MIRROR_FOLDERS = {"dists", "pool", "repodata", "releases", "conda-forge"}
ROLES = {
    "reported_malicious": "Reported as malicious by a provider", "incident_infrastructure": "Reported incident infrastructure", "framework_infrastructure": "Reported tool infrastructure",
    "software_mirror": "Software mirror or package archive", "sensitive_exposure": "Possible exposure of sensitive files",
    "unclassified": "Unclassified", "not_confirmed": "Listing not confirmed",
}


def _known_host(host: str, domains: Iterable[str]) -> str:
    return next((d for d in domains if host == d or host.endswith("." + d)), "")


def _mirror_signs(host: str, path: str, items: List[Dict[str, Any]]) -> List[str]:
    """Signs of a package mirror. A host of the project is enough, everything else needs a second sign."""
    known = _known_host(host, _MIRROR_HOSTS)
    if known:
        return [f"The host belongs to {defang_ioc(known)}, a known software project."]
    signs, names = [], [a["name"].lower() for a in items]
    segment = next((s for s in urllib.parse.unquote(path).lower().split("/") if s in _MIRROR_PATHS), "")
    if segment:
        signs.append(f"The path contains the usual mirror folder \"{segment}\".")
    index = sorted({n for n in names if n in _MIRROR_FILES} | {a["name"].lower() for a in items if a["is_dir"] and a["name"].lower() in _MIRROR_FOLDERS})
    if index:
        signs.append(f"The listing has index files of a package archive ({', '.join(index[:4])}).")
    files = [a for a in items if not a["is_dir"]]
    packages = sum(a["category"] in {"package", "signature"} for a in files)
    if len(files) >= 3 and packages * 2 >= len(files):
        signs.append(f"{packages} of {len(files)} files are packages, signatures or checksums.")
    return signs if len(signs) >= 2 else []


def role(row: Dict[str, Any], items: List[Dict[str, Any]], reported: List[Dict[str, Any]]) -> Dict[str, Any]:
    """What the directory is, as far as the evidence goes. File names alone never make it malicious."""
    def entry(name: str, evidence: str, statement: str, signs: List[str], scope: str = "directory") -> Dict[str, Any]:
        return {"value": name, "label": ROLES[name], "evidence_class": evidence, "statement": statement, "signs": signs, "scope": scope}
    found = []
    flagged = [r for r in reported if r["kind"] == "provider_report"]
    incidents = [r for r in reported if r["kind"] == "campaign"]
    tools = [r for r in reported if r["kind"] == "toolkit"]
    if incidents:
        found.append(entry("incident_infrastructure", LOCAL, "A local dataset lists this address in an incident. The record is about the address, not about this directory.",
                           [f"{r['source_label']}: {r['name']}" for r in incidents[:5]], incidents[0]["scope"]))
    if flagged:
        found.append(entry("reported_malicious", PROVIDER, "A search index gives this host a label for malicious activity. MANTIS did not check it, and the label is about the host, not about this directory.",
                           [f"{r['source_label']}: {r['name']}" for r in flagged[:5]], "host"))
    if tools:
        found.append(entry("framework_infrastructure", LOCAL, "A local dataset lists this address with a tool. The record is about the address, not about this directory.",
                           list(dict.fromkeys(f"{r['source_label']}: {r['name']}" for r in tools))[:5], tools[0]["scope"]))
    mirror = _mirror_signs(str(row.get("host") or ""), str(row.get("path") or ""), items)
    if mirror:
        found.append(entry("software_mirror", OBSERVED, "It looks like a public software mirror. This does not show that every file is harmless, because names and paths can be imitated.", mirror))
    sensitive = Counter(a["sensitive"]["kind"] for a in items if a["sensitive"])
    if sensitive and not mirror and row.get("status") == "verified":
        found.append(entry("sensitive_exposure", OBSERVED, "File names suggest private data. MANTIS did not open the files, so this is not confirmed. It does not show an attack.",
                           [f"{n} × {k.replace('_', ' ')}" for k, n in sensitive.most_common()]))
    if not found:
        confirmed = row.get("status") == "verified"
        found.append(entry("unclassified" if confirmed else "not_confirmed", UNKNOWN,
                           "No source reports a role, and the file names do not show one." if confirmed else "MANTIS has not confirmed a directory listing at this address.", []))
    return {**found[0], "other": found[1:]}


# ---- References to local knowledge ----
# Names of tools that are also ordinary words in file names. A match with them would say nothing.
_COMMON_WORDS = set("""loader payload shell webshell reverse stealer inject injector dropper backdoor crypt crypto miner python powershell update updater setup install installer config backup driver drivers client server tester tools toolkit agent
service services system windows linux android chrome office report invoice remote admin explorer browser plugin plugins module modules library release releases version source sources package packages sample samples images static assets
public private upload uploads download downloads document documents readme license manual index default example network security scanner monitor manager launcher helper common utils build builder binary binaries archive archives test tests
debug stage stager beacon proxy tunnel socks keylogger ransom ransomware trojan virus worm rootkit exploit exploits empire ghost magic dragon chaos phoenix spider matrix shadow cloud light black white silver golden orange apple google
microsoft adobe oracle apache nginx mysql postgres docker kubernetes nodejs java javascript golang express react angular flash player media video audio photo camera phone mobile desktop laptop keyboard mouse screen window""".split())
_names_lock, _names = threading.Lock(), {"stamp": None, "index": {}}


@functools.lru_cache(maxsize=50_000)
def _key(name: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(name or "").lower())


def _name_index() -> Dict[str, List[Dict[str, str]]]:
    """Distinctive names of tools and malware in the local knowledge base and the C2 catalog."""
    import knowledge_base as kb
    import misp_galaxy as galaxy
    stamp = tuple(galaxy.cache_stamp(c) for c, spec in galaxy.MISP_GALAXY_CATEGORIES.items() if spec["group"] == "malware-tools")
    with _names_lock:
        if _names["stamp"] == stamp:
            return _names["index"]
    index: Dict[str, Dict[str, Dict[str, str]]] = {}

    def add(name: str, label: str, source: str, source_label: str, record: str) -> None:
        key = _key(name)
        if len(key) >= 5 and not key.isdigit() and key not in _COMMON_WORDS:
            index.setdefault(key, {}).setdefault(_key(label), {"name": label, "source": source, "source_label": source_label, "record": record})
    for record in kb._section_records("malware-tools"):
        for name in (record["name"], *record["aliases"]):
            add(name, record["name"], "malware_tools_knowledge", "Malware & Tools KB", record["key"])
    try:
        import c2_hunting_catalog
        for family in {str(item.get("family") or "") for item in c2_hunting_catalog.get_catalog()}:
            add(family, family, "c2_hunting_catalog", "C2 Hunting Catalog", family)
    except Exception:  # the catalog is optional, the knowledge base alone still helps
        pass
    ready = {key: list(entries.values()) for key, entries in index.items() if len(entries) <= 3}  # a name of many tools identifies none
    with _names_lock:
        _names.update(stamp=stamp, index=ready)
    return ready


def _reference(kind: str, name: str, evidence: str, source: str, label: str, matched_on: str, value: str, statement: str, scope: str = "host", **more: Any) -> Dict[str, Any]:
    identity = hashlib.sha256("|".join((kind, _key(name) or name, source, value, str(more.get("url") or ""), str((more.get("detail") or {}).get("port") or ""))).encode()).hexdigest()[:16]
    return {"id": identity, "kind": kind, "name": name, "evidence_class": evidence, "source": source, "source_label": label, "matched_on": matched_on, "matched_value": value,
            "statement": statement, "scope": scope, "verification": "Not independently verified", "reported_at": "", "url": "", "detail": {}, **more}


def scan(rows: List[Dict[str, Any]], names: Iterable[str] = ()) -> Dict[str, Any]:
    """Which local datasets know an address of these directories or a hash in these file names, with one read for each dataset. None: it could not be read, so each address is asked for on its own."""
    def exposure():
        import exposure_monitor
        return exposure_monitor.known_hosts()

    def articles():
        import cti_query
        return cti_query.mentioned({(kind, value) for row in rows for value, kind in _addresses(row)} | {("hash", m[1].lower()) for m in map(_HASH_NAME.search, names) if m})
    out: Dict[str, Any] = {}
    for name, read in (("aof", lambda: aof_matches(rows)), ("exposure", exposure), ("articles", articles)):
        try:
            out[name] = read() if rows else None
        except Exception:
            out[name] = None
    return out


def _addresses(row: Dict[str, Any]) -> List[Tuple[str, str]]:
    host, ip = str(row.get("host") or ""), str(row.get("ip") or "")
    address = host if re.fullmatch(r"[\d.]+|[0-9a-f:]*:[0-9a-f:.]*", host) else ip
    return [(value, kind) for value, kind in ((str(row.get("url") or ""), "url"), ("" if address == host else host, "domain"), (address, "ip")) if value]


# Tools that attackers use for control, delivery or theft. Scanners and red-team tools have many legitimate users.
_ATTACK_TOOLS = {"C2 framework", "Malware infrastructure", "Phishing framework", "Remote access trojan", "Info stealer"}


def _tool_category(name: str) -> str:
    import exposure_monitor
    return next((spec["category"] for spec in exposure_monitor.TOOLS.values() if _key(spec["name"]) == _key(name)), "")


def provider_reports(sources: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Labels for malicious activity that a search index gave the host."""
    out = {}
    for s in sources:
        labels = s.get("labels") or []
        try:
            labels = json.loads(labels) if isinstance(labels, str) else labels
        except ValueError:
            continue
        for label in labels:
            provider = str(s.get("provider") or "")
            out[(provider, label)] = _reference("provider_report", str(label), PROVIDER, provider, _provider_label(provider), "host", "", "The provider gives this host the label. MANTIS did not check it.",
                                                reported_at=str(s.get("observed_at") or s.get("discovered_at") or ""))
    return list(out.values())


def _provider_label(name: str) -> str:
    return {"fofa": "FOFA", "zoomeye": "ZoomEye"}.get(name, name.capitalize())


def _local(coverage: List[Dict[str, Any]], source: str, label: str, read: Any) -> List[Dict[str, Any]]:
    """References of one local dataset, and its line in the coverage. A failed read is never shown as "no match"."""
    try:
        rows, state, as_of = read()
    except Exception as exc:
        import logging
        logging.getLogger("mantis.opendir").warning("%s could not be read (%s)", label, type(exc).__name__)
        rows, state, as_of = [], "unavailable", ""
    coverage.append({"source": source, "label": label, "kind": "local", "status": state or ("match" if rows else "no_match"), "records": len(rows), "as_of": as_of or ""})
    return rows


def _state(dataset: Any) -> str:
    state = str((dataset or {}).get("state") or "") if isinstance(dataset, dict) else ""
    return "unavailable" if state in {"empty", "unavailable", "initializing", "loading", "missing"} else ""


def aof_matches(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One read of the AOF dataset for a whole page of directories."""
    import offensive_ai_intel
    return offensive_ai_intel.bulk_lookup(v for row in rows for v in (row.get("url"), row.get("host"), row.get("ip")) if v)


def _actor(name: str) -> Dict[str, str]:
    """The record of the Threat Actor KB with exactly this name. Similar names stay apart."""
    import knowledge_base as kb
    found = [r for r in kb._section_records("threat-actor") if _key(name) and _key(name) in {_key(n) for n in (r["name"], *r["aliases"])}]
    return {"knowledge_record": found[0]["key"], "knowledge_name": found[0]["name"]} if len({_key(r["name"]) for r in found}) == 1 else {}


def aof_references(row: Dict[str, Any], answer: Dict[str, Any], actors: bool = True) -> Tuple[List[Dict[str, Any]], str, str]:
    wanted = {str(row.get(f)) for f in ("url", "host", "ip") if row.get(f)}
    out: List[Dict[str, Any]] = []
    source, label = "offensive_ai_intel", "AOF Intelligence"
    for old, group in ((False, answer.get("matches") or []), (True, answer.get("historical_matches") or [])):
        for match in group:
            if match["indicator"] not in wanted:
                continue
            scope = "directory" if match["indicator"] == row.get("url") else "host"
            note = " It is no longer in the current dataset." if old else ""
            for record in match["records"]:
                exact = scope if record.get("indicator_type") == "url" else "host"
                for tool in (record.get("aggregated") or {}).get("frameworks") or []:
                    out.append(_reference("toolkit", tool, LOCAL, source, label, "address", match["indicator"], f"The dataset lists the address with this framework.{note}", exact,
                                          reported_at=(record["aggregated"].get("feed_published_at") or ""), detail={"reported_by": [s.get("name") for s in record["aggregated"].get("sources") or []], "category": _tool_category(tool), "status": "historical" if old else ""}))
                for incident in record.get("curated_incidents") or []:
                    research = incident.get("research") or {}
                    out.append(_reference("campaign", incident.get("campaign") or research.get("title") or "Unnamed incident", LOCAL, source, label, "address", match["indicator"], f"A curated incident lists the address.{note}", exact,
                                          reported_at=incident.get("first_seen") or incident.get("date_added") or "", url=incident.get("reference") or "", detail={"context": str(incident.get("incident_context") or "")[:600]}))
                    for actor in research.get("threat_actors") or []:
                        out.append(_reference("threat_actor", actor["name"], LOCAL, source, label, "address", match["indicator"], "The article of the incident names this actor. It does not show who operates the directory.", exact,
                                              url=research.get("url") or "", detail=_actor(actor["name"]) if actors else {}))
                    if research.get("title"):
                        out.append(_reference("research", research["title"], LOCAL, source, label, "address", match["indicator"], "Research that the dataset connects with the address.", exact,
                                              reported_at=research.get("published_at") or "", url=research.get("url") or "", detail={"publisher": research.get("publisher") or ""}))
    unique = {(r["kind"], _key(r["name"]), r["url"]): r for r in reversed(out)}
    version = str(answer.get("synchronized_at") or "")
    return list(reversed(list(unique.values()))), "not_used" if answer.get("disabled") else "unavailable" if not version and not out else "", version


def references(row: Dict[str, Any], items: List[Dict[str, Any]], known: Optional[Dict[str, Any]] = None, detail: bool = True) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """References in local datasets, and which datasets were read. Only exact values of this one directory are looked up.

    A list passes `known` from scan() and no `detail`. It finds the same references, without the records behind identifiers and actors."""
    coverage: List[Dict[str, Any]] = []
    known = known or {}
    places_of = {kind: value for value, kind in _addresses(row)}
    ask = lambda dataset, kind, value: known.get(dataset) is None or (kind, value) in known[dataset]
    out = _local(coverage, "offensive_ai_intel", "AOF Intelligence", lambda: aof_references(row, known["aof"] if known.get("aof") is not None else aof_matches([row]), actors=detail))

    def exposure():
        import exposure_monitor
        rows, answer = [], {}
        for kind in ("ip", "domain"):
            value = places_of.get(kind)
            if value and ask("exposure", kind, value):
                answer = exposure_monitor.lookup(value, kind)
                rows += [_reference("toolkit", m["name"], LOCAL, "c2_exposure", "C2 & Tool Exposure", "address", value, f"A saved search result lists the address{' on port ' + str(m['port']) if m.get('port') else ''}. It does not confirm an active or malicious server.",
                                    reported_at=str(m.get("observed_by_provider") or m.get("last_checked") or ""), detail={"status": m["status"], "port": m.get("port"), "category": m["category"]}, providers=m["providers"]) for m in answer["matches"][:20]]
        return rows, _state(answer.get("dataset")), str((answer.get("dataset") or {}).get("updated_at") or "")
    out += _local(coverage, "c2_exposure", "C2 & Tool Exposure", exposure)

    def articles():
        import cti_query
        rows, answer = [], {}
        hashes = [a["hash_in_name"]["value"] for a in items if a["hash_in_name"]][:10]
        for value, kind, place in (*((value, kind, "address") for value, kind in _addresses(row)), *((h, "hash", "file name") for h in hashes)):
            if ask("articles", kind, value):
                answer = cti_query.article_mentions(kind, value, limit=50)
                answer["articles"].sort(key=lambda a: a["role"] != "indicator")  # stable, so the newest stay first in both groups
                rows += [_reference("research", a["title"], LOCAL if place == "address" else UNVERIFIED, "cti_articles", "CTI Articles", place, value,
                                    ("The article lists the address as an indicator." if a["role"] == "indicator" else "The article mentions the address. Read it to see in which role.") if place == "address" else "The article mentions a hash that is equal to a file name. The content was not checked.",
                                    "directory" if kind in {"url", "hash"} else "host", reported_at=a["published"] if a["date_known"] else "", url=a["url"], detail={"publisher": a["source"], "role": a["role"], "article": a["id"]}) for a in answer["articles"][:10]]
        return rows, _state(answer.get("dataset")), str((answer.get("dataset") or {}).get("updated_at") or "")
    out += _local(coverage, "cti_articles", "CTI Articles", articles)

    places = [(a["name"], "file name") for a in items] + [(urllib.parse.unquote(str(row.get("path") or "")), "path"), (str(row.get("title") or ""), "page title")]
    cves: Dict[str, Tuple[str, str]] = {}
    for text, place in places:
        for year, number in _CVE.findall(text):
            cves.setdefault(f"CVE-{year}-{number}", (text, place))

    def vulnerabilities():
        if not cves:
            return [], "not_used", ""
        if not detail:
            return [_reference("cve", cve, OBSERVED, "listing", "Directory listing", place, text[:200], "The identifier is part of a name.", "directory") for cve, (text, place) in list(cves.items())[:20]], "", ""
        import pocindex_mod
        ready = pocindex_mod.state.get("ready") or pocindex_mod.lookup(next(iter(cves)), limit=1).get("dataset", {}).get("state") not in {"initializing", "empty"}
        rows = []
        for cve, (text, place) in list(cves.items())[:20]:
            record = (pocindex_mod.get_cve_by_id(cve) or {}) if ready else {}
            facts = {k: record[k] for k in ("title", "severity", "cvss", "epss", "kev", "published") if record.get(k) not in (None, "")}
            rows.append(_reference("cve", cve, OBSERVED, "vulnerability_intel" if record else "listing", "Vulnerability Intel" if record else "Directory listing", place, text[:200],
                                   "The identifier is part of a name. This does not show that an exploit is present, works or was used." + ("" if record else " There is no local record for it." if ready else " The local vulnerability data is not loaded."),
                                   "directory", detail=facts))
        return rows, "" if ready else "unavailable", ""
    out += _local(coverage, "vulnerability_intel", "Vulnerability Intel", vulnerabilities)

    def names():
        index, rows = _name_index(), {}
        for text, place in places:
            tokens = [t for t in re.split(r"[^A-Za-z0-9]+", text) if t][:40]
            for size in (3, 2, 1):
                for at in range(len(tokens) - size + 1):
                    for entry in index.get(_key("".join(tokens[at:at + size])), []):
                        rows.setdefault((_key(entry["name"])), _reference("malware", entry["name"], UNVERIFIED, entry["source"], entry["source_label"], place, text[:200],
                                                                           "The name is equal to a name in the local knowledge base. A file can have any name, so this is no identification.", "directory", detail={"record": entry["record"]}))
        return list(rows.values())[:20], "" if index else "unavailable", ""
    out += _local(coverage, "malware_tools_knowledge", "Malware & Tools KB, C2 Hunting Catalog", names)
    return out, coverage


# ---- What belongs in the workspace ----
SCOPES = {
    "threat": ("Threat-related", "Threat intelligence or a provider reports malicious activity for this address. MANTIS did not verify it independently."),
    "association": ("Unverified association", "A name, a tool with many legitimate users or an older record connects this address with a threat. No source documents an attack here."),
    "review": ("Not classified", "No source connects this record with a threat. This does not show that the directory is harmless."),
    "excluded": ("Excluded", "Legitimate or not relevant, as far as the records show."),
}


def _weight(ref: Dict[str, Any], platform: str) -> str:
    """How much one reference says: `threat`, `association`, or nothing. A name in a listing never counts as a threat."""
    kind, detail = ref["kind"], ref["detail"]
    if kind in {"malware", "cve"}:
        return "association"
    if kind == "research":
        strong = ref["source"] == "cti_articles" and ref["matched_on"] == "address" and detail.get("role") == "indicator"
        if not strong:
            return "association" if ref["matched_on"] == "file name" else ""
    elif kind == "toolkit":
        strong = detail.get("category") in _ATTACK_TOOLS and detail.get("status") != "historical"
    else:
        strong = kind in {"campaign", "provider_report"}
        if not strong:
            return ""  # the actor and the research of an incident stand beside the incident itself
    return "association" if not strong or platform and ref["scope"] == "host" else "threat"


def relevance(row: Dict[str, Any], refs: List[Dict[str, Any]], mirror: List[str], platform: str = "") -> Dict[str, Any]:
    """The one inclusion rule for numbers, lists, artifacts and hunts. Only documented or reported malicious activity is threat-related."""
    weighted = [(r, _weight(r, platform)) for r in refs]
    threat, loose = [r for r, w in weighted if w == "threat"], [r for r, w in weighted if w == "association"]
    project = _known_host(str(row.get("host") or ""), _MIRROR_HOSTS)
    reason = lambda r: {"text": f"{r['source_label']}: {r['name']}", "statement": r["statement"], "source": r["source_label"], "evidence_class": r["evidence_class"], "scope": r["scope"], "kind": r["kind"]}
    analyst = lambda text: {"text": text, "statement": "An assessment of an analyst.", "source": "Analyst", "evidence_class": "analyst_assessment", "scope": "directory", "kind": "review"}
    if row.get("override") == "false_positive":
        value, basis = "excluded", [analyst("Marked as false positive")]
    elif project and not any(r["scope"] == "directory" for r in threat):
        value, basis = "excluded", [{**analyst(mirror[0]), "statement": "A public source of software.", "source": "MANTIS", "evidence_class": OBSERVED, "kind": "mirror"}]
    elif threat and not project:
        value, basis = "threat", [reason(r) for r in threat]
    elif row.get("override") == "confirmed_interest":
        value, basis = "association", [analyst("Marked as relevant"), *(reason(r) for r in threat + loose)]
    elif mirror and not threat:
        value, basis = "excluded", [{**analyst(text), "statement": "It looks like a package mirror.", "source": "MANTIS", "evidence_class": OBSERVED, "kind": "mirror"} for text in mirror]
    elif threat or loose:
        value, basis = "association", [reason(r) for r in threat + loose]
    else:
        value, basis = "review", []
    unique = list({b["text"]: b for b in basis}.values())
    return {"value": value, "label": SCOPES[value][0], "statement": SCOPES[value][1], "basis": unique[:6], "basis_total": len(unique), "independently_verified": False}


# ---- Permissions ----
DIRECT = {"user", "direct", "analyst"}


def providers_of(sources: List[Dict[str, Any]]) -> List[str]:
    """Names of the providers. Older records hold several names in one text."""
    return list(dict.fromkeys(name for s in sources for name in str(s.get("provider") or "").split(",") if name and name not in DIRECT))


def data_usage(sources: List[Dict[str, Any]], shared: bool, found: Iterable[Dict[str, Any]] = ()) -> Dict[str, Any]:
    """What may happen with this record. Every source must allow it."""
    names = list(dict.fromkeys([*providers_of(sources), *(n for r in found for n in (r["source"], *(r.get("providers") or [])) if n != "listing")]))
    return {"store": all(may_store(n, not shared) for n in providers_of(sources)), "export": all(may_export(n) for n in names), "ai": False, "sources": names,
            "closed": sorted(n for n in names if is_withheld(n) or not may_export(n)),
            "note": "Names in a listing are written by the operator of the server, so MANTIS sends nothing of this page to AI services."}


def readable(row: Dict[str, Any], sources: List[Dict[str, Any]], shared: bool) -> bool:
    """A record that only a provider reported needs its permission for storage. What MANTIS read itself does not."""
    return row.get("status") != "discovered" or all(may_store(n, not shared) for n in providers_of(sources))


# ---- The whole view ----
_STATUS = {
    "discovered": ("reported", "Reported, not checked", "A provider indexed a page here. MANTIS did not open it."),
    "verified": ("confirmed", "Listing confirmed", "MANTIS read a directory listing at this address at the time of the last check. It can be different now."),
    "rejected": ("not_a_listing", "No listing found", "The last check did not find a directory listing. This does not show that the address is harmless."),
    "inaccessible": ("not_reachable", "Not reachable", "The last check got no usable answer. The current state is unknown."),
    "error": ("check_failed", "Check failed", "The last check failed. The current state is unknown."),
}
_REVIEW = {"confirmed_interest": "Confirmed as relevant", "false_positive": "Marked as false positive"}


def restricted(row: Dict[str, Any]) -> Dict[str, Any]:
    return {"contract": CONTRACT, "id": row.get("id"), "restricted": True, "reason": "The terms of the source do not clearly allow saving this record, so MANTIS does not show it. An administrator can confirm them in MANTIS_STORAGE_TERMS_CONFIRMED."}


def _timeline(row: Dict[str, Any], reports: List[Dict[str, Any]], snapshots: List[Dict[str, Any]], changes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Saved events, newest first. Each one says whose time it is."""
    out = []
    add = lambda at, kind, label, text, source: out.append({"at": at, "kind": kind, "label": label, "text": text, "source": source}) if at else None
    for r in reports:
        if r["observed_at"]:
            add(r["observed_at"], "provider_report", "Indexed by a provider", "The provider states this time.", _provider_label(r["provider"]))
        add(r["recorded_at"], "recorded", "Report saved", "A hunt received the report.", _provider_label(r["provider"]))
    for s in snapshots:
        state = {"verified": ("Listing read", f"{s.get('file_count') or 0} file(s) and {s.get('subdir_count') or 0} folder(s)."), "incomplete": ("Listing read in part", f"{s.get('file_count') or 0} file(s) before the limit. Names that are missing can still exist.")}.get(s.get("status"))
        add(s["taken_at"], "check", *(state or ("Check without a listing", f"{_STATUS.get(s.get('status'), _STATUS['error'])[1]}. This does not show that files were removed.")), "MANTIS")
    if row.get("last_checked") and not any(s["taken_at"] >= row["last_checked"] for s in snapshots):
        add(row["last_checked"], "check", "Last check", _STATUS.get(row.get("status"), _STATUS["error"])[1] + ".", "MANTIS")
    groups: Dict[str, List[str]] = {}
    for c in changes:
        groups.setdefault(c["detected_at"], []).append(c["type"])
    for at, kinds in groups.items():
        add(at, "change", f"{len(kinds)} change(s) noticed", ", ".join(f"{n} × {k.replace('_', ' ')}" for k, n in Counter(kinds).most_common()) + ".", "MANTIS")
    add(row.get("reviewed_at"), "review", _REVIEW.get(row.get("override"), "Review removed"), "An assessment of an analyst.", "Analyst")
    return sorted(out, key=lambda e: str(e["at"]), reverse=True)[:200]


def history(row: Dict[str, Any], sources: List[Dict[str, Any]], files: List[Dict[str, Any]], snapshots: List[Dict[str, Any]], changes: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Separate times for what was observed and for when MANTIS looked. A time that nobody recorded stays empty."""
    direct = sorted([s["taken_at"] for s in snapshots if s.get("status") == "verified"] + [f["first_seen"] for f in files if f.get("first_seen")] + ([row["verified_at"]] if row.get("verified_at") else []))
    reports = [{"provider": name, "observed_at": s.get("observed_at") or None, "recorded_at": s.get("discovered_at") or None} for s in sources for name in str(s.get("provider") or "").split(",") if name and name not in DIRECT]
    noticed = [{"detected_at": c["detected_at"], "type": c["change_type"], "subject": _PERSONAL.sub("[address removed]", str(c["subject"])), "before": c.get("old_value"), "after": c.get("new_value")} for c in changes]
    return {
        "first_observed": direct[0] if direct else None, "last_observed": row.get("verified_at") or None, "observed_by": "MANTIS" if direct else None,
        "first_recorded": row.get("first_seen") or None, "last_investigated": row.get("last_checked") or None,
        "provider_reports": reports, "snapshots": [{k: s.get(k) for k in ("id", "taken_at", "status", "file_count", "subdir_count")} for s in snapshots],
        "changes": noticed, "timeline": _timeline(row, reports, snapshots, noticed),
        "comparable": sum(s.get("status") == "verified" for s in snapshots) >= 2, "monitoring": "off",
        "note": "Observed: a listing was read. Investigated: MANTIS looked, with any result. The date of a change is when MANTIS noticed it, not when it happened.",
    }


def compare_snapshots(before: Dict[str, Any], after: Dict[str, Any]) -> Dict[str, Any]:
    """Differences between two saved listings. A name that is missing in an incomplete listing is unknown, never removed."""
    if (after["taken_at"], after["id"]) < (before["taken_at"], before["id"]):
        before, after = after, before
    about = lambda s: {**{k: s.get(k) for k in ("id", "taken_at", "status", "file_count", "subdir_count")}, "complete": s["status"] == "verified"}
    out: Dict[str, Any] = {"before": about(before), "after": about(after), "items": [], "counts": {}, "note": ""}
    unread = [s for s in (before, after) if s["status"] not in ("verified", "incomplete")]
    if unread:
        return {**out, "counts": None, "note": f"The check on {_day(unread[0]['taken_at'])} did not read a listing. The content at that time is unknown, so nothing can be compared."}
    old, new = ({e["url"]: e for e in json.loads(s["entries"])} for s in (before, after))
    for url in [*new, *(u for u in old if u not in new)]:
        a, b = old.get(url), new.get(url)
        fields, note = [], ""
        if a and b:
            for name, key in (("Size", "size"), ("Listed date", "modified_at")):
                if a.get(key) != b.get(key) and not (b.get("is_dir") and key == "size"):
                    fields.append({"field": name, "before": a.get(key), "after": b.get(key), "known": None not in (a.get(key), b.get(key))})
            state = "changed" if any(f["known"] for f in fields) else "unknown" if fields else "unchanged"
            note = "The server listed this value only once, so a change cannot be shown." if state == "unknown" else ""
        elif b:
            state = "added" if before["status"] == "verified" else "unknown"
            note = "" if state == "added" else "The earlier listing was not complete, so this name can have been there before."
        else:
            state = "removed" if after["status"] == "verified" else "unknown"
            note = "" if state == "removed" else "The later listing was not complete, so this name can still exist."
        shown = artifact({**(b or a), "id": None})
        out["counts"][state] = out["counts"].get(state, 0) + 1
        if state != "unchanged":
            out["items"].append({**{k: shown[k] for k in ("name", "defanged", "is_dir", "category", "category_label")}, "state": state, "fields": fields, "note": note, "size": shown["size"], "listed_modified": shown["listed_modified"]})
    order = {"added": 0, "removed": 1, "changed": 2, "unknown": 3}
    out["items"].sort(key=lambda e: (order[e["state"]], e["name"].lower()))
    out["note"] = "Removed means that the name is not in the later complete listing. It does not show who removed it or when." if out["counts"].get("removed") else ""
    return out


def _day(value: Any) -> str:
    return str(value or "")[:16].replace("T", " ") + " UTC" if value else ""


def brief(view: Dict[str, Any]) -> Dict[str, Any]:
    """Fixed sentences from the fields of the view. No language model and no conclusion beyond them."""
    where, state, arts, past, refs = view["identity"]["defanged"], view["verification"], view["artifacts"], view["history"], view["references"]
    item = lambda kind, text, *sources: {"kind": kind, "text": text, "sources": list(sources)}
    seen = [item("fact", f"{state['label']}{', last check ' + _day(state['checked_at']) if state['checked_at'] else ''}. {state['statement']}", "MANTIS" if state["checked_at"] else "")] if state["status"] != "reported" else []
    if arts["files"]:
        kinds = ", ".join(f"{c['count']} × {c['label'].lower()}" for c in arts["categories"][:6])
        seen.append(item("fact", f"{arts['files']} listed file(s): {kinds}. The type comes from the file name.", "MANTIS"))
        if arts["listed_dates"]:
            seen.append(item("fact", f"The server lists file dates from {arts['listed_dates']['oldest'][:10]} to {arts['listed_dates']['newest'][:10]}. The operator can set them freely.", "MANTIS"))
    if arts["sensitive"]:
        seen.append(item("fact", f"{sum(s['count'] for s in arts['sensitive'])} file name(s) suggest private data ({', '.join(s['kind'].replace('_', ' ') for s in arts['sensitive'])}). MANTIS did not open them.", "MANTIS"))
    if past["first_observed"]:
        seen.append(item("fact", f"Observed by MANTIS from {_day(past['first_observed'])} to {_day(past['last_observed'] or past['first_observed'])}.", "MANTIS"))
    if past["changes"]:
        seen.append(item("fact", f"{len(past['changes'])} recorded change(s) between checks, the newest noticed on {_day(past['changes'][0]['detected_at'])}.", "MANTIS"))
    claims = [item("provider_claim", f"{_provider_label(r['provider'])} indexed the address{', observed ' + str(r['observed_at'])[:10] if r['observed_at'] else ' without a stored observation time'}.", r["provider"]) for r in {r["provider"]: r for r in past["provider_reports"]}.values()]
    solid = [r for r in refs if r["evidence_class"] in (LOCAL, PROVIDER)]
    claims += [item("provider_claim", f"{r['name']}: {r['statement']}", r["source_label"]) for r in solid[:8]]
    claims = claims[:12]
    chosen, scope = view["role"], view["relevance"]
    reading = [item("interpretation", f"{scope['label']}: {scope['statement']}", *(b["text"] for b in scope["basis"][:4]))]
    reading += [item("interpretation", f"{chosen['label']}: {chosen['statement']}", *chosen["signs"])]
    reading += [item("interpretation", f"{other['label']}: {other['statement']}", *other["signs"]) for other in chosen["other"]]
    loose = [r for r in refs if r["evidence_class"] == UNVERIFIED or r["kind"] == "cve"]
    if loose:
        reading.append(item("interpretation", f"Names equal to known names or identifiers: {', '.join(dict.fromkeys(r['name'] for r in loose[:8]))}. A name alone is no identification.", *dict.fromkeys(r["source_label"] for r in loose)))
    if view["review"]["value"]:
        reading.insert(0, item("interpretation", f"Assessment of an analyst: {view['review']['label']}.{' ' + view['review']['note'] if view['review']['note'] else ''}", "Analyst"))
    questions = []
    if state["status"] != "confirmed":
        questions.append("Is there a directory listing at this address now?")
    if chosen["value"] == "unclassified":
        questions.append("Who operates the directory, and for what purpose?")
    if solid:
        questions.append("Did the reported activity use this directory, or only the same host?")
    if any(r["kind"] == "malware" for r in loose):
        questions.append("Are the files with known names really these tools? Only a hash or an analysis can show it.")
    if chosen["value"] == "software_mirror" and (solid or loose):
        questions.append("Is a mirror misused, or are the names part of its normal packages?")
    if arts["sensitive"]:
        questions.append("Does the owner know that these files are public?")
    if not past["comparable"]:
        questions.append("How did the content change over time? There are no two saved snapshots to compare.")
    return {"headline": f"{chosen['label']} · {state['label']} · {where}", "sections": [s for s in (
        {"id": "observed", "title": "Observed", "items": seen}, {"id": "reported", "title": "Reported by sources", "items": claims}, {"id": "interpretation", "title": "Interpretation", "items": reading}) if s["items"]],
        "questions": questions, "limitations": view["limitations"], "method": "Fixed rules, no AI"}


def view(row: Dict[str, Any], sources: List[Dict[str, Any]], files: List[Dict[str, Any]], *, shared: bool = False, known: Optional[Dict[str, Any]] = None, detail: bool = False,
         snapshots: Iterable[Dict[str, Any]] = (), changes: Iterable[Dict[str, Any]] = (), incomplete: bool = False, transient: bool = False, bookmark: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The contract for one directory. A list leaves out the brief, the files, the references and the coverage. The inclusion rule reads the same references in both.

    `transient` marks an answer that is only in memory, so the permission for storage does not decide whether it is shown."""
    if not transient and not readable(row, sources, shared):
        return restricted(row)
    snapshots, changes = list(snapshots), list(changes)
    items = artifacts(row, files)
    listed = [a for a in items if a["verification"] != "no_longer_listed"]
    refs, coverage = references(row, listed, known, detail)
    refs = provider_reports(sources) + refs
    status, label, statement = _STATUS.get(row.get("status"), _STATUS["error"])
    host = str(row.get("host") or "")
    platform = _known_host(host, sorted(ai_pivot_policy.SHARED_PLATFORM_DOMAINS))
    limits = ["File types come from names. MANTIS did not read, download or run any file."] if items else []
    if row.get("status") == "discovered":
        limits.append("The address comes from a search index. It can be old, and the page can be gone.")
    if incomplete:
        limits.append("The saved listing is not complete, because it was larger than the limit.")
    if platform:
        limits.append(f"The host belongs to {defang_ioc(platform)}, which many people share. Findings about the host say little about this directory.")
    if any(c["status"] == "unavailable" for c in coverage):
        limits.append("Not every local dataset could be read: " + ", ".join(c["label"] for c in coverage if c["status"] == "unavailable") + ".")
    limits.append("No match in a source does not show that a directory is harmless.")
    asked = [{"source": name, "label": _provider_label(name), "kind": "provider", "status": "reported", "records": 1, "as_of": next((s.get("observed_at") or s.get("discovered_at") or "" for s in sources if name in str(s.get("provider")).split(",")), "")} for name in providers_of(sources)]
    if row.get("last_checked"):
        asked.append({"source": "direct", "label": "Direct check by MANTIS", "kind": "direct", "status": status, "records": len(listed), "as_of": row["last_checked"]})
    ident = {"url": row.get("url"), "defanged": defang_ioc(row.get("url")), "host": host, "ip": row.get("ip") or None, "port": row.get("port"), "scheme": row.get("scheme"), "path": row.get("path"),
             "title": str(row.get("title") or "")[:300], "server": str(row.get("server") or "")[:200], "country": row.get("country") or None}
    out = {
        "contract": CONTRACT, "id": row.get("id"), "restricted": False, "stored": not transient, "identity": ident,
        "role": role(row, listed, [r for r in refs if r["evidence_class"] in (LOCAL, PROVIDER)]),
        "bookmark": {"notes": bookmark.get("notes") or "", "created_at": bookmark.get("created_at")} if bookmark else None,
        "relevance": relevance(row, refs, _mirror_signs(host, str(row.get("path") or ""), listed), platform),
        "review": {"at": row.get("reviewed_at") or None, "value": row.get("override") or None, "label": _REVIEW.get(row.get("override"), "Not reviewed"), "note": row.get("override_note") or "", "by": "analyst" if row.get("override") else None},
        "verification": {"status": status, "label": label, "statement": statement, "checked_at": row.get("last_checked") or None, "http_status": row.get("http_status"), "listing_type": row.get("listing_type") or None,
                         "listing_signs": row.get("listing_confidence"), "reason": str(row.get("error") or "")[:300]},
        "artifacts": {**artifact_summary(items), "complete": not incomplete, **artifact_state(row, items, incomplete)}, "references": refs, "reference_count": len(refs), "history": history(row, sources, files, snapshots, changes),
        "provenance": [{"provider": name, "label": _provider_label(name) if name not in DIRECT else "Direct check", "kind": str(s.get("source_kind") or "").split("#")[0], "query": s.get("query") or "", "job_id": s.get("job_id"), "recorded_at": s.get("discovered_at")}
                       for s in sources for name in str(s.get("provider") or "").split(",") if name],
        "coverage": asked + coverage, "data_usage": data_usage(sources, shared, refs), "limitations": limits,
    }
    if detail:
        out["artifacts"]["items"] = items
        out["brief"] = brief(out)
    else:
        del out["references"], out["coverage"], out["limitations"]
    return out


# ---- Case Manager ----
_OWN = {"listing", "c2_hunting_catalog"}  # read or written by MANTIS itself


def _may_keep(names: Iterable[str], shared: bool) -> bool:
    """All analysts of a Team Server read its cases, so there a record also needs the permission to pass it on."""
    return all(n in _OWN or may_store(n, not shared) and (not shared or may_export(n)) for n in names)


class NotAllowed(ValueError):
    """The record cannot become evidence. The text is safe to show."""


def case_evidence(record: Dict[str, Any], wanted: List[Dict[str, str]], shared: bool) -> List[Dict[str, Any]]:
    """Evidence for the Case Manager, built from the saved record and never from what a browser sends."""
    if record["restricted"]:
        raise NotAllowed(record["reason"])
    where, state, times = record["identity"]["defanged"], record["verification"], record["history"]
    providers = [p["provider"] for p in record["provenance"] if p["provider"] not in DIRECT]
    direct = state["status"] != "reported"
    if not direct and not _may_keep(providers, shared):
        raise NotAllowed("The terms of a source do not clearly allow to keep this record in a case that several analysts read.")
    named = [_provider_label(n) for n in dict.fromkeys(providers) if _may_keep([n], shared)]
    common = {"directory": where, "relevance": record["relevance"]["label"], "relevance_statement": record["relevance"]["statement"], "first_observed": times["first_observed"] or "Not observed by MANTIS", "last_observed": times["last_observed"] or "Not observed by MANTIS"}
    out = []
    for want in wanted:
        kind, key = str(want.get("kind") or ""), str(want.get("id") or "")
        if kind == "directory":
            identity, title = [where, state["status"], state["checked_at"]], f"Open directory {where}"
            basis = [b for b in record["relevance"]["basis"] if b["kind"] in {"review", "mirror"}]
            snapshot = {"record_type": "directory", "classification": "observed metadata" if direct else "provider reported", "verification_status": f"{state['label']}. {state['statement']}",
                        "sources": (["Direct check by MANTIS"] if direct else []) + named, "listed_files": record["artifacts"]["files"], "artifact_state": record["artifacts"]["state_label"], "basis": [b["text"] for b in basis]}
            seen, limits = state["checked_at"] or "", record["limitations"]
        elif kind == "artifact":
            item = next((a for a in record["artifacts"]["items"] if str(a["id"]) == key), None)
            if item is None:
                raise NotAllowed("This artifact is not part of the saved directory.")
            identity, title = [where, item["name"], item["size"], item["listed_modified"], item["reported_hash"]], f"Listed artifact {item['name'][:150]} at {where}"
            hashed = item["hash_in_name"]
            snapshot = {"record_type": "artifact metadata", "name": item["name"], "file_type": f"{item['category_label']}, from the {item['category_basis']}" if item["category"] != "unknown" else "Unknown", "size": item["size"] if item["size"] is not None else "Not stated", "listed_date": item["listed_modified"] or "Not stated",
                        "reported_hash": "None reported" if not item["reported_hash"] else f"{item['reported_hash'].get('type')} {item['reported_hash'].get('value')}", **({"hash_in_name": f"{hashed['type']} {hashed['value']}. {hashed['status']}"} if hashed else {}),
                        "classification": "observed metadata", "verification_status": {"listed": "In the last listing", "no_longer_listed": "Not in the last complete listing", "unknown": "Not known since the last check"}[item["verification"]], "sources": ["Direct check by MANTIS"],
                        "first_recorded": item["first_recorded"], "last_recorded": item["last_recorded"]}
            seen, limits = item["last_recorded"] or "", ["MANTIS did not read, download or run this file. The name does not show what it does.", *([item["sensitive"]["reason"]] if item["sensitive"] else [])]
        elif kind == "reference":
            ref = next((r for r in record["references"] if r["id"] == key), None)
            if ref is None:
                raise NotAllowed("This reference is not part of the current record.")
            sources = [ref["source"], *(ref.get("providers") or [])]
            if not _may_keep(sources, shared):
                raise NotAllowed("The terms of a source do not clearly allow to keep this reference in a case.")
            identity, title = [where, ref["id"]], f"{ref['source_label']}: {ref['name'][:150]} ({where})"
            snapshot = {"record_type": f"{ref['kind'].replace('_', ' ')} reference", "name": ref["name"], "matched_on": ref["matched_on"], "matched_value": defang_ioc(ref["matched_value"]) if ref["matched_on"] == "address" else _PERSONAL.sub("[address removed]", ref["matched_value"]), "applies_to": ref["scope"],
                        "classification": ref["evidence_class"].replace("_", " "), "verification_status": ref["verification"], "statement": ref["statement"], "sources": [ref["source_label"], *(_provider_label(p) for p in ref.get("providers") or [])],
                        "reported_at": ref["reported_at"] or "Not stated"}
            seen, limits = ref["reported_at"], [EVIDENCE_CLASSES[ref["evidence_class"]], "It does not show who operates the directory."]
        else:
            raise NotAllowed("Unknown kind of record.")
        digest = hashlib.sha256(json.dumps([kind, *identity]).encode()).hexdigest()[:24]
        out.append({"kind": "intelligence", "title": title, "source": "OpenDir Hunt", "record_id": f"opendir:{digest}", "collected_at": state["checked_at"] or times["first_recorded"] or "", "published_at": "", "url": "", "verified": False, "note": "", "ttps": [],
                    "snapshot": {k: v for k, v in {**snapshot, **common, "seen": seen or "Not stated", "limitations": limits}.items() if v not in ([], None)}})
    return out
