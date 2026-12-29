"""Reference information for every profile, and the assessment library: which public checks exist for a CVE.

The library holds descriptions only. An administrator adds two index files: `cves.json` of the Nuclei templates (MIT license), and
`script.db` of an installed Nmap. Nmap scripts have their own license (NPSL), so MANTIS keeps their names and categories
and links to the documentation. No check is stored or run here.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from .db import connect, loads, now, organization

MAX_BYTES = 50 * 1024 * 1024
SOURCES = {"nuclei": "Nuclei templates (MIT)", "nmap": "Nmap scripts (documentation links)"}
CAREFUL = ("intrusive", "exploit", "brute", "dos", "fuzzer", "malware")


def _nuclei(text: str) -> List[tuple]:
    out = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
            info, name = item["Info"], str(item["ID"])
        except (ValueError, KeyError, TypeError) as exc:
            raise ValueError(f"Line {number} is not an entry of cves.json from nuclei-templates.") from exc
        path = str(item.get("file_path") or "")
        safe = re.fullmatch(r"[\w./-]+", path) and ".." not in path
        out.append(("nuclei", name[:200], str(info.get("Name") or "")[:300], str(info.get("Severity") or "").lower()[:20], json.dumps([path.split("/")[0]] if safe else []), name.upper() if re.fullmatch(r"(?i)CVE-\d{4}-\d{4,19}", name) else "",
                    str(info.get("Description") or "")[:600], f"https://github.com/projectdiscovery/nuclei-templates/blob/main/{path}" if safe else ""))
    return out


def _nmap(text: str) -> List[tuple]:
    out = []
    for name, categories in re.findall(r'Entry\s*\{\s*filename\s*=\s*"([\w.-]+)\.nse"\s*,\s*categories\s*=\s*\{([^}]*)\}', text):
        cve = re.search(r"cve-?(\d{4})-(\d{4,})", name, re.I)
        out.append(("nmap", name, name, "", json.dumps(re.findall(r'"([\w-]+)"', categories)), f"CVE-{cve[1]}-{cve[2]}" if cve else "", "", f"https://nmap.org/nsedoc/scripts/{name}.html"))
    return out


# ---- Reference ----
ASSET_CLASSES = {
    "domain": ("Domain", "A domain or subdomain, such as vpn.example.com."), "ip": ("IP address", "One IPv4 or IPv6 address."), "network": ("Network", "A range in CIDR form, such as 203.0.113.0/28."), "webapp": ("Web application", "A site with its scheme and port. Paths belong to findings."),
    "app": ("Application", "Software without an address of its own, such as an internal program."), "repo": ("Repository", "A source code repository. SARIF results can belong to it."), "cloud": ("Cloud resource", "A bucket, account or service of a cloud provider. MANTIS lists it only when you or a file name it."),
    "asn": ("Autonomous system", "The number of a network operator, such as AS64500."), "certificate": ("Certificate", "A TLS certificate by its fingerprint. Nmap results with ssl-cert add it."),
}
EXPOSURE_CLASSES = {  # category: (what it means, how to fix it, how to verify the fix)
    "vulnerability": ("A CVE that a check reported or that fits the installed version.", "Install the fixed version, or apply the mitigation of the vendor.", "Record the new version and repeat the check."),
    "configuration_weakness": ("A setting that makes an attack easier.", "Change the setting as the check or the vendor describes.", "Repeat the same check."),
    "sensitive_file_exposure": ("A file with internal data can be read without a login.", "Remove the file from the web root or require a login. Replace every secret it held.", "Request the address again and look at the access log for earlier downloads."),
    "backup_file_exposure": ("A backup or database dump can be downloaded.", "Remove the file and store backups outside the web root. Treat its content as disclosed.", "Request the address again and check the access log."),
    "directory_exposure": ("The server lists the files of a folder.", "Turn off directory listing and remove files that nobody needs.", "Open the folder again."),
    "tls_weakness": ("An old protocol, a weak cipher or a certificate problem.", "Allow only TLS 1.2 and 1.3, and install a valid certificate.", "Repeat the TLS check."),
    "database_exposure": ("A database port answers from outside.", "Limit the port to the systems that need it, and require a login.", "Repeat the port scan from the same place."),
    "cms_finding": ("A problem in a content management system or its plugins.", "Update the system and its plugins, and remove those that nobody uses.", "Compare the installed versions and repeat the check."),
    "secret_exposure": ("A password, key or token is in code or in a public file.", "Replace the secret first, then remove it from the file and its history.", "Confirm that the old secret was withdrawn. Do not test it."),
    "subdomain_takeover": ("A DNS name points to a service that nobody owns any more.", "Remove the DNS record, or register the service again.", "Resolve the name again."),
    "threat_relevance": ("Intelligence that concerns the organization and needs work.", "Decide what the report means for your systems, and add the steps.", "Say in the finding what was checked."),
    "credential_exposure": ("Accounts of the organization, or logins for its sites, are in a stealer log.", "Reset the passwords, end open sessions, require a second factor and look for infected computers.", "Confirm the reset in the identity system. Do not test the stolen password."),
    "data_breach": ("A breach report names the organization, a subsidiary or its domain.", "Find out which data and accounts are concerned, and follow the incident process.", "Record what was confirmed and by whom."),
}
STATE_TEXTS = {
    "confirmed_affected": "The version is in the affected range and a verified check of another tool found the CVE, or an analyst decided so.", "version_match": "The installed version is in the affected range.", "potentially_affected": "A check reported the CVE, or the version is a distribution build that may contain the fix.",
    "product_match": "Only the product matches. Nothing shows that this installation is affected.", "version_unknown": "The CVE has affected versions, but the installed version is not known.", "configuration_unknown": "The version is affected only together with something else that is not known.",
    "not_applicable": "The version, the platform or an analyst rules the CVE out.", "remediated": "The product was affected before and now has a version outside the range.", "insufficient_evidence": "The facts contradict each other or are too old.",
}
IMPORT_SOURCES = {
    "inventory": ("Your own list of assets and software.", "CSV with the column value, or a JSON list."), "nmap": ("Open ports, services, versions and certificates.", "nmap -oX"), "nuclei": ("Results of Nuclei templates.", "nuclei -jsonl or -json-export"),
    "findings": ("Findings of another scanner. The CSV exports of Nessus and Greenbone work without changes.", "CSV or JSON with an asset and a title or CVE"), "sarif": ("Results of code, secret and configuration scanners.", "SARIF 2.1.0"), "cyclonedx": ("The software components of one asset.", "CycloneDX in JSON"),
}


def reference() -> Dict[str, Any]:
    """The words of this module and what they mean. Fixed texts, the same for every profile."""
    from . import applicability, findings, imports, products, relevance
    spellings: Dict[str, List[str]] = {}
    for spelling, name in products.ALIASES.items():
        spellings.setdefault(name.replace("\\", ""), []).append(spelling.replace("_", " "))
    return {
        "assets": [{"key": k, "label": v[0], "text": v[1]} for k, v in ASSET_CLASSES.items()],
        "exposures": [{"key": k, "label": findings.CATEGORIES[k], "text": v[0], "fix": v[1], "verify": v[2], "group": "Exposed data" if k in findings.DATA_EXPOSURE else "Vulnerabilities"} for k, v in EXPOSURE_CLASSES.items()],
        "states": [{"key": k, "text": v, "vex": applicability.VEX[k]} for k, v in STATE_TEXTS.items()],
        "imports": [{"key": k, "label": imports.FORMATS[k], "text": v[0], "create": v[1], "limit": imports._LIMITS.get(k, "")} for k, v in IMPORT_SOURCES.items()],
        "sectors": [{"key": k, "words": v.split("|")} for k, v in sorted(relevance.SECTORS.items())],
        "products": [{"key": k, "names": sorted(v)} for k, v in sorted(spellings.items())],
    }


def load(source: str, raw: bytes) -> int:
    """Replaces the entries of one source."""
    if source not in SOURCES or not raw or len(raw) > MAX_BYTES:
        raise ValueError("Choose cves.json or script.db, up to 50 MB.")
    try:
        rows = (_nuclei if source == "nuclei" else _nmap)(raw.decode("utf-8-sig"))
    except UnicodeDecodeError as exc:
        raise ValueError("The file is not UTF-8 text.") from exc
    if not rows:
        raise ValueError("The file holds no entries.")
    with connect(write=True) as db:
        db.execute("DELETE FROM aem_catalog WHERE source=?", (source,))
        db.executemany("INSERT OR IGNORE INTO aem_catalog VALUES(?,?,?,?,?,?,?,?,?)", [(*r, now()) for r in rows])
    return len(rows)


def search(user: Dict[str, Any], q: str = "", source: str = "", org_id: int = 0, limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    """With `org_id` only checks for CVEs that may concern this organization."""
    where, args = ["1"], []
    if source:
        where.append("source=?")
        args.append(source)
    for word in q.split()[:6]:
        where.append("(name LIKE ? ESCAPE '^' OR title LIKE ? ESCAPE '^' OR description LIKE ? ESCAPE '^' OR categories LIKE ? ESCAPE '^')")
        args += ["%" + re.sub(r"([%_^])", r"^\1", word) + "%"] * 4
    with connect() as db:
        if org_id:
            organization(db, org_id, user)
            where.append("cve IN (SELECT cve FROM aem_applicability WHERE org_id=? AND COALESCE(NULLIF(override_state,''), state) NOT IN ('not_applicable','remediated'))")
            args.append(org_id)
        clause = " AND ".join(where)
        rows = [loads(r, "categories") for r in db.execute(f"SELECT * FROM aem_catalog WHERE {clause} ORDER BY name DESC LIMIT ? OFFSET ?", (*args, limit, offset))]
        for row in rows:
            row["careful"] = [c for c in row["categories"] if c in CAREFUL]
        state = {r["source"]: {"entries": r["n"], "imported_at": r["at"]} for r in db.execute("SELECT source, COUNT(*) AS n, MAX(imported_at) AS at FROM aem_catalog GROUP BY source")}
        return {"items": rows, "total": db.execute(f"SELECT COUNT(*) FROM aem_catalog WHERE {clause}", args).fetchone()[0], "sources": state}
