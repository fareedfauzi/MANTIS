"""Assessment library: which public checks exist for a CVE.

It holds descriptions only. An administrator adds two index files: `cves.json` of the Nuclei templates (MIT license), and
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
