"""Reads results of assessments that the organization ran itself: Nuclei JSONL, Nmap XML, SARIF 2.1.0, tables of findings, CycloneDX and inventory files.

A file is untrusted text and can hold secrets that a check found. Requests, responses and extracted secrets are never
stored. Identifiers, paths and extracted values keep only what such a field may hold, and other text passes `redact()`. An import is one transaction: a file that cannot be read changes nothing.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Dict, Iterator, List
from urllib.parse import urlsplit

from . import findings, inventory, products
from .db import NotFound, audit, connect, host_of, loads, moment, now, organization, seen_at, user_name

MAX_BYTES = 25 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_RESULTS = 50_000
EXCERPT = 512
MAX_TEXT = 16 * 1024  # of one value; what is kept of it is far shorter
FORMATS = {"inventory": "Inventory (CSV or JSON)", "nuclei": "Nuclei JSONL", "nmap": "Nmap XML", "sarif": "SARIF 2.1.0", "findings": "Findings (CSV or JSON)", "cyclonedx": "CycloneDX SBOM (JSON)"}
API_FORMATS = {"gitguardian": "GitGuardian API", "intruder": "Intruder API"}  # written by exposures.py, not from a file
FOR_ONE_ASSET = ("sarif", "cyclonedx")  # these files can describe one asset without naming it
SEVERITIES = ("critical", "high", "medium", "low", "info")

# ---- Secrets ----
HIDDEN = "[REDACTED]"
_SECRETS = [(re.compile(pattern, flags), new) for pattern, flags, new in (
    (r"-----BEGIN [A-Z0-9 ]*(?:PRIVATE KEY|CERTIFICATE REQUEST)[^-]*-----.*?(?:-----END [A-Z0-9 ]*-----|\Z)", re.S, HIDDEN),
    (r"(?im)^([ \t]{0,20}(?:[<>+-][ \t]{0,20})?(?:proxy-)?authorization|cookie|set-cookie|x-api-key|x-auth-token|x-csrf-token|x-amz-security-token)[ \t]{0,20}[:=].*$", 0, r"\1: " + HIDDEN),
    (r"(?i)\b((?:proxy-)?authorization|cookie|set-cookie|x-[a-z-]{0,40}?(?:key|token|secret)[a-z-]{0,40})\s{0,20}[:=]\s{0,20}[^'\"\n]+", 0, r"\1: " + HIDDEN),
    (r"(?i)\b(bearer|basic|digest|negotiate|ntlm)\s+[A-Za-z0-9._~+/=-]{6,}", 0, r"\1 " + HIDDEN),
    (r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?", 0, HIDDEN),
    (r"(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|github_pat_\w{20,}|glpat-[\w-]{16,}|xox[a-z]-[\w-]{10,}|AIza[\w-]{30,}|ya29\.[\w-]+|sk-[\w-]{16,}|[rs]k_(?:live|test)_\w{10,}|SG\.[\w-]{16,80}\.[\w-]{16,}|npm_\w{30,}|hooks\.slack\.com/services/\S+", 0, HIDDEN),
    (r"(?i)([a-z][a-z0-9+.-]{0,30}://)[^/\s:@'\"]*:[^/\s@'\"]+@", 0, r"\1" + HIDDEN + "@"),
    (r"(?i)((?:passw(?:or)?d|passwd|pwd|passphrase|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|credential|connection[_-]?string|dsn|session(?:id)?)[\w.-]{0,60}[\"']?\s{0,20}(?:=>|[:=])\s{0,20})(\"[^\"]*\"|'[^']*'|[^\s,;&}<]+)", 0, r"\1" + HIDDEN),
    (r"(?m)^([ \t]{0,20}(?:export[ \t]{1,20})?[A-Z][A-Z0-9_]{2,}[ \t]{0,20}=[ \t]{0,20})\S.*$", 0, r"\1" + HIDDEN),  # lines of an .env file
)]
_LONG = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")


def redact(text: Any) -> str:
    """Text without known secrets and without long random strings. Every pattern is bounded, because the text comes from a file."""
    text = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(text or "")[:MAX_TEXT])
    for pattern, new in _SECRETS:
        text = pattern.sub(new, text)
    mixed = lambda s: sum(bool(re.search(c, s)) for c in ("[a-z]", "[A-Z]", "[0-9]")) == 3 or re.fullmatch(r"[0-9a-fA-F]{32,}", s)
    return _LONG.sub(lambda m: HIDDEN if mixed(m[0]) else m[0], text)


def excerpt(text: Any) -> str:
    return _cut(redact(text))


def without_values(problem: Any) -> str:
    """The reason why a row was refused, without the value it quotes. A cell in the wrong column can hold anything."""
    return re.sub(r"\".*\"|'.*'", "the value", str(problem))


def _cut(text: str) -> str:
    return text if len(text) <= EXCERPT else text[:EXCERPT - 1].rstrip() + "…"


def clean_url(url: Any) -> str:
    """Address and path. Values of parameters and parts of the path can hold session or reset keys, so only names and plain words stay."""
    text = str(url or "").strip()[:2048]
    try:
        parts = urlsplit(text)
        if not parts.scheme or not parts.hostname:
            return redact(text)[:300]
        host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
        names = [p.split("=", 1)[0] for p in parts.query.split("&") if p]
        return redact(f"{parts.scheme}://{host}{f':{parts.port}' if parts.port else ''}")[:300] + clean_path(parts.path) + (f"?{'&'.join(redact(n)[:40] for n in names[:10])}" if names else "")
    except ValueError:
        return redact(text)[:300]


_PART = re.compile(r"\.?(?:v?\d{1,3}|[A-Za-z]{1,30}(?:[-_.][A-Za-z]{1,30}){0,6}|[A-Za-z]{3,30}\d|cve[-_]\d{4}[-_]\d{4,7})(?:\.[A-Za-z][A-Za-z0-9]{0,5}){0,2}", re.I)
_BEFORE_KEY = re.compile(r"(?i)reset|token|key|invit|activat|confirm|verif|session|auth|magic|secret|passw|recover|unsubscribe|share|signed|callback|otp|sso|ticket")


def clean_path(path: str) -> str:
    """A path with its ordinary parts. "…" stands for a part that could be a key, for example after "reset"."""
    out, before = [], ""
    for part in path.split("/"):
        kept = not part or (_PART.fullmatch(part) and not (_BEFORE_KEY.search(before) and "." not in part) and not re.search(r"[a-z][A-Z].*[a-z][A-Z].*[a-z][A-Z]", part))
        out.append(part if kept else "…")
        before = part
    return redact("/".join(out))[:200]


def identifier(text: Any, limit: int = 200) -> str:
    """The ID of a template or rule: letters, digits and simple separators, without anything that looks like a key."""
    text = re.sub(r"[^\w .:/@+-]", "", str(text or ""))[:limit].strip()
    for pattern, new in _SECRETS:
        text = pattern.sub(new, text)
    return re.sub(r"[A-Za-z0-9]{20,}", lambda m: HIDDEN if re.search(r"\d", m[0]) and re.search(r"[A-Za-z]", m[0]) else m[0], text) or "unnamed"


# What a check may keep of an extracted value: a version with its product, a TLS or cipher name, a host name, a date.
_FACTS = re.compile(r"(?:[A-Za-z][A-Za-z .+-]{0,40}[/ ])?v?\d{1,5}(?:\.\d{1,6}){1,4}(?:[-.]?(?:rc|beta|alpha|p|h|build|sp)?\d{0,4})?(?: \([A-Za-z ]{1,30}\))?|(?:tls|ssl)v?[ _]?\d(?:[._]\d)?|(?:TLS|SSL|ECDHE|DHE|AES|RSA)[A-Z0-9_-]{3,60}"
                    r"|(?:\*\.)?(?:[a-z][a-z-]{0,40}\.){1,5}[a-z]{2,20}|\d{4}-\d{2}-\d{2}(?:[T ][\d:.+Z-]{0,30})?", re.I)


def facts(values: List[str]) -> str:
    return _cut(", ".join(v if len(v) <= 120 and _FACTS.fullmatch(v) else HIDDEN for v in (redact(w[:4096]).strip() for w in values[:50])))


def fingerprint(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()


# ---- What a file says about its own scope ----
def _covers(stats: Counter, seen: str = "", dated: bool = True, **more: Any) -> None:
    """Collects the time range and the scope of an import. Sets are written as their size."""
    scope = stats.setdefault("_scope", {"times": set(), "undated": 0})
    if seen and dated:
        scope["times"].add(seen)
    scope["undated"] += bool(seen and not dated)
    for key, value in more.items():
        if isinstance(value, set):
            scope.setdefault(key, set()).update(value)
        else:
            scope[key] = value


# ---- Nuclei ----
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}", re.I)
_CATEGORIES = (  # the first tag that fits decides
    ("subdomain_takeover", {"takeover"}), ("secret_exposure", {"token", "tokens", "secret", "secrets", "keys", "credential", "creds", "aws-key", "apikey"}),
    ("backup_file_exposure", {"backup", "backups", "bak", "dump", "sql-dump"}), ("directory_exposure", {"listing", "directory-listing", "dir-listing"}),
    ("sensitive_file_exposure", {"files", "file", "config", "env", "dotenv", "git", "logs", "exposure"}), ("tls_weakness", {"ssl", "tls"}),
    ("database_exposure", {"redis", "mongodb", "elasticsearch", "mysql", "postgresql", "postgres", "memcached", "cassandra", "couchdb", "db"}),
    ("cms_finding", {"wordpress", "wp-plugin", "wp", "drupal", "joomla", "magento"}),
)


def _nuclei_category(tags: set, cve: str) -> str:
    return "vulnerability" if cve else next((name for name, words in _CATEGORIES if tags & words), "configuration_weakness")


def _words(value: Any) -> List[str]:
    return [str(v).strip() for v in (value if isinstance(value, list) else str(value or "").split(",")) if str(v).strip()]


def _json_lines(raw: bytes) -> Iterator[Dict[str, Any]]:
    text = raw.decode("utf-8-sig")
    if text.lstrip().startswith("["):  # `nuclei -json-export` writes one list
        yield from json.loads(text)
        return
    for number, line in enumerate(text.split("\n"), start=1):
        if len(line) > MAX_LINE:
            raise ValueError(f"Line {number} is longer than 1 MB.")
        if line.strip():
            try:
                yield json.loads(line)
            except ValueError as exc:
                raise ValueError(f"Line {number} is not JSON.") from exc


def _nuclei(db, org: Dict[str, Any], raw: bytes, import_id: int, target: str, stats: Counter) -> None:
    for item in _json_lines(raw):
        if not isinstance(item, dict) or not item.get("template-id") or not isinstance(item.get("info"), dict):
            raise ValueError("This is not a Nuclei result file. Create it with nuclei -jsonl.")
        stats["results"] += 1
        _limit(stats)
        if item.get("matcher-status") is False:
            stats["not matched"] += 1
            continue
        info, template = item["info"], identifier(item["template-id"])
        found = info.get("classification") if isinstance(info.get("classification"), dict) else {}
        cve = next((m[0].upper() for v in [*_words(found.get("cve-id")), template] if (m := _CVE.search(v))), "")
        tags, severity = {t.lower() for t in _words(info.get("tags"))}, str(info.get("severity") or "").lower()
        severity = severity if severity in SEVERITIES else "medium" if severity else "info"
        stated = _stated(item.get("timestamp"))
        _covers(stats, seen_at(item.get("timestamp")), stated, checks={template})
        where, seen = str(item.get("matched-at") or item.get("host") or item.get("url") or ""), seen_at(item.get("timestamp"))
        host = host_of(where) or host_of(str(item.get("host") or ""))
        try:
            kind, value = inventory.canonical("ip" if re.fullmatch(r"[\d.]+|.*:.*:.*", host) else "domain", host)
        except ValueError:
            stats["without an address"] += 1
            continue
        asset_id = _asset(db, org, kind, value, "Nuclei", seen, stats)
        for field in ("request", "response", "curl-command"):
            stats["fields not stored"] += bool(item.get(field))
        category, place = _nuclei_category(tags, cve), clean_url(where)
        detail = {"template": template, "matcher": redact(item.get("matcher-name"))[:120], "where": place, "severity": severity, "verified_template": bool((info.get("metadata") or {}).get("verified")) if isinstance(info.get("metadata"), dict) else False, **({} if stated else {"undated": True})}
        # What a check extracted can be the secret itself. It stays only when the check reads a version or a certificate.
        if item.get("extracted-results"):
            if tags & {"tech", "detect", "version", "ssl", "tls", "dns"} and category not in ("secret_exposure", "sensitive_file_exposure", "backup_file_exposure"):
                text = facts(_words(item["extracted-results"]))
                detail["extracted"] = text
                stats["secrets removed"] += text.count(HIDDEN)
            else:
                stats["fields not stored"] += 1
        title = redact(info.get("name") or template)[:300]
        note = inventory.observe(db, org["id"], asset_id, "Nuclei", "check", f"{title} at {place}", seen, {**detail, **({"cve": cve} if cve else {})}, import_id)
        if template == "tech-detect" and detail["matcher"]:
            inventory.put_technology(db, org["id"], asset_id, "observed", "Nuclei", seen, product=detail["matcher"].replace("-", " "), observation_id=note)
            stats["technologies"] += 1
        elif severity == "info" and not cve:
            stats["information only"] += 1
        else:
            _finding(db, org, asset_id, stats, "Nuclei", fingerprint(template, place, detail["matcher"]), note, seen, category=category, cve=cve, title=title, severity=severity, port=_port(where),
                     action=excerpt(info.get("remediation")))


def _stated(value: Any) -> bool:
    """Whether the file itself says when this was seen. Without a time the record gets the time of the import, which proves nothing about its age."""
    return bool(when := moment(value)) and when <= now()


def _port(url: str) -> int | None:
    try:
        parts = urlsplit(url if "://" in url else f"//{url}")
        return parts.port or {"http": 80, "https": 443}.get(parts.scheme)
    except ValueError:
        return None


# ---- Nmap ----
_DATABASES = {"redis": "Redis", "mongodb": "MongoDB", "mongod": "MongoDB", "elasticsearch": "Elasticsearch", "mysql": "MySQL", "postgresql": "PostgreSQL", "ms-sql-s": "Microsoft SQL Server", "oracle-tns": "Oracle Database",
              "memcached": "Memcached", "memcache": "Memcached", "couchdb": "CouchDB", "cassandra": "Cassandra"}
_GUESSES = {"vulners", "vulscan", "vulscan.nse"}  # list every CVE of a version, without a check


def _nmap(db, org: Dict[str, Any], raw: bytes, import_id: int, target: str, stats: Counter) -> None:
    from defusedxml import ElementTree
    from defusedxml.common import DefusedXmlException
    try:
        root = ElementTree.fromstring(raw)  # Nmap writes a DOCTYPE without a subset. Entities and outside references are refused.
    except DefusedXmlException as exc:
        raise ValueError("The file defines XML entities. Nmap does not write any, so the file was not read.") from exc
    except ElementTree.ParseError as exc:
        raise ValueError("This is not a complete XML file. Create it with nmap -oX.") from exc
    if root.tag != "nmaprun":
        raise ValueError("This is not an Nmap file. Create it with nmap -oX.")
    arguments = root.get("args") or ""  # read for these options only, because an argument can hold a password
    ports = [(i.get("protocol") or "tcp", i.get("services") or "") for i in root.findall("scaninfo")]
    _covers(stats, ports=", ".join(f"{kind}: {_short(listed)}" for kind, listed in ports)[:300], _ports=[_port_ranges(listed) for _, listed in ports], scripts=bool(re.search(r"(?:^|\s)(?:-sC|-A|--script)", arguments)), hosts_down=0)
    if not ports:
        _covers(stats, limits={"The file does not say which ports were scanned."})
    for host in root.iter("host"):
        addresses = [a.get("addr", "") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
        status = host.find("status")
        if not addresses or (status is not None and status.get("state") != "up"):
            stats["hosts not up"] += 1
            _covers(stats, hosts_down=stats["hosts not up"])
            continue
        seen = seen_at(host.get("endtime") or host.get("starttime") or root.get("start"))
        guess = max(((int(m.get("accuracy") or 0), (m.find("osclass").get("osfamily") if m.find("osclass") is not None else "") or "") for m in host.iter("osmatch")), default=(0, ""))
        platform = {"windows": "windows", "linux": "linux", "mac os x": "macos", "macos": "macos"}.get(guess[1].lower(), "") if guess[0] >= 95 else ""
        asset_id = _asset(db, org, "ip", addresses[0], "Nmap", seen, stats, platform=platform)
        _covers(stats, seen, bool(host.get("endtime") or host.get("starttime") or root.get("start")))
        inventory.observe(db, org["id"], asset_id, "Nmap", "scan", f"Scanned: {sum(p.find('state') is not None and p.find('state').get('state') == 'open' for p in host.iter('port'))} open ports", seen, {}, import_id)
        for name in host.iter("hostname"):
            if name.get("type") == "user":  # a reverse name often belongs to the network operator
                try:
                    other = _asset(db, org, "domain", name.get("name", ""), "Nmap", seen, stats)
                except ValueError:
                    continue
                db.execute("INSERT INTO aem_relations VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen)", (org["id"], other, asset_id, "resolves to", seen))
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            stats["results"] += 1
            _limit(stats)
            number, protocol, service = int(port.get("portid") or 0), str(port.get("protocol") or "tcp")[:10], port.find("service")
            get = (lambda k: redact(service.get(k))[:200]) if service is not None else (lambda k: "")
            name, product, version = get("name"), get("product"), get("version")
            confidence = int(service.get("conf") or 0) * 10 if service is not None and str(service.get("conf") or "").isdigit() else None
            probed = service is not None and service.get("method") == "probed"
            note = inventory.observe(db, org["id"], asset_id, "Nmap", "service", f"{number}/{protocol} open: {' '.join(filter(None, (name, product, version))) or 'unknown service'}", seen,
                                     {"confidence": confidence, "identified_by": "answer of the service" if probed else "port number only"}, import_id)
            inventory.put_service(db, org["id"], asset_id, protocol, number, seen, name, product, version, confidence)
            stats["services"] += 1
            cpes = [c for e in (service.findall("cpe") if service is not None else []) if (c := products.cpe_23(e.text or "")).startswith("cpe:2.3:a:")]
            if probed and (product or cpes):
                inventory.put_technology(db, org["id"], asset_id, "observed", "Nmap", seen, product=product, version=version, cpe=cpes[0] if cpes else "", observation_id=note)
                stats["technologies"] += 1
            if name in _DATABASES and inventory._asset_row(db, org["id"], asset_id)["exposure"] != "internal" and not _is_private(addresses[0]):
                _finding(db, org, asset_id, stats, "Nmap", fingerprint(addresses[0], protocol, number, "database"), note, seen, category="database_exposure", title=f"{_DATABASES[name]} answers on port {number}", severity="high", port=number,
                         action="Confirm where this port can be reached from, and limit it to the systems that need it.")
            for script in port.findall("script"):
                _nmap_script(db, org, asset_id, script, number, seen, import_id, stats)
        for scripts in host.findall("hostscript"):
            for script in scripts.findall("script"):
                _nmap_script(db, org, asset_id, script, None, seen, import_id, stats)


_REPORT_LINES = re.compile(r"(?i)\s*(?:VULNERABLE:|State:\s*(?:NOT |LIKELY )?VULNERABLE(?:\s*\((?:Exploitable|DoS)\))?|IDs?:(?:\s*[A-Z]{2,8}:(?:CVE-)?\d[\d-]{0,20}){1,10}|Risk factor:\s*(?:critical|high|medium|low)|Disclosure date:\s*[\d-]{4,10}|https?://\S{1,200})\s*")


def _report(output: str) -> str:
    """The lines of a vulnerability script that have a fixed meaning. Free lines can quote what the script read."""
    return excerpt("\n".join(clean_url(line) if "://" in line else line.strip() for line in output[:MAX_TEXT].splitlines() if _REPORT_LINES.fullmatch(line)))


def _nmap_script(db, org, asset_id: int, script, port: int | None, seen: str, import_id: int, stats: Counter) -> None:
    name, output = identifier(script.get("id"), 120), str(script.get("output") or "")
    if name == "ssl-cert":
        return _certificate(db, org, asset_id, script, port, seen, import_id, stats)
    if name in _GUESSES:
        stats["version guesses skipped"] += 1
        return
    verdict = re.search(r"State:\s*((?:NOT |LIKELY )?VULNERABLE)(?:\s*\(([^)]*)\))?", output)
    if not verdict or verdict[1].startswith("NOT"):
        return
    cve = (m[0].upper() if (m := _CVE.search(output)) else f"CVE-{m[1]}-{m[2]}" if (m := re.search(r"cve-?(\d{4})-(\d{4,})", name, re.I)) else "")
    text = _report(output)
    stats["secrets removed"] += text.count(HIDDEN)
    note = inventory.observe(db, org["id"], asset_id, "Nmap", "check", f"{name}: {verdict[1].lower()}", seen, {"script": name, "output": text, "verified_template": False, **({"cve": cve} if cve else {})}, import_id)
    _finding(db, org, asset_id, stats, "Nmap", fingerprint(asset_id, port, name, cve), note, seen, category="vulnerability" if cve else "configuration_weakness", cve=cve, title=cve and f"{cve} reported by {name}" or f"Reported by {name}",
             severity="high" if verdict[1] == "VULNERABLE" else "medium", port=port)


def _port_ranges(text: str) -> List[tuple]:
    return [(int(a), int(b or a)) for a, b in re.findall(r"(\d{1,5})(?:-(\d{1,5}))?", text)]


def _short(text: str) -> str:
    parts = text.split(",")
    return text if len(text) <= 80 else f"{len(parts)} ranges, {sum(b - a + 1 for a, b in _port_ranges(text)):,} ports"


def _nmap_covered(scope: Dict[str, Any]):
    """Whether this scan looked at the place of a finding again."""
    def covered(finding) -> bool | None:
        ranges = [r for part in scope.get("_ports") or [] for r in part]
        if finding["port"] and ranges and not any(a <= finding["port"] <= b for a, b in ranges):
            return False
        if finding["category"] != "database_exposure" and not scope.get("scripts"):  # a script reported it, and this scan ran none
            return False
        # Which scripts ran is not in the file, so only the port itself counts as checked.
        return True if ranges and finding["category"] == "database_exposure" else None
    return covered


def _certificate(db, org, asset_id: int, script, port: int | None, seen: str, import_id: int, stats: Counter) -> None:
    """The fingerprint, name and end date of a certificate. Nmap writes them as a table."""
    read = lambda table, key: next((e.text or "" for e in (table if table is not None else ()) if e.tag == "elem" and e.get("key") == key), "")
    part = lambda key: next((t for t in script.findall("table") if t.get("key") == key), None)
    digest = read(script, "sha256") or read(script, "sha1")
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", digest):
        return
    name, ends = redact(read(part("subject"), "commonName"))[:200], moment(read(part("validity"), "notAfter"))
    issuer = redact(read(part("issuer"), "organizationName") or read(part("issuer"), "commonName"))[:200]
    host = inventory._asset_row(db, org["id"], asset_id)
    cert_id, new = inventory.put_asset(db, org, "certificate", digest, "observed", "Nmap", seen, name=name)
    if new:  # it belongs to whoever runs the host
        db.execute("UPDATE aem_assets SET approval=?, ownership=? WHERE id=?", (host["approval"], host["ownership"], cert_id))
    stats["new assets"] += new
    stats["certificates"] += 1
    db.execute("INSERT INTO aem_relations VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE SET last_seen=MAX(last_seen, excluded.last_seen)", (org["id"], asset_id, cert_id, "presents", seen))
    note = inventory.observe(db, org["id"], cert_id, "Nmap", "certificate", f"{name or 'Certificate'} on {host['value']}{f' port {port}' if port else ''}" + (f", valid until {ends[:10]}" if ends else ""), seen, {"issuer": issuer, "valid_until": ends}, import_id)
    if ends and ends < seen:
        _finding(db, org, asset_id, stats, "Nmap", fingerprint(asset_id, port, "certificate expired"), note, seen, category="tls_weakness", title="Certificate has expired", severity="medium", port=port, action="Install a valid certificate, or close the service when nobody uses it.")


def _is_private(address: str) -> bool:
    import ipaddress
    ip = ipaddress.ip_address(address)
    return ip.is_loopback or ip.is_link_local or any(ip in n for n in map(ipaddress.ip_network, ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")) if n.version == ip.version)


# ---- SARIF ----
def _sarif(db, org: Dict[str, Any], raw: bytes, import_id: int, target: str, stats: Counter) -> None:
    data = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(data, dict) or not isinstance(data.get("runs"), list) or not str(data.get("version", "")).startswith("2.1"):
        raise ValueError("This is not a SARIF 2.1.0 file.")
    for run in data["runs"]:
        driver = ((run.get("tool") or {}).get("driver") or {}) if isinstance(run, dict) else {}
        tool, rules = redact(driver.get("name") or "SARIF")[:80], {r.get("id"): r for r in driver.get("rules") or [] if isinstance(r, dict)}
        times = [moment(i.get("endTimeUtc") or i.get("startTimeUtc")) for i in run.get("invocations") or [] if isinstance(i, dict)]
        latest = max(filter(None, times), default="")
        seen, dated = seen_at(latest), _stated(latest)
        _covers(stats, seen, dated, checks={identifier(k) for k in rules if k}, tools={tool})
        if target:
            inventory.observe(db, org["id"], _asset(db, org, "", target, tool, seen, stats), tool, "scan", f"Checked by {tool}: {len(run.get('results') or [])} results", seen, {}, import_id)
        for result in run.get("results") or []:
            stats["results"] += 1
            _limit(stats)
            if result.get("suppressions") or result.get("kind", "fail") != "fail" or result.get("level") == "none" or result.get("baselineState") == "absent":
                stats["not matched"] += 1
                continue
            raw_id = str(result.get("ruleId") or (result.get("rule") or {}).get("id") or "unnamed rule")
            rule_id, rule = identifier(raw_id), rules.get(raw_id) or {}
            place = ((((result.get("locations") or [{}])[0] or {}).get("physicalLocation") or {}))
            uri, line = str((place.get("artifactLocation") or {}).get("uri") or ""), (place.get("region") or {}).get("startLine")
            if re.match(r"(?i)https?://", uri):
                host = host_of(uri)
                asset_id, spot = _asset(db, org, "ip" if re.fullmatch(r"[\d.]+|.*:.*:.*", host) else "domain", host, tool, seen, stats), clean_url(uri)
            elif target:
                asset_id, spot = _asset(db, org, "", target, tool, seen, stats), redact(uri)[:300] + (f":{int(line)}" if isinstance(line, int) else "")
            else:
                raise ValueError("The results name files, not addresses. Enter the asset they belong to, such as the repository.")
            tags = {str(t).lower() for t in (rule.get("properties") or {}).get("tags") or []}
            text = f"{rule_id} {rule.get('name') or ''} {(rule.get('shortDescription') or {}).get('text') or ''}"
            is_secret = bool(re.search(r"(?i)secret|credential|api.?key|token|password|private.?key", text) or tags & {"secret", "secrets"})
            cve = m[0].upper() if (m := _CVE.search(text)) else ""
            score = str((rule.get("properties") or {}).get("security-severity") or "")
            level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level") or "warning"
            severity = _cvss_level(float(score)) if re.fullmatch(r"\d{1,2}(\.\d+)?", score) else {"error": "high", "warning": "medium", "note": "low"}.get(level, "medium")
            title = redact((rule.get("shortDescription") or {}).get("text") or rule.get("name") or rule_id)[:300]
            detail = {"rule": rule_id, "where": spot, "severity": severity, "verified_template": False, **({} if dated else {"undated": True}), **({"cve": cve} if cve else {})}
            # The message, the snippet and the flow of a result quote code or answers of the target. The rule and the place say what was found.
            stats["fields not stored"] += bool(result.get("message")) + bool((place.get("region") or {}).get("snippet") or place.get("contextRegion")) + bool(result.get("codeFlows"))
            prints = result.get("partialFingerprints") or result.get("fingerprints") or {}
            stable = json.dumps(prints, sort_keys=True) if prints else detail["where"]
            note = inventory.observe(db, org["id"], asset_id, tool, "check", f"{title} in {spot}" if spot else title, seen, detail, import_id)
            _finding(db, org, asset_id, stats, tool, fingerprint(asset_id, rule_id, stable), note, seen, category="vulnerability" if cve else "secret_exposure" if is_secret else "configuration_weakness", cve=cve,
                     title=title, severity=severity, place="" if cve else spot)


def _cvss_level(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


# ---- Findings as a table, for example an export of Nessus or Greenbone ----
_COLUMNS = {  # the names that common exports give to a column
    "asset": ("asset", "ip", "ip address", "host ip", "host", "hostname", "dns name", "fqdn", "target", "url", "address"), "title": ("title", "name", "nvt name", "plugin name", "vulnerability", "finding"), "severity": ("severity", "risk", "threat", "risk factor", "priority"),
    "cve": ("cve", "cves", "cve id", "cve ids"), "port": ("port",), "cvss": ("cvss", "cvss score", "cvss v3.0 base score", "cvss v3 base score", "cvss v2.0 base score", "cvss base score"), "action": ("recommended_action", "solution", "remediation", "fix"),
    "check": ("check", "plugin id", "nvt oid", "plugin", "rule", "qid"), "tool": ("tool", "scanner", "source"), "category": ("category",), "seen": ("observed_at", "last seen", "last_seen", "timestamp", "date", "last observed"),
}
_WORDS = {"none": "info", "log": "info", "informational": "info", "information": "info", "info": "info", "moderate": "medium", "important": "high", "serious": "high", "severe": "critical", "urgent": "critical"}
_ABOUT_SECRET = re.compile(r"(?i)secret|credential|passw|passphrase|token|(?:api|access|private).?key")
_NEVER_STORED = ("description", "plugin output", "specific result", "output", "evidence", "result", "request", "response", "summary", "synopsis", "vulnerability insight", "vulnerability detection result")


def _table(db, org: Dict[str, Any], raw: bytes, import_id: int, target: str, stats: Counter) -> None:
    rows = inventory.read_table(raw, "")
    names = set().union(*(r.keys() for r in rows[:50])) if rows else set()
    use = {field: [n for n in known if n in names] for field, known in _COLUMNS.items()}
    if not use["asset"] or not (use["title"] or use["cve"]):
        raise ValueError("The file needs a column for the asset (asset, host or ip) and one for the finding (title, name or cve).")
    get = lambda row, field: next((v for n in use[field] if (v := str(row.get(n) or "").strip())), "")
    default = "Nessus" if "plugin id" in names and "risk" in names else "Greenbone" if "nvt name" in names else ""
    problems: List[str] = []
    for number, row in enumerate(rows, start=2):
        if not any(row.values()):
            continue
        stats["results"] += 1
        _limit(stats)
        stated = get(row, "seen")
        dated, seen = _stated(stated), seen_at(stated)
        tool = redact(get(row, "tool") or default or "Findings file")[:80]
        where, title, port = get(row, "asset"), redact(get(row, "title"))[:300], get(row, "port").split("/")[0]
        about_secret = bool(_ABOUT_SECRET.search(f"{title} {get(row, 'category')}"))
        if about_secret:  # such a title can end with the secret itself
            title = re.split(r"[:=\"'`]", title, maxsplit=1)[0].strip() or "Exposed secret"
        try:
            host = host_of(where) if "://" in where else where
            kind, value = inventory.canonical("", host)
            if kind == "app":
                raise ValueError("the asset is not an address or a domain")
            port_number = int(port) if port.isdigit() and 0 < int(port) < 65536 else _port(where) if "://" in where else None
            cves = list(dict.fromkeys(c.upper() for c in _CVE.findall(get(row, "cve") or title)))
            word, score = get(row, "severity").lower(), get(row, "cvss")
            number_like = re.fullmatch(r"\d{1,2}(\.\d+)?", word) and word or re.fullmatch(r"\d{1,2}(\.\d+)?", score) and score
            severity = word if word in SEVERITIES else _WORDS.get(word) or ((_cvss_level(float(number_like)) if float(number_like) else "info") if number_like else "medium")
            category = get(row, "category").lower().replace(" ", "_")
            if not title and not cves:
                raise ValueError("neither a title nor a CVE")
        except ValueError as exc:
            stats["rejected"] += 1
            if len(problems) < 50:
                problems.append(f"Row {number}: {without_values(exc)}"[:300])
            continue
        check = identifier(get(row, "check") or title, 120)
        _covers(stats, seen, dated, checks={check}, tools={tool})
        asset_id = _asset(db, org, kind, value, tool, seen, stats)
        stats["fields not stored"] += sum(bool(row.get(n)) for n in _NEVER_STORED) + bool(about_secret and get(row, "action"))
        stats["CVE numbers left out"] += max(0, len(cves) - 20)
        for cve in cves[:20] or [""]:
            detail = {"check": check, "severity": severity, "verified_template": False, **({} if dated else {"undated": True}), **({"cve": cve} if cve else {})}
            note = inventory.observe(db, org["id"], asset_id, tool, "check", f"{title or cve}{f' on port {port_number}' if port_number else ''}", seen, detail, import_id)
            if severity == "info" and not cve:
                stats["information only"] += 1
                continue
            text = f"{title} {check}".lower()
            guess = "secret_exposure" if re.search(r"secret|api.?key|private.?key", text) else "tls_weakness" if re.search(r"\b(ssl|tls|certificate)\b", text) else "configuration_weakness"
            _finding(db, org, asset_id, stats, tool, fingerprint(asset_id, check, port_number, cve), note, seen, category="vulnerability" if cve else category if category in findings.CATEGORIES else guess, cve=cve,
                     title=title or cve, severity=severity, port=port_number, action="" if about_secret else excerpt(get(row, "action")))
    if problems:
        stats["problems"] = problems


# ---- CycloneDX: the software of one asset ----
_ECOSYSTEMS = {"npm": "npm", "pypi": "pypi", "maven": "maven", "golang": "go", "nuget": "nuget", "gem": "rubygems", "cargo": "crates.io", "composer": "packagist"}


def _cyclonedx(db, org: Dict[str, Any], raw: bytes, import_id: int, target: str, stats: Counter) -> None:
    data = json.loads(raw.decode("utf-8-sig"))
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX" or not isinstance(data.get("components"), list):
        raise ValueError("This is not a CycloneDX file in JSON with a list of components.")
    if not target:
        raise ValueError("Enter the asset that this software belongs to, such as the application or the server.")
    stated = (data.get("metadata") or {}).get("timestamp")
    seen = seen_at(stated)
    _covers(stats, seen, _stated(stated), tools={"SBOM"})
    asset_id = _asset(db, org, "", target, "SBOM", seen, stats)
    note = inventory.observe(db, org["id"], asset_id, "SBOM", "software", f"Software list with {len(data['components'])} components", seen, {"format": f"CycloneDX {str(data.get('specVersion') or '')[:8]}"}, import_id)
    for part in data["components"]:
        stats["results"] += 1
        _limit(stats)
        name, version = redact(part.get("name"))[:200].strip(), redact(part.get("version"))[:80].strip()
        version = version if re.fullmatch(r"[\w.+~:^-]+", version) else ""  # an address with a login is no version
        package = re.match(r"pkg:([a-z]+)/", str(part.get("purl") or ""))
        ecosystem = _ECOSYSTEMS.get(package[1], "") if package else ""
        group = redact(part.get("group"))[:100].strip()
        if not name or (package and not ecosystem and not part.get("cpe")):  # packages of a Linux distribution carry fixes that their version does not show
            stats["components skipped"] += 1
            continue
        if ecosystem and group:
            name = f"{group}:{name}" if ecosystem == "maven" else f"{group}/{name}" if ecosystem in ("npm", "packagist", "go") else name
        inventory.put_technology(db, org["id"], asset_id, "observed", "SBOM", seen, vendor="" if ecosystem else redact(part.get("publisher"))[:200], product=name, version=version, cpe="" if ecosystem else str(part.get("cpe") or "")[:300], ecosystem=ecosystem, observation_id=note)
        stats["technologies"] += 1


# ---- One import ----
def _limit(stats: Counter) -> None:
    if stats["results"] > MAX_RESULTS:
        raise ValueError(f"The file has more than {MAX_RESULTS:,} results. Split it.")


def _asset(db, org: Dict[str, Any], kind: str, value: str, source: str, seen: str, stats: Counter, **fields: Any) -> int:
    try:
        kind, value = inventory.canonical(kind, value)
    except ValueError as exc:
        raise ValueError("A result names an asset that is not a valid address or name.") from exc
    asset_id, new = inventory.put_asset(db, org, kind, value, "observed", source, seen, **fields)
    stats["new assets"] += new
    stats.setdefault("_assets", set()).add(asset_id)
    return asset_id


def _finding(db, org: Dict[str, Any], asset_id: int, stats: Counter, tool: str, print_: str, note: int, seen: str, **fields: Any) -> None:
    finding_id, what = findings.record(db, org["id"], asset_id, tool, print_, note, seen, **fields)
    stats.setdefault("_findings", {}).setdefault(finding_id, what)


_READERS = {"nuclei": _nuclei, "nmap": _nmap, "sarif": _sarif, "findings": _table, "cyclonedx": _cyclonedx}
_LIMITS = {
    "nuclei": "Nuclei writes only what it found. The file does not say which checks ran, so a missing report proves nothing.",
    "findings": "The table lists findings only. It does not say what was checked without a result.",
    "inventory": "An inventory states facts of the organization. It is not an assessment.",
    "cyclonedx": "A software list names components. It does not show whether one can be reached or exploited.",
}


def _coverage(format: str, stats: Counter, assets: set) -> Dict[str, Any]:
    scope = stats.pop("_scope", {})
    limits = sorted(scope.pop("limits", set())) + ([_LIMITS[format]] if format in _LIMITS else [])
    if scope.get("undated"):
        limits.append("Some results have no time. They count from the time of the import.")
    if format == "nmap" and not scope.get("scripts"):
        limits.append("No Nmap script ran, so findings of scripts were not checked again.")
    out = {"assets": len(assets), "limits": limits, **{k: scope[k] for k in ("ports", "scripts", "hosts_down") if k in scope}}
    return {**out, **{k: len(scope[k]) for k in ("checks",) if k in scope}, **({"tools": sorted(scope["tools"])} if "tools" in scope else {})}


def run(org_id: int, format: str, filename: str, raw: bytes, user: Dict[str, Any], target: str = "", name: str = "") -> Dict[str, Any]:
    if format not in FORMATS:
        raise ValueError(f"Choose a format: {', '.join(FORMATS.values())}.")
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("The file is empty." if not raw else "The file is larger than 25 MB.")
    digest, target = hashlib.sha256(raw).hexdigest(), target.strip()[:500]
    target = inventory.canonical("", target)[1] if target and format in FOR_ONE_ASSET else ""
    shown = redact(re.split(r"[\\/]", filename or "")[-1])[:200] or "unnamed file"
    fields = {"org_id": org_id, "format": format, "filename": shown, "sha256": digest, "target": target, "imported_by": user_name(user), "imported_at": now(), "name": redact(re.sub(r"\s+", " ", name)).strip()[:200] or shown}
    insert = f"INSERT INTO aem_imports({','.join(fields)}{{0}}) VALUES({','.join('?' * len(fields))}{{1}})"
    try:
        with connect(write=True) as db:
            org = organization(db, org_id, user)
            old = db.execute("SELECT * FROM aem_imports WHERE org_id=? AND format=? AND sha256=? AND target=?", (org_id, format, digest, target)).fetchone()
            if old and old["status"] == "complete":
                return {**loads(old, "stats", "coverage"), "already_imported": True}
            if old:
                db.execute("DELETE FROM aem_imports WHERE id=?", (old["id"],))
            import_id = db.execute(insert.format("", ""), tuple(fields.values())).lastrowid
            result, extra = _read(db, org, format, raw, import_id, target, user)
            db.execute("UPDATE aem_imports SET stats=?, coverage=?, tool=?, started_at=?, finished_at=? WHERE id=?", (json.dumps(result), json.dumps(extra["coverage"]), extra["tool"], extra["started"], extra["finished"], import_id))
            audit(db, org_id, user, "imported", format, import_id, filename=shown)
            out = {**loads(db.execute("SELECT * FROM aem_imports WHERE id=?", (import_id,)).fetchone(), "stats", "coverage"), "already_imported": False}
    except NotFound:
        raise
    except ValueError as exc:  # nothing of the file was kept, only that it was tried
        with connect(write=True) as db:
            organization(db, org_id, user)
            db.execute("DELETE FROM aem_imports WHERE org_id=? AND format=? AND sha256=? AND target=? AND status='failed'", (org_id, format, digest, target))
            db.execute(insert.format(", status, error", ", 'failed', ?") + " ON CONFLICT DO NOTHING", (*fields.values(), redact(str(exc))[:500]))
        raise
    from .relevance import snapshot
    snapshot(org_id, user)
    return out


def _read(db, org: Dict[str, Any], format: str, raw: bytes, import_id: int, target: str, user: Dict[str, Any]) -> tuple:
    stats: Counter = Counter()
    try:
        if format == "inventory":
            result, touched, missing = inventory.import_inventory(db, org, raw, import_id, user), {}, {"not seen": [], "not covered": []}
            assets = {r[0] for r in db.execute("SELECT DISTINCT asset_id FROM aem_observations WHERE import_id=?", (import_id,))}
            result_coverage = {"assets": result["new_assets"] + result["known_assets"], "limits": [_LIMITS["inventory"]]}
        else:
            _READERS[format](db, org, raw, import_id, target, stats)
            touched, assets, scope = stats.pop("_findings", {}), stats.pop("_assets", set()), stats.get("_scope", {})
            missing = findings.mark_not_observed(db, org["id"], import_id, assets, set(touched), _nmap_covered(scope) if format == "nmap" else None)
            times, states, result_coverage = sorted(scope.get("times", ())), Counter(touched.values()), _coverage(format, stats, assets)
            result = {**{k: v for k, v in stats.items() if v}, "assets": len(assets), "new findings": states["new"], "known findings": states["known"], "reopened findings": states["reopened"], "not seen again": len(missing["not seen"])}
    except UnicodeDecodeError as exc:
        raise ValueError("The file is not UTF-8 text.") from exc
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError("The file is not complete JSON.") from exc
    except (AttributeError, TypeError, KeyError, IndexError) as exc:
        raise ValueError("The file does not have the structure of this format.") from exc
    rows = [*touched.items(), *((i, "not_seen") for i in missing["not seen"]), *((i, "not_covered") for i in missing["not covered"])]
    db.executemany("INSERT INTO aem_import_findings VALUES(?,?,?)", [(import_id, i, what) for i, what in rows])
    times = [] if format == "inventory" else times
    tool = {"inventory": "Inventory", "nuclei": "Nuclei", "nmap": "Nmap", "cyclonedx": "SBOM"}.get(format) or ", ".join(result_coverage.get("tools", []))[:120]
    return result, {"coverage": result_coverage, "tool": tool, "started": times[0] if times else "", "finished": times[-1] if times else ""}


# ---- Reading ----
def history(org_id: int, user: Dict[str, Any], q: str = "", format: str = "", status: str = "") -> List[Dict[str, Any]]:
    text = q.strip().lower()
    with connect() as db:
        organization(db, org_id, user)
        rows = [loads(r, "stats", "coverage") for r in db.execute("SELECT * FROM aem_imports WHERE org_id=? ORDER BY id DESC LIMIT 500", (org_id,))]
    return [r for r in rows if (not format or r["format"] == format) and (not status or r["status"] == status) and text in f"{r['name']} {r['filename']} {r['tool']} {r['target']}".lower()]


RESULTS = ("new", "reopened", "known", "not_seen", "not_covered")


def detail(org_id: int, import_id: int, user: Dict[str, Any]) -> Dict[str, Any]:
    """One import with its assets, its findings, and the differences from the assessment before it: the same tool, with at least one asset in both."""
    with connect() as db:
        organization(db, org_id, user)
        row = db.execute("SELECT * FROM aem_imports WHERE id=? AND org_id=?", (import_id, org_id)).fetchone()
        if not row:
            raise NotFound("This import does not exist.")
        out = loads(row, "stats", "coverage")
        found: Dict[str, List[Dict[str, Any]]] = {name: [] for name in RESULTS}
        for r in db.execute("""SELECT l.result, f.id, f.title, f.cve, f.severity, f.status, f.port, a.value AS asset FROM aem_import_findings l JOIN aem_findings f ON f.id=l.finding_id LEFT JOIN aem_assets a ON a.id=f.asset_id
                WHERE l.import_id=? ORDER BY CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, f.id""", (import_id,)):
            found[r["result"]].append(dict(r))
        out["counts"] = {name: len(rows) for name, rows in found.items()}
        out["findings"] = {name: rows[:200] for name, rows in found.items()}
        out["assets"] = [dict(r) for r in db.execute("SELECT a.id, a.type, a.value, a.approval, a.ownership FROM aem_assets a WHERE a.id IN (SELECT asset_id FROM aem_observations WHERE import_id=?) ORDER BY a.value LIMIT 500", (import_id,))]
        before = db.execute("""SELECT * FROM aem_imports WHERE org_id=? AND format=? AND target=? AND tool=? AND status='complete' AND id<>? AND COALESCE(NULLIF(finished_at,''), imported_at)<?
                AND id IN (SELECT import_id FROM aem_observations WHERE kind<>'certificate' AND asset_id IN (SELECT asset_id FROM aem_observations WHERE import_id=? AND kind<>'certificate')) ORDER BY COALESCE(NULLIF(finished_at,''), imported_at) DESC LIMIT 1""",
                            (org_id, row["format"], row["target"], row["tool"], import_id, row["finished_at"] or row["imported_at"], import_id)).fetchone() if row["format"] not in ("inventory", "cyclonedx") and row["status"] == "complete" else None
        out["previous"] = None
        if before:
            hosts = lambda number: {r[0] for r in db.execute("SELECT DISTINCT o.asset_id FROM aem_observations o WHERE o.import_id=? AND o.kind<>'certificate'", (number,))}
            here, there = hosts(import_id), hosts(before["id"])
            names = lambda ids: [r[0] for r in db.execute("SELECT value FROM aem_assets WHERE id IN (SELECT value FROM json_each(?)) ORDER BY value LIMIT 50", (json.dumps(sorted(ids)),))]
            services = lambda number: {(r[0], r[1].split(" open", 1)[0]) for r in db.execute("SELECT a.value, o.summary FROM aem_observations o JOIN aem_assets a ON a.id=o.asset_id WHERE o.import_id=? AND o.kind='service'", (number,))}
            now_open, was_open, both = services(import_id), services(before["id"]), {r[0] for r in db.execute("SELECT value FROM aem_assets WHERE id IN (SELECT value FROM json_each(?))", (json.dumps(sorted(here & there)),))}
            out["previous"] = {**{k: before[k] for k in ("id", "name", "finished_at", "imported_at")}, "assets_added": names(here - there), "assets_missing": names(there - here), "assets_both": len(here & there),
                               "ports_opened": sorted(f"{a} {p}" for a, p in now_open - was_open if a in both)[:50], "ports_gone": sorted(f"{a} {p}" for a, p in was_open - now_open if a in both)[:50]}
        return out


def rename(org_id: int, import_id: int, name: str, user: Dict[str, Any]) -> Dict[str, Any]:
    name = redact(re.sub(r"\s+", " ", name)).strip()[:200]
    if not name:
        raise ValueError("Enter a name.")
    with connect(write=True) as db:
        organization(db, org_id, user)
        if not db.execute("UPDATE aem_imports SET name=? WHERE id=? AND org_id=?", (name, import_id, org_id)).rowcount:
            raise NotFound("This import does not exist.")
        audit(db, org_id, user, "renamed", "import", import_id)
    return detail(org_id, import_id, user)


def dismiss_failed(org_id: int, import_id: int, user: Dict[str, Any]) -> None:
    """Removes the note about a file that could not be read. Completed imports stay, because records refer to them."""
    with connect(write=True) as db:
        organization(db, org_id, user)
        if not db.execute("DELETE FROM aem_imports WHERE id=? AND org_id=? AND status='failed'", (import_id, org_id)).rowcount:
            raise NotFound("There is no failed import with this number.")
