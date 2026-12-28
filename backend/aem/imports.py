"""Reads results of assessments that the organization ran itself: Nuclei JSONL, Nmap XML, SARIF 2.1.0 and inventory files.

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
from .db import audit, connect, host_of, loads, moment, now, organization, seen_at, user_name

MAX_BYTES = 25 * 1024 * 1024
MAX_LINE = 1024 * 1024
MAX_RESULTS = 50_000
EXCERPT = 512
MAX_TEXT = 16 * 1024  # of one value; what is kept of it is far shorter
FORMATS = {"inventory": "Inventory (CSV or JSON)", "nuclei": "Nuclei JSONL", "nmap": "Nmap XML", "sarif": "SARIF 2.1.0"}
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
    for host in root.iter("host"):
        addresses = [a.get("addr", "") for a in host.findall("address") if a.get("addrtype") in ("ipv4", "ipv6")]
        status = host.find("status")
        if not addresses or (status is not None and status.get("state") != "up"):
            stats["hosts not up"] += 1
            continue
        seen = seen_at(host.get("endtime") or host.get("starttime") or root.get("start"))
        guess = max(((int(m.get("accuracy") or 0), (m.find("osclass").get("osfamily") if m.find("osclass") is not None else "") or "") for m in host.iter("osmatch")), default=(0, ""))
        platform = {"windows": "windows", "linux": "linux", "mac os x": "macos", "macos": "macos"}.get(guess[1].lower(), "") if guess[0] >= 95 else ""
        asset_id = _asset(db, org, "ip", addresses[0], "Nmap", seen, stats, platform=platform)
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


_REPORT_LINES = re.compile(r"(?i)\s*(?:VULNERABLE:|State:\s*[A-Z ]{1,40}(?:\([A-Za-z ]{1,40}\))?|IDs?:.{0,120}|Risk factor:\s*\w+.{0,60}|Disclosure date:\s*[\d-]{4,10}|https?://\S{1,200})\s*")


def _report(output: str) -> str:
    """The lines of a vulnerability script that have a fixed meaning. Free lines can quote what the script read."""
    return excerpt("\n".join(line.strip() for line in output[:MAX_TEXT].splitlines() if _REPORT_LINES.fullmatch(line)))


def _nmap_script(db, org, asset_id: int, script, port: int | None, seen: str, import_id: int, stats: Counter) -> None:
    name, output = identifier(script.get("id"), 120), str(script.get("output") or "")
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
            if is_secret:  # the message of a secret scanner often quotes the secret
                stats["fields not stored"] += 1
            else:
                # Quoted parts are text from the code or from the target.
                detail["message"] = excerpt(re.sub(r"\"[^\"\n]{0,2000}\"|`[^`\n]{0,2000}`|(?<!\w)'[^'\n]{0,2000}'(?!\w)", "[quoted text]", str((result.get("message") or {}).get("text") or "")[:MAX_TEXT]))
                stats["secrets removed"] += detail["message"].count(HIDDEN)
            prints = result.get("partialFingerprints") or result.get("fingerprints") or {}
            stable = json.dumps(prints, sort_keys=True) if prints else detail["where"]
            note = inventory.observe(db, org["id"], asset_id, tool, "check", f"{title} in {spot}" if spot else title, seen, detail, import_id)
            _finding(db, org, asset_id, stats, tool, fingerprint(asset_id, rule_id, stable), note, seen, category="vulnerability" if cve else "secret_exposure" if is_secret else "configuration_weakness", cve=cve,
                     title=title, severity=severity, place="" if cve else spot)


def _cvss_level(score: float) -> str:
    return "critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4 else "low"


# ---- One import ----
def _limit(stats: Counter) -> None:
    if stats["results"] > MAX_RESULTS:
        raise ValueError(f"The file has more than {MAX_RESULTS:,} results. Split it.")


def _asset(db, org: Dict[str, Any], kind: str, value: str, source: str, seen: str, stats: Counter, **fields: Any) -> int:
    asset_id, new = inventory.put_asset(db, org, kind, value, "observed", source, seen, **fields)
    stats["new assets"] += new
    stats.setdefault("_assets", set()).add(asset_id)
    return asset_id


def _finding(db, org: Dict[str, Any], asset_id: int, stats: Counter, tool: str, print_: str, note: int, seen: str, **fields: Any) -> None:
    finding_id, what = findings.record(db, org["id"], asset_id, tool, print_, note, seen, **fields)
    stats.setdefault("_findings", {}).setdefault(finding_id, what)


def run(org_id: int, format: str, filename: str, raw: bytes, user: Dict[str, Any], target: str = "") -> Dict[str, Any]:
    if format not in FORMATS:
        raise ValueError(f"Choose a format: {', '.join(FORMATS.values())}.")
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("The file is empty." if not raw else "The file is larger than 25 MB.")
    digest, target = hashlib.sha256(raw).hexdigest(), target.strip()[:500]
    target = inventory.canonical("", target)[1] if target and format == "sarif" else ""
    with connect(write=True) as db:
        org = organization(db, org_id, user)
        old = db.execute("SELECT * FROM aem_imports WHERE org_id=? AND format=? AND sha256=? AND target=?", (org_id, format, digest, target)).fetchone()
        if old:
            return {**loads(old, "stats"), "already_imported": True}
        name = redact(re.split(r"[\\/]", filename or "")[-1])[:200] or "unnamed file"
        import_id = db.execute("INSERT INTO aem_imports(org_id, format, filename, sha256, target, imported_by, imported_at) VALUES(?,?,?,?,?,?,?)", (org_id, format, name, digest, target, user_name(user), now())).lastrowid
        stats: Counter = Counter()
        try:
            if format == "inventory":
                result = inventory.import_inventory(db, org, raw, import_id, user)
            else:
                {"nuclei": _nuclei, "nmap": _nmap, "sarif": _sarif}[format](db, org, raw, import_id, target, stats)
                touched, assets = stats.pop("_findings", {}), stats.pop("_assets", set())
                states = Counter(touched.values())
                result = {**{k: v for k, v in stats.items() if v}, "assets": len(assets), "new findings": states["new"], "known findings": states["known"], "reopened findings": states["reopened"],
                          "not seen again": findings.mark_not_observed(db, org_id, import_id, assets, set(touched))}
        except UnicodeDecodeError as exc:
            raise ValueError("The file is not UTF-8 text.") from exc
        except (json.JSONDecodeError, RecursionError) as exc:
            raise ValueError("The file is not complete JSON.") from exc
        except (AttributeError, TypeError, KeyError, IndexError) as exc:
            raise ValueError("The file does not have the structure of this format.") from exc
        db.execute("UPDATE aem_imports SET stats=? WHERE id=?", (json.dumps(result), import_id))
        audit(db, org_id, user, "imported", format, import_id, filename=name)
        return {**loads(db.execute("SELECT * FROM aem_imports WHERE id=?", (import_id,)).fetchone(), "stats"), "already_imported": False}


def history(org_id: int, user: Dict[str, Any]) -> List[Dict[str, Any]]:
    with connect() as db:
        organization(db, org_id, user)
        return [loads(r, "stats") for r in db.execute("SELECT * FROM aem_imports WHERE org_id=? ORDER BY id DESC LIMIT 200", (org_id,))]
