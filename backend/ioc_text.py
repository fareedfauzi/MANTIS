"""Refang and defang indicators, and find indicators in free text. Used by IOC Search."""
import re
from typing import Any, Dict, List, Set, Tuple

import intel_query

_DEFANG_BRACKETS_RE = re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I)
_DEFANG_COLON_RE = re.compile(r"\[:\]|\(:\)", re.I)
_DEFANG_SLASH_RE = re.compile(r"\[/\]|\(/\)", re.I)
_HXXP_RE = re.compile(r"\bhxxps?(?=://)", re.I)

_URL_EXTRACT_RE = re.compile(r"\b(?:https?|hxxps?)://[^\s\"'<>)\]]+", re.I)
_IP4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_SHA256_EXTRACT_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_SHA1_EXTRACT_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_MD5_EXTRACT_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_JARM_EXTRACT_RE = re.compile(r"\b[a-fA-F0-9]{62}\b")
_TECHNIQUE_EXTRACT_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
_DOMAIN_EXTRACT_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}\b"
)

COMMON_FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "py", "sh", "elf",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "rtf", "txt", "csv",
    "json", "xml", "yml", "yaml", "html", "htm", "css", "png", "jpg", "jpeg",
    "gif", "svg", "ico", "zip", "rar", "7z", "tar", "gz", "iso", "img", "lnk",
    "msi", "apk", "jar", "war", "php", "asp", "aspx", "jsp", "pdb", "log",
}


def refang_ioc(text: str) -> str:
    """Converts defanged indicators (e.g. hxxp://evil[.]com[:]/path) back to canonical form."""
    s = str(text or "").strip()
    s = re.sub(r"\[:\]\s*//|(?:\(:|\{:)\s*//", "://", s)
    s = re.sub(r"\[:\]\s*/|(?:\(:|\{:)\s*/", "/", s)
    s = _DEFANG_BRACKETS_RE.sub(".", s)
    s = _DEFANG_COLON_RE.sub(":", s)
    s = _DEFANG_SLASH_RE.sub("/", s)
    s = _HXXP_RE.sub(lambda m: "https" if m.group(0).lower().endswith("s") else "http", s)
    return s.strip()


def defang_ioc(value: str) -> str:
    """Safely defangs an IP, domain, or URL for analyst reports and tickets (`evil[.]com`, `hxxps://...`)."""
    s = str(value or "").strip()
    if not s:
        return ""
    if re.fullmatch(r"[a-fA-F0-9]{32,64}", s):
        return s  # Hashes do not need defanging
    s = re.sub(r"(?i)^https://", "hxxps://", s)
    s = re.sub(r"(?i)^http://", "hxxp://", s)
    if "://" in s:
        scheme, rest = s.split("://", 1)
        host, sep, path = rest.partition("/")
        host = host.replace(".", "[.]")
        return f"{scheme}://{host}{sep}{path}"
    if "." in s:
        return s.replace(".", "[.]")
    return s


def extract_iocs_from_text(raw_text: str) -> Dict[str, Any]:
    """
    Extracts and refangs IPs, domains, URLs, file hashes, JARM fingerprints, and MITRE ATT&CK
    technique IDs from unstructured text (threat reports, emails, logs, or defanged snippets).
    """
    refanged = refang_ioc(raw_text or "")
    items: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str]] = set()

    def _add(ioc_type: str, val: str) -> None:
        v = val.strip().rstrip(".,;:'\"!?)")
        if not v:
            return
        key = (ioc_type, v.lower())
        if key not in seen:
            seen.add(key)
            items.append({
                "type": ioc_type,
                "value": v,
                "defanged": defang_ioc(v),
            })

    # 1. URLs
    url_hosts: Set[str] = set()
    for m in _URL_EXTRACT_RE.findall(refanged):
        clean_u = m.rstrip(".,;:'\"!?)")
        if intel_query.is_url(clean_u):
            _add("url", intel_query.normalize_url(clean_u))

    # 2. Hashes & JARM
    for m in _SHA256_EXTRACT_RE.findall(refanged):
        _add("hash", m.lower())
    for m in _JARM_EXTRACT_RE.findall(refanged):
        _add("fingerprint", f"jarm:{m.lower()}")
    for m in _SHA1_EXTRACT_RE.findall(refanged):
        _add("hash", m.lower())
    for m in _MD5_EXTRACT_RE.findall(refanged):
        _add("hash", m.lower())

    # 3. IPv4
    for m in _IP4_EXTRACT_RE.findall(refanged):
        if intel_query.is_ip(m):
            _add("ip", intel_query.normalize_ip(m))

    # 4. Domains (excluding file names like payload.exe or URLs already extracted)
    text_without_urls = _URL_EXTRACT_RE.sub(" ", refanged)
    for m in _DOMAIN_EXTRACT_RE.findall(text_without_urls):
        cand = m.lower().rstrip(".")
        tld = cand.rsplit(".", 1)[-1]
        if tld in COMMON_FILE_EXTENSIONS or tld.isdigit():
            continue
        if intel_query.is_domain(cand):
            _add("domain", cand)

    # 5. ATT&CK Techniques
    techniques = sorted({t.upper() for t in _TECHNIQUE_EXTRACT_RE.findall(refanged)})

    primary = items[0] if items else None
    return {
        "primary": primary,
        "indicators": items,
        "count": len(items),
        "techniques": techniques,
    }
