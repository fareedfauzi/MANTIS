"""Recognize an indicator and give it one canonical form.

The analyst's spelling is kept as the value; only the canonical form decides whether two indicators are the same.
"""
import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

import idna

TYPES = ("ip", "domain", "url", "md5", "sha1", "sha256", "email", "filename", "mutex", "registry", "other")
HASHES = {32: "md5", 40: "sha1", 64: "sha256"}
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ftps": 990}
# File endings that are not top-level domains, and endings that are both.
FILE_ENDINGS = frozenset(
    "exe dll sys drv ocx cpl scr bat cmd vbs vbe js jse wsf wsh hta ps1 psm1 psd1 msi msp msix appx lnk inf reg "
    "doc docx docm dot dotm xls xlsx xlsm xlsb xll ppt pptx pptm rtf pdf odt ods csv txt log ini cfg conf dat bin tmp bak "
    "rar 7z tar gz tgz bz2 xz iso img vhd vhdx dmg pkg deb rpm apk ipa jar class elf ko dylib "
    "html htm xhtml mht php asp aspx jsp xml json yaml yml svg png jpg jpeg gif bmp webp ico "
    "db sqlite pcap pcapng evtx dmp chm one url eml msg".split())
FILE_OR_DOMAIN = frozenset("zip mov sh py pl rs md app ps so cab".split())
HIVES = {"hklm": "hkey_local_machine", "hkcu": "hkey_current_user", "hkcr": "hkey_classes_root",
         "hku": "hkey_users", "hkcc": "hkey_current_config"}

_DOT = re.compile(r"\[\s*(?:\.|dot)\s*\]|\(\s*(?:\.|dot)\s*\)|\{\s*(?:\.|dot)\s*\}|\[\.|\.\]", re.I)
_AT = re.compile(r"\[\s*(?:@|at)\s*\]|\(\s*(?:@|at)\s*\)", re.I)
_SCHEME = re.compile(r"^(h(?:tt|xx|\*\*)p|f(?:t|x)p)(s?)(?:\[:\]|\(:\)|:)(?://|\[//\])|^(h(?:tt|xx|\*\*)p|f(?:t|x)p)(s?)\[://\]", re.I)
_DOMAIN = re.compile(r"(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})")
_REGISTRY = re.compile(r"^(HKLM|HKCU|HKCR|HKU|HKCC|HKEY_[A-Z_]+)(?::)?(?=\\)", re.I)


class AmbiguousError(ValueError):
    """The text fits more than one type, so the analyst has to choose."""

    def __init__(self, value, candidates=("domain", "filename")):
        self.candidates = candidates
        super().__init__(f'"{value[:120]}" can be a {" or a ".join(candidates)}. Choose the type.')


def refang(value):
    """Undo common defanging. The path of a URL is only changed when the URL itself was defanged."""
    value = str(value or "").strip()
    match = _SCHEME.match(value)
    if match:
        scheme = "ftp" if (match[1] or match[3])[0].lower() == "f" else "http"
        clean = f"{scheme}{(match[2] or match[4] or '').lower()}://"
        host, rest = re.match(r"([^/?#]*)(.*)", value[match.end():], re.S).groups()
        fixed = _DOT.sub(".", host).replace("[:]", ":")
        if fixed != host or clean != match[0].lower():
            rest = _DOT.sub(".", rest)
        return clean + fixed + rest
    return _AT.sub("@", _DOT.sub(".", value).replace("[:]", ":").replace("(:)", ":"))


def _ip(text):
    try:
        return ipaddress.ip_address(text.strip("[]")).compressed
    except ValueError:
        return None


def _domain(text):
    """Lowercase ASCII form without the final dot, or None."""
    text = text[:-1] if text.endswith(".") else text
    if not text or re.search(r"[\s/\\@:\"'<>|?*,;]", text):
        return None
    if not text.isascii():
        try:
            text = idna.encode(text, uts46=True).decode()
        except (idna.IDNAError, UnicodeError):
            return None
    text = text.lower()
    return text if len(text) <= 253 and _DOMAIN.fullmatch(text) else None


def _url(text):
    try:
        url = urlsplit(text)
        port, host = url.port, url.hostname
    except ValueError as exc:
        raise ValueError("This is not a valid URL") from exc
    if not host or url.username is not None or url.password is not None or re.search(r"[\s\\<>\"]", host):
        raise ValueError("This is not a valid URL")
    ip = _ip(host)
    host = (f"[{ip}]" if ip and ":" in ip else ip) or _domain(host) or host.rstrip(".")
    scheme = url.scheme.lower()
    netloc = host if port in (None, DEFAULT_PORTS.get(scheme)) else f"{host}:{port}"
    return urlunsplit((scheme, netloc, url.path or "/", url.query, ""))


def _email(text):
    local, _, host = text.rpartition("@")
    host = _domain(host)
    return f"{local.lower()}@{host}" if local and host and not re.search(r"[\s@]", local) else None


def _registry(text):
    match = _REGISTRY.match(text)
    if not match:
        return text.casefold()
    hive = match[1].lower()
    return HIVES.get(hive, hive) + text[match.end():].rstrip("\\").casefold()


def _ending(text):
    return text.rstrip(".").rpartition(".")[2].lower() if "." in text.rstrip(".") else ""


def _recognize(raw):
    value = refang(raw)
    if ip := _ip(value):
        return value, "ip", ip
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", value):
        raise ValueError("This is not a valid IPv4 address")
    if re.fullmatch(r"[a-fA-F0-9]+", value) and len(value) in HASHES:
        return value, HASHES[len(value)], value.lower()
    if re.match(r"(?i)(?:http|ftp)s?://", value):
        return value, "url", _url(value)
    if _REGISTRY.match(raw):
        return raw, "registry", _registry(raw)
    if "@" in value and (email := _email(value)):
        return value, "email", email
    domain, ending = _domain(value), _ending(value)
    if not re.search(r'[\\/:*?"<>|\n]', value):
        if ending in FILE_ENDINGS or (ending in FILE_OR_DOMAIN and not domain):
            return value, "filename", value.casefold()
        labels = value.rstrip(".").split(".")
        if ending in FILE_OR_DOMAIN and value == raw and (len(labels) == 2 or labels[-2].isdigit()):
            raise AmbiguousError(raw)
    if domain:
        return value, "domain", domain
    return raw, "other", raw.casefold()


def normalize(value, kind=None):
    """(value, type, canonical form). `kind` None or "auto" recognizes the type."""
    raw = str(value or "").strip()
    if not raw or len(raw) > 2048:
        raise ValueError("IOC must be between 1 and 2048 characters")
    kind = (kind or "auto").lower().replace("-", "")
    if kind == "auto":
        return _recognize(raw)
    if kind not in TYPES and kind != "hash":
        raise ValueError("Unsupported IOC type")
    value = refang(raw)
    if kind == "filename":
        return value, kind, value.casefold()
    if kind == "mutex":
        return raw, kind, raw.casefold()
    if kind == "registry":
        return raw, kind, _registry(raw)
    if kind == "other":
        try:
            _, detected, _ = _recognize(raw)
        except AmbiguousError:
            raise
        except ValueError:  # looks like an address or URL, but is not a valid one
            detected = "other"
        if detected != "other":
            raise ValueError(f'This is a {detected}. Choose "{detected}" or automatic detection, so that it is not stored twice.')
        return raw, kind, raw.casefold()
    if kind == "domain" and _ending(value) in FILE_ENDINGS:
        raise ValueError(f'".{_ending(value)}" is a file ending, not a top-level domain. Choose the type filename.')
    if kind == "url" and not re.match(r"(?i)(?:http|ftp)s?://", value):
        raise ValueError("A URL starts with http://, https:// or ftp://")
    is_hash = re.fullmatch(r"[a-fA-F0-9]+", value) and HASHES.get(len(value))
    canonical = {"ip": _ip, "domain": _domain, "url": _url, "email": _email}[kind](value) if kind in ("ip", "domain", "url", "email") \
        else value.lower() if is_hash and kind in ("hash", is_hash) else None
    if not canonical or (kind == "domain" and _ip(value)):
        raise ValueError(f"This is not a valid {'IP address' if kind == 'ip' else kind}")
    return value, is_hash if kind == "hash" else kind, canonical


def stored_key(value, kind):
    """The key that a stored record has under the current rules."""
    for requested in ((kind,) if kind in ("filename", "mutex", "registry") else ("auto", kind)):
        try:
            return normalize(value, requested)[1:]
        except ValueError:
            continue
    return None
