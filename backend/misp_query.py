"""Read-only lookups in the MISP instance of the analyst, and the search over the local MISP Galaxy files.

A lookup sends one request for the matching attributes and, when there are matches, one for their events. Nothing is ever written to MISP.
Address, key and TLS policy of an instance belong together: they come either all from the analyst or all from the server."""
import ipaddress
import json
import logging
import os
import re
import socket
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests

import deployment_config
from local_dataset import dataset

logger = logging.getLogger("mantis.misp")

MISP_QUERY_MAX_RESULTS = 500
MISP_LIVE_LIMIT = 50
MISP_CACHE_TTL_SECONDS = 300
_CACHE: Dict[str, Any] = {}
_INTERVAL = 0.5
_ATTRIBUTE_BYTES, _EVENT_BYTES, _SECONDS = 6 * 1024 * 1024, 16 * 1024 * 1024, 30
_MOST_EVENTS = 25
LABEL = "MISP"
_URL_ENVS = ("MISP_URL", "MANTIS_MISP_URL", "IOCINTEL_MISP_URL")
_TLS_ENVS = ("MISP_VERIFY_SSL", "MANTIS_MISP_VERIFY_SSL", "IOCINTEL_MISP_VERIFY_SSL")


# ---- Instance ----
class _Refused(Exception):
    """The configuration does not allow a request. The text is safe to show."""

    def __init__(self, text: str, code: str = "configuration"):
        super().__init__(text)
        self.code = code


def _first_env(*names: str) -> str:
    return next((os.environ[n].strip() for n in names if (os.environ.get(n) or "").strip()), "")


def _boolish(value: Any, default: bool = True) -> bool:
    if isinstance(value, bool):
        return value
    text = str(value if value is not None else "").strip().lower()
    return False if text in {"0", "false", "no", "off", "disable", "disabled"} else True if text in {"1", "true", "yes", "on", "enable", "enabled"} else default


def _allowed_hosts() -> set:
    return {h.strip().lower() for h in _first_env("MANTIS_MISP_ALLOWED_HOSTS").split(",") if h.strip()}


def _base(url: str) -> Tuple[str, str, int]:
    """The address of an instance without login, query and fragment, its host and port."""
    text = (url or "").strip().rstrip("/")
    if "://" not in text:
        text = f"https://{text}"
    try:
        parts = urllib.parse.urlsplit(text)
        host, port = (parts.hostname or "").lower().rstrip("."), parts.port
    except ValueError:
        raise _Refused("The MISP address in the settings is not valid.") from None
    if parts.scheme not in ("http", "https") or not host or "@" in parts.netloc or parts.query or parts.fragment or re.search(r"[\s\\<>\"'\x00-\x1f]", text):
        raise _Refused("The MISP address in the settings is not valid. Use a form such as https://misp.example.org.")
    port = port or (443 if parts.scheme == "https" else 80)
    shown = f"[{host}]" if ":" in host else host
    return f"{parts.scheme}://{shown}{'' if port == (443 if parts.scheme == 'https' else 80) else f':{port}'}{parts.path.rstrip('/')}", host, port


def _check_destination(base: str, host: str, port: int, from_server: bool) -> None:
    """Private instances are normal for MISP. On a workstation the saved address is the permission. On a Team Server an administrator names them."""
    server_mode, hosts = deployment_config.is_server_mode(), _allowed_hosts()
    named = from_server or bool({host, f"{host}:{port}"} & hosts)
    if server_mode and hosts and not named:
        raise _Refused("MISP was not contacted, because the administrator did not allow this address (MANTIS_MISP_ALLOWED_HOSTS).", "destination")
    try:
        found = {info[4][0].split("%")[0] for info in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)}
    except (OSError, UnicodeError):
        raise _Refused("MISP could not be reached, because its host name could not be resolved.", "network") from None
    addresses = [getattr(a, "ipv4_mapped", None) or a for a in map(ipaddress.ip_address, found)]
    # Link-local addresses include the metadata services of cloud providers. No MISP instance belongs there.
    if any(a.is_link_local or a.is_multicast or a.is_unspecified or str(a) == "fd00:ec2::254" for a in addresses):
        raise _Refused("MISP was not contacted, because the address leads to a reserved network range.", "destination")
    if server_mode and not named and any(not a.is_global for a in addresses):
        raise _Refused("MISP was not contacted. An instance in a private network must be allowed by the administrator (MANTIS_MISP_ALLOWED_HOSTS).", "destination")
    if base.startswith("http://") and not (all(a.is_loopback for a in addresses) and not server_mode) and not _boolish(_first_env("MANTIS_MISP_ALLOW_HTTP"), False):
        raise _Refused("MISP was not contacted, because the address uses HTTP and the key would be readable on the network. Use HTTPS, or let the administrator set MANTIS_MISP_ALLOW_HTTP=true.", "destination")


def _instance(misp_url: str, misp_key: str, verify_ssl: Any) -> Dict[str, Any]:
    """Address, key and TLS policy from one owner. An own key is never sent to the instance of the server, and the other way round."""
    import intel_query as iq
    url, key = (misp_url or "").strip(), (misp_key or "").strip()
    from_server = not url and not key
    if from_server:
        url, key, verify = _first_env(*_URL_ENVS), iq.provider_server_key("misp"), _boolish(_first_env(*_TLS_ENVS), True)
        if not key and any(_first_env(n) for n in iq.SERVER_KEY_ENVS["misp"]):
            raise _Refused("MISP was not queried. Enter your own instance and key in the settings. The instance of the server is not shared with analysts.", "missing_key")
    else:
        verify = _boolish(verify_ssl, True)
    if not url or not key:
        raise _Refused("MISP was not queried, because " + ("no instance is set." if not url and not key else "the instance URL and the key are not both set."), "missing_key")
    if any(ord(c) < 33 or ord(c) > 126 for c in key):
        raise _Refused("MISP was not queried, because the key in the settings holds characters that a key cannot have.", "auth")
    base, host, port = _base(url)
    if not verify and deployment_config.is_server_mode() and not from_server and not _boolish(_first_env("MANTIS_MISP_ALLOW_INSECURE_TLS"), False):
        raise _Refused("MISP was not contacted. On a Team Server the TLS check can be turned off only when the administrator allows it (MANTIS_MISP_ALLOW_INSECURE_TLS). Use MISP_CA_BUNDLE for an own certificate authority.", "tls")
    bundle = _first_env("MISP_CA_BUNDLE", "MANTIS_MISP_CA_BUNDLE")
    return {"base": base, "host": host, "port": port, "key": key, "verify": False if not verify else bundle or True, "from_server": from_server}


# ---- Requests ----
_OUTCOMES = {"auth": "auth", "denied": "scope", "plan": "scope", "tls": "tls", "destination": "scope"}


def _failed(error: Dict[str, Any]) -> Dict[str, Any]:
    outcome = _OUTCOMES.get(error.get("error_code"))
    return {**error, "outcome": outcome} if outcome else error


def _refusal(exc: _Refused) -> Dict[str, Any]:
    return _failed({"error": str(exc), "error_code": exc.code, **({"missing_key": True} if exc.code == "missing_key" else {})})


def _ask(inst: Dict[str, Any], path: str, body: Optional[Dict[str, Any]], shape: Any, limit: int, ttl: Any) -> Dict[str, Any]:
    """One request. The memory belongs to the analyst, the key, the instance and its TLS policy."""
    import intel_query as iq
    tls: List[bool] = []

    def send(key: str) -> Any:
        _check_destination(inst["base"], inst["host"], inst["port"], inst["from_server"])
        headers = {"Authorization": key, "Accept": "application/json", "Content-Type": "application/json", "User-Agent": "MANTIS-MISP-ReadOnly/1.0"}
        try:
            # Redirects are not followed, so the key never reaches another service.
            return iq._bounded_get(f"{inst['base']}/{path}", limit, _SECONDS, method="post" if body is not None else "get", headers=headers, verify=inst["verify"], **({"json": body} if body is not None else {}))
        except requests.exceptions.SSLError:
            tls.append(True)
            raise

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        status = resp.status_code
        said = " ".join(str(payload.get(k) or "") for k in ("name", "message")) if isinstance(payload, dict) else ""
        if status in (401, 403):
            kind = "auth" if status == 401 or re.search(r"authentication failed|(api|auth)\s*key|not (logged|authenticated)", said, re.I) else "denied"
            return iq._provider_error(LABEL, status, "", kind=kind)
        if 300 <= status < 400:
            return {"error": f"MISP answered with a redirect (HTTP {status}). It was not followed, so that the key stays with this address. Check the instance URL.", "error_code": "provider", "http_status": status}
        if status in (404, 405, 501):
            return {"error": f"MISP does not offer this function at the configured address (HTTP {status}). Check the instance URL and its version.", "error_code": "unsupported", "http_status": status}
        if status != 200:
            return iq._provider_error(LABEL, status, "", retry_after=iq._retry_after(resp))
        return None if isinstance(payload, (dict, list)) else iq._unreadable(LABEL)

    name = f"{path}|{inst['base']}|{inst['verify']}|{json.dumps(body, sort_keys=True)}"
    captured: List[_Refused] = []

    def guarded(key: str) -> Any:
        try:
            return send(key)
        except _Refused as exc:
            captured.append(exc)
            raise
    answer = iq._provider_request("misp", LABEL, inst["key"], _CACHE, name, _INTERVAL, guarded, read, ttl, shape)
    if captured:
        return _refusal(captured[0])
    if tls:
        answer = {"error": "MISP was reached, but its TLS certificate could not be verified. No key was sent. Install the certificate authority of the instance on this computer or name it in MISP_CA_BUNDLE.", "error_code": "tls"}
    return _failed(answer) if answer.get("error") else answer


# ---- Reading an answer ----
def _list(value: Any) -> List[Any]:
    return [] if value in (None, "") else value if isinstance(value, list) else [value]


def _text(value: Any, limit: int = 300) -> str:
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", str(value))).strip()[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def _flag(value: Any) -> Optional[bool]:
    """MISP sends true, 1 or "1". A field that is missing stays unknown."""
    return {"true": True, "1": True, "false": False, "0": False}.get(str(value).strip().lower())


def _moment(value: Any) -> str:
    """Times of MISP are ISO text, seconds, or microseconds since 1970."""
    text = _text(value, 40)
    if re.fullmatch(r"\d{9,10}|\d{15,16}", text):
        return datetime.fromtimestamp(int(text) / (1_000_000 if len(text) > 10 else 1), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if re.fullmatch(r"(19|20)\d\d-\d\d-\d\d", text):
        return text
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00")) if re.match(r"(19|20)\d\d-", text) else None
    except ValueError:
        moment = None
    return "" if not moment else moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if moment.tzinfo else moment.strftime("%Y-%m-%dT%H:%M:%S")


def _records(payload: Any, name: str) -> Optional[List[Dict[str, Any]]]:
    """The records of a restSearch answer, or None when it has another form."""
    body = payload.get("response", payload) if isinstance(payload, dict) else payload
    if isinstance(body, dict):
        body = body.get(name)
    if not isinstance(body, list):
        return None
    return [r[name] if isinstance(r.get(name), dict) else r for r in body if isinstance(r, dict)]


def _tags(*holders: Dict[str, Any]) -> List[str]:
    found = {}
    for holder in holders:
        for key in ("Tag", "EventTag", "AttributeTag"):
            for item in _list(holder.get(key)):
                item = item.get("Tag") if isinstance(item, dict) and isinstance(item.get("Tag"), dict) else item
                name = _text(item.get("name") if isinstance(item, dict) else item, 250)
                if name:
                    found.setdefault(name.casefold(), name)
    return list(found.values())[:150]


_KINDS = (("actor", r"threat-actor|intrusion-set|activity-group|360net|sigma-actor|surveillance-vendor"), ("technique", r"attack-pattern|att&ck"), ("campaign", r"campaign"),
          ("malware", r"malpedia|malware|ransomware|\brat\b|banker|botnet|stealer|backdoor|cryptominer|android|exploit-kit|\btds\b"), ("tool", r"\btool"))


def _cluster_kind(galaxy: str) -> str:
    return next((kind for kind, pattern in _KINDS if re.search(pattern, galaxy.lower())), "other")


def _clusters(*holders: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Galaxy clusters that MISP connects with a record, from its Galaxy list and from tags such as misp-galaxy:threat-actor="Name"."""
    import intel_query as iq
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}

    def add(value: str, galaxy: str, extra: Dict[str, Any]) -> None:
        if not value:
            return
        kind, ident = _cluster_kind(galaxy), ""
        if kind == "technique":
            ident = next(iter(re.findall(r"\bT\d{4}(?:\.\d{3})?\b", " ".join([value, *extra.get("ids", [])]))), "")
            value = re.sub(r"\s*-\s*T\d{4}(\.\d{3})?$", "", value)
        found.setdefault((galaxy.casefold(), value.casefold()), iq._present({"name": value, "galaxy": galaxy, "kind": kind, "id": ident, "aliases": [a for a in extra.get("aliases", []) if a.casefold() != value.casefold()], "uuid": extra.get("uuid", "")}))
    for holder in holders:
        for galaxy in [g for g in _list(holder.get("Galaxy")) + _list(holder.get("GalaxyCluster")) if isinstance(g, dict)]:
            for cluster in [c for c in _list(galaxy.get("GalaxyCluster")) or [galaxy] if isinstance(c, dict)]:
                meta = cluster["meta"] if isinstance(cluster.get("meta"), dict) else {}
                add(_text(cluster.get("value") or cluster.get("name"), 200), _text(galaxy.get("type") or cluster.get("type") or galaxy.get("name"), 80),
                    {"aliases": [a for a in (_text(v, 100) for v in _list(meta.get("synonyms"))) if a][:40], "ids": [_text(v, 40) for v in _list(meta.get("external_id"))], "uuid": _text(cluster.get("uuid"), 60)})
    for tag in _tags(*holders):
        match = re.fullmatch(r'misp-galaxy:([\w &.-]+)="(.+)"', tag, re.I)
        if match and (match[1].casefold(), re.sub(r"\s*-\s*T\d{4}(\.\d{3})?$", "", match[2]).casefold()) not in found:
            add(_text(match[2], 200), match[1], {})
    return list(found.values())[:100]


_TLP = {"red": "TLP:RED", "amber+strict": "TLP:AMBER+STRICT", "amber": "TLP:AMBER", "green": "TLP:GREEN", "clear": "TLP:CLEAR", "white": "TLP:CLEAR"}
_PAP = {"red": "PAP:RED", "amber": "PAP:AMBER", "green": "PAP:GREEN", "clear": "PAP:CLEAR", "white": "PAP:CLEAR"}


def _marking(tags: List[str], scheme: str, labels: Dict[str, str]) -> str:
    """The strictest label. An unknown label of the scheme, such as tlp:ex:chr, counts as unknown and therefore as strict."""
    said = [t.split(":", 1)[1].strip().strip('"').lower() for t in tags if t.lower().startswith(f"{scheme}:")]
    if any(s not in labels for s in said):
        return f"{scheme.upper()} label not known"
    return next((label for key, label in labels.items() if key in said), "")


def _distribution(value: Any) -> Optional[int]:
    text = _text(value, 4)
    return int(text) if re.fullmatch(r"[0-5]", text) else None


def _effective(*levels: Optional[int]) -> Optional[int]:
    """Who can see a record that is part of others. `levels` goes from the outside in, and 5 means the level of the part around it.

    A level that is missing makes the answer unknown."""
    resolved: List[Optional[int]] = []
    for level in levels:
        resolved.append((resolved[-1] if resolved else None) if level == 5 else level)
    if not resolved or None in resolved:
        return 0 if 0 in resolved else None
    return 0 if 0 in resolved else 4 if 4 in resolved else min(resolved)


def _group(record: Dict[str, Any]) -> str:
    group = record["SharingGroup"] if isinstance(record.get("SharingGroup"), dict) else {}
    ident = _text(record.get("sharing_group_id"), 40)
    return _text(group.get("name"), 150) or (f"Sharing group {ident}" if ident not in ("", "0") else "")


def _restrictions(tags: List[str], *holders: Dict[str, Any]) -> Dict[str, Any]:
    import intel_query as iq
    return iq._present({"distribution": _effective(*[_distribution(h.get("distribution")) for h in holders]), "stated": _distribution(holders[-1].get("distribution")),
                        "sharing_group": next((g for g in map(_group, reversed(holders)) if g), ""), "tlp": _marking(tags, "tlp", _TLP), "pap": _marking(tags, "pap", _PAP)})


def _sightings(record: Dict[str, Any]) -> Dict[str, Any]:
    """Counts by type. Names of organizations and sources of sightings are left out."""
    import intel_query as iq
    out, times = {"positive": 0, "false_positive": 0, "expiration": 0, "unknown": 0}, []
    for item in _list(record.get("Sighting")):
        if isinstance(item, dict):
            kind = {"0": "positive", "1": "false_positive", "2": "expiration"}.get(_text(item.get("type"), 5), "unknown")
            out[kind] += 1
            if kind == "positive" and _moment(item.get("date_sighting")):
                times.append(_moment(item["date_sighting"]))
    return {**out, **iq._present({"first": min(times) if times else "", "last": max(times) if times else ""})} if any(out.values()) else {}


# The parts of the documented compound types that are indicators of a lookup.
_COMPOUND = {"filename|md5": (None, "hash"), "filename|sha1": (None, "hash"), "filename|sha256": (None, "hash"), "filename|sha512": (None, "hash"), "malware-sample": (None, "hash"),
             "domain|ip": ("domain", "ip"), "hostname|port": ("domain", None), "ip-src|port": ("ip", None), "ip-dst|port": ("ip", None)}


def _attribute_types(query_type: str, value: str) -> List[str]:
    if query_type == "hash":
        name = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(value))
        return [name, f"filename|{name}", *(["malware-sample"] if name == "md5" else [])] if name else []  # a malware-sample is a file name with an MD5 hash
    return {"domain": ["domain", "hostname", "domain|ip", "hostname|port"], "ip": ["ip-src", "ip-dst", "domain|ip", "ip-src|port", "ip-dst|port"], "url": ["url", "uri", "link"]}.get(query_type, [])


def _same(kind: str, stored: str, asked: str) -> bool:
    if kind == "url":
        fold = lambda url: re.sub(r"^[a-z][a-z0-9+.-]*://[^/?#]*", lambda m: m[0].lower(), url.strip(), flags=re.I)
        return fold(stored) == fold(asked)
    if kind == "ip":
        try:
            return ipaddress.ip_address(stored.strip()) == ipaddress.ip_address(asked)
        except ValueError:
            return False
    return stored.strip().rstrip(".").lower() == asked.lower()


def _match(kind: str, attr_type: str, value: str, asked: str) -> str:
    """direct, component, or nothing when MISP returned a value that is not the indicator."""
    if _same(kind, value, asked):
        return "direct"
    parts = value.rsplit("|", 1) if attr_type.startswith(("filename|", "malware-sample")) else value.split("|", 1)
    names = _COMPOUND.get(attr_type.lower(), ())
    return "component" if len(parts) == 2 and any(name == kind and _same(kind, part, asked) for name, part in zip(names, parts)) else ""


def _warnings(record: Dict[str, Any]) -> Optional[List[Dict[str, str]]]:
    """Warning lists that the answer names, or None when it holds no statement."""
    import intel_query as iq
    raw = record.get("warnings", record.get("Warninglist"))
    if raw is None or isinstance(raw, str):
        return None
    raw = list(raw.values()) if isinstance(raw, dict) and all(isinstance(v, dict) for v in raw.values()) else _list(raw)
    out = [iq._present({"id": _text(w.get("warninglist_id") or w.get("id"), 20), "name": _text(w.get("warninglist_name") or w.get("name"), 200), "category": _text(w.get("warninglist_category") or w.get("category"), 60), "matched": _text(w.get("match") or w.get("matched"), 200)}) for w in raw if isinstance(w, dict)]
    return [w for w in out if w.get("name")]


def _read_attribute(raw: Dict[str, Any], kind: str, asked: str) -> Dict[str, Any]:
    import intel_query as iq
    event = raw["Event"] if isinstance(raw.get("Event"), dict) else {}
    value, tags = _text(raw.get("value"), 2000), _tags(raw)
    holders = [h for h in (event, raw["Object"] if isinstance(raw.get("Object"), dict) else None) if h is not None] + [raw]
    inside = _text(raw.get("object_id"), 20) not in ("", "0")
    limits = _restrictions(_tags(event) + tags, *holders)
    if inside and "Object" not in raw and _distribution(raw.get("distribution")) == 5:
        limits.pop("distribution", None)  # the level of the object around it was not sent
    return {**iq._present({"id": _text(raw.get("id"), 20), "uuid": _text(raw.get("uuid"), 60), "event_id": _text(raw.get("event_id") or event.get("id"), 20), "event_uuid": _text(event.get("uuid"), 60), "event_info": _text(event.get("info"), 300), "object_id": _text(raw.get("object_id"), 20) if inside else "",
                           "type": _text(raw.get("type"), 60), "category": _text(raw.get("category"), 80), "value": iq._safe_url(value) if kind == "url" else value, "match": _match(kind, _text(raw.get("type"), 60), value, asked), "comment": iq._shodan_sanitize_error(_text(raw.get("comment"), 500), ""),
                           "first_seen": _moment(raw.get("first_seen")), "last_seen": _moment(raw.get("last_seen")), "modified": _moment(raw.get("timestamp")), "tags": tags, "clusters": _clusters(raw), "sightings": _sightings(raw),
                           "decay": [iq._present({"model": _text(d["DecayingModel"].get("name") if isinstance(d.get("DecayingModel"), dict) else "", 100), "score": round(d["score"], 2) if isinstance(d.get("score"), (int, float)) else None, "decayed": _flag(d.get("decayed"))}) for d in _list(raw.get("decay_score")) if isinstance(d, dict)][:10]}),
            "to_ids": _flag(raw.get("to_ids")), "restrictions": limits, "warnings": _warnings(raw)}


# Only technical indicators of an event are listed. Mail addresses, names, accounts, texts and attachments are left out.
_LISTED = re.compile(r"(md5|sha(1|224|256|384|512)|ssdeep|imphash|tlsh|filename\|(md5|sha1|sha256|sha512)|domain(\|ip)?|hostname(\|port)?|ip-(src|dst)(\|port)?|url|uri|vulnerability|ja3-fingerprint-md5|jarm-fingerprint|x509-fingerprint-(md5|sha1|sha256)|mutex|AS|snort|yara|sigma)", re.I)


def _read_event(raw: Dict[str, Any]) -> Dict[str, Any]:
    import intel_query as iq
    attrs, tags = [a for a in _list(raw.get("Attribute")) if isinstance(a, dict)], _tags(raw)
    org = next((raw[k] for k in ("Orgc", "Org") if isinstance(raw.get(k), dict)), {})
    objects = [o for o in _list(raw.get("Object")) if isinstance(o, dict)]
    whole = attrs + [a for o in objects for a in _list(o.get("Attribute")) if isinstance(a, dict)]
    count = _text(raw.get("attribute_count"), 9)
    links = [iq._orkl_link(a.get("value")) for a in whole if _text(a.get("type")) == "link" and _text(a.get("category")) == "External analysis"]
    return {**iq._present({"id": _text(raw.get("id"), 20), "uuid": _text(raw.get("uuid"), 60), "info": _text(raw.get("info"), 400), "date": _moment(raw.get("date")), "org": _text(org.get("name"), 150), "threat_level": _text(raw.get("threat_level_id"), 10), "analysis": _text(raw.get("analysis"), 10),
                           "published_at": _moment(raw.get("publish_timestamp")) if _text(raw.get("publish_timestamp")) != "0" else "", "modified": _moment(raw.get("timestamp")), "tags": tags, "clusters": _clusters(raw),
                           "attribute_count": int(count) if count.isdigit() else len(whole) if whole else None, "object_count": len(objects), "references": list(dict.fromkeys(filter(None, links)))[:10],
                           "objects": [iq._present({"uuid": _text(o.get("uuid"), 60), "id": _text(o.get("id"), 20), "name": _text(o.get("name"), 100), "category": _text(o.get("meta-category"), 80), "description": _text(o.get("description"), 250), "attributes": len(_list(o.get("Attribute"))), "types": sorted({_text(a.get("object_relation") or a.get("type"), 60) for a in _list(o.get("Attribute")) if isinstance(a, dict)} - {""})[:15], "restrictions": _restrictions(tags + _tags(o), raw, o)}) for o in objects[:50]]}),
            "published": _flag(raw.get("published")), "restrictions": _restrictions(tags, raw),
            "listed": [{"uuid": _text(a.get("uuid"), 60), "type": _text(a.get("type"), 60), "value": iq._safe_url(a["value"]) if _text(a.get("type")) in ("url", "uri") else _text(a.get("value"), 300), "to_ids": _flag(a.get("to_ids"))} for a in whole if _LISTED.fullmatch(_text(a.get("type"))) and _text(a.get("value"))][:100],
            "warned": {_text(a.get("uuid"), 60): w for a in whole if (w := _warnings(a)) is not None}}


def _hidden_from_shared_key(limits: Dict[str, Any]) -> bool:
    """With the key of the server an analyst could see more than MISP would allow them. Records for one organization or group are left out."""
    return limits.get("distribution") not in (1, 2, 3) or limits.get("tlp") not in (None, "TLP:AMBER", "TLP:GREEN", "TLP:CLEAR") or limits.get("pap") not in (None, "PAP:AMBER", "PAP:GREEN", "PAP:CLEAR")


def _unique(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """By UUID or ID. Equal values in two attributes stay two records."""
    seen, out = set(), []
    for row in rows:
        keys = {k for k in (row.get("uuid") and f"u{row['uuid'].lower()}", row.get("id") and f"i{row['id']}") if k}
        if not keys or not keys & seen:
            out.append(row)
        seen |= keys
    return out


# ---- Lookup ----
def query_misp_ioc(indicator: str, query_type: str, misp_url: str = "", misp_key: str = "", verify_ssl: Any = None, limit: int = MISP_LIVE_LIMIT) -> Dict[str, Any]:
    """Attributes that hold one IP address, domain, URL or hash, and their events. Never changes anything in MISP."""
    import intel_query as iq
    value, kind = (indicator or "").strip(), (query_type or "").lower()
    about = {"provider": LABEL, "indicator": iq._safe_url(value) if kind == "url" else value, "query_type": kind}
    types = _attribute_types(kind, value)
    if not value or not types:
        text = "MISP is searched for IP addresses, domains, URLs, and MD5, SHA-1, SHA-256 or SHA-512 hashes."
        return {**about, "error": f"{text} This value was not sent.", "error_code": "request", "lookup_status": "not_applicable", "note": text}
    try:
        inst = _instance(misp_url, misp_key, verify_ssl)
    except _Refused as exc:
        return {**about, **_refusal(exc)}
    most = max(1, min(int(limit or MISP_LIVE_LIMIT), 200))

    def attributes(payload: Any) -> Dict[str, Any]:
        rows = _records(payload, "Attribute")
        if rows is None:
            return iq._unexpected(LABEL)
        read = _unique([a for a in (_read_attribute(r, kind, value) for r in rows) if a.get("value")])
        return {"rows": read, "returned": len(rows)}
    # In a MISP search % stands for any text and ! excludes a value, so an address with escapes can match others. These are sorted out by `_match`.
    first = _ask(inst, "attributes/restSearch", {"returnFormat": "json", "value": value, "type": types, "includeContext": True, "includeSightings": True, "includeEventTags": True, "includeDecayScore": True, "includeWarninglistHits": True, "enforceWarninglist": False, "limit": most, "page": 1}, attributes, _ATTRIBUTE_BYTES, lambda _: MISP_CACHE_TTL_SECONDS)
    if first.get("error"):
        return {**about, **first}
    matched = [a for a in first["rows"] if a.get("match")]
    shared = inst["from_server"] and deployment_config.is_server_mode()
    rows = [a for a in matched if not (shared and _hidden_from_shared_key(a["restrictions"]))]
    out = {**about, "source": LABEL, "configured": True, "read_only": True, "instance": inst["host"], "collected_at": first["_collected_at"], "cached": bool(first.get("_cached")), "attributes": [{k: v for k, v in a.items() if k != "warnings"} for a in rows], "events": []}
    coverage = {"limit": most, "capped": first["returned"] >= most, "other_values": len(first["rows"]) - len(matched), "omitted": len(matched) - len(rows), "events_complete": True}
    if not rows:
        note = "No matching attributes in the configured MISP instance." + (f" {coverage['omitted']} restricted records were left out, because the key of the server was used." if coverage["omitted"] else " MISP returns only what the key may see. No match does not mean safe.")
        return {**out, "coverage": coverage, "warninglists": {"status": "not_checked", "lists": []}, "lookup_status": "no_records", "note": note}

    ids = list(dict.fromkeys(a["event_id"] for a in rows if a.get("event_id")))

    def events(payload: Any) -> Dict[str, Any]:
        found = _records(payload, "Event")
        return iq._unexpected(LABEL) if found is None else {"rows": _unique([e for e in map(_read_event, found) if e.get("id") or e.get("uuid")])}
    second = _ask(inst, "events/restSearch", {"returnFormat": "json", "eventid": ids[:_MOST_EVENTS], "includeEventTags": True, "includeGalaxy": True, "includeWarninglistHits": True}, events, _EVENT_BYTES, lambda _: MISP_CACHE_TTL_SECONDS) if ids else {"rows": []}
    if second.get("error"):
        coverage["events_complete"], out["event_error"] = False, second["error"]
        out["cached"] = False
    else:
        out["cached"] = out["cached"] and (not ids or bool(second.get("_cached")))
        asked = set(ids[:_MOST_EVENTS])
        found = [e for e in second["rows"] if e.get("id") in asked and not (shared and _hidden_from_shared_key(e["restrictions"]))]
        coverage["events_complete"] = len(ids) <= _MOST_EVENTS and len(found) == len(ids)
        own = {a.get("uuid") for a in rows}
        by_id = {e.get("id"): e for e in found}
        for attr in rows:
            if attr.get("warnings") is None and attr.get("event_id") in by_id:
                attr["warnings"] = by_id[attr["event_id"]]["warned"].get(attr.get("uuid"))
        for attr in out["attributes"]:
            event = by_id.get(attr.get("event_id"))
            if event:  # an attribute is never less restricted than its event
                limits, outer = dict(attr["restrictions"]), event["restrictions"]
                level = _effective(outer.get("distribution"), limits.get("distribution"))
                limits.pop("distribution", None)
                attr["restrictions"] = {**limits, **({"distribution": level} if level is not None else {}), **{k: next((v for v in table.values() if v in (limits.get(k), outer.get(k))), limits.get(k) or outer.get(k)) for k, table in (("tlp", _TLP), ("pap", _PAP)) if limits.get(k) or outer.get(k)}}
        out["events"] = [{**{k: v for k, v in e.items() if k not in ("warned", "listed")}, "other_attributes": [] if shared else [{k: v for k, v in a.items() if k != "uuid"} for a in e["listed"] if a["uuid"] not in own]} for e in found]
    said = [a["warnings"] for a in rows if a.get("warnings") is not None]
    lists = list({(w["name"], w.get("matched", "")): w for part in said for w in part}.values())
    # MISP adds hits only to records that have one, and older versions ignore the option, so silence is no negative result.
    return {**out, "coverage": coverage, "warninglists": {"status": "match" if lists else "no_match" if len(said) == len(rows) else "unknown", "lists": lists[:50]}}


# ---- Check from the settings ----
def _access_name(inst: Dict[str, Any]) -> str:
    import intel_query as iq
    return f"misp:{iq._key_owner(inst['key'])}:{iq.hashlib.sha256((inst['base'] + str(inst['verify'])).encode()).hexdigest()}"


def misp_access(misp_url: str = "", misp_key: str = "", verify_ssl: Any = None, check: bool = True) -> Dict[str, Any]:
    """Version of the instance, read with one request and without any data of the user account. `check=False` only returns the last result."""
    import intel_query as iq
    try:
        inst = _instance(misp_url, misp_key, verify_ssl)
    except _Refused as exc:
        return _refusal(exc) if check else {}
    if not check:
        return dict(iq._store_get(iq._ACCESS_STATES, _access_name(inst)) or {})
    answer = _ask(inst, "servers/getVersion", None, lambda raw: {"version": _text(raw.get("version"), 30), "can_add_sightings": _flag(raw.get("perm_sighting"))} if isinstance(raw, dict) and raw.get("version") else iq._unexpected(LABEL), 100_000, None)
    if answer.get("error"):
        return answer
    tls = "Not used" if inst["base"].startswith("http://") else "Not verified" if inst["verify"] is False else "Verified"
    state = {"version": answer["version"], "tls": tls, "checked_at": answer["_collected_at"]}
    iq._store_set(iq._ACCESS_STATES, _access_name(inst), state, 30 * 86400)
    return state


_GALAXY_FILES: Dict[str, Any] = {}  # path -> (time of the file, prepared entries)


def _galaxy_file(path: str) -> List[Dict[str, Any]]:
    """Entries of one stored cluster file. It is read again only after it changed."""
    changed = os.path.getmtime(path)
    held = _GALAXY_FILES.get(path)
    if held and held[0] == changed:
        return held[1]
    with open(path, "r", encoding="utf-8") as f:
        cluster = json.load(f)
    entries = []
    for item in cluster.get("values") or []:
        if not isinstance(item, dict) or not str(item.get("value") or "").strip():
            continue
        meta = item["meta"] if isinstance(item.get("meta"), dict) else {}
        synonyms = [str(name) for given in (meta.get("synonyms"), item.get("synonyms")) for name in (given if isinstance(given, list) else [given] if isinstance(given, str) else [])]
        entries.append({"cluster": cluster.get("name", "Unknown Cluster"), "value": str(item["value"]), "description": item.get("description", ""), "synonyms": synonyms, "meta": meta,
                        "uuid": str(item.get("uuid") or ""), "cluster_version": cluster.get("version"), "cluster_type": cluster.get("type") or "",
                        "relationships_total": len(item.get("related") or [])})
    _GALAXY_FILES[path] = (changed, entries)
    return entries


def query_misp_galaxy(keyword: str, excluded_files: Optional[set[str]] = None) -> Dict[str, Any]:
    """Search in the names and synonyms of the stored MISP galaxy files, best match first. Always returns
    {"results": [...]} (empty list when nothing matches or input is empty)."""
    from misp_galaxy import MATCH_LABELS, STALE_HOURS, _rank_entry
    keyword = keyword.strip() if isinstance(keyword, str) else ""
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "misp")
    if not keyword or not os.path.exists(data_dir):
        return {"results": []}
    found, times, records, unread = [], [], 0, []
    for filename in sorted(os.listdir(data_dir)):
        if not filename.endswith(".json") or filename in (excluded_files or ()):
            continue
        path = os.path.join(data_dir, filename)
        try:
            entries = _galaxy_file(path)
            times.append(os.path.getmtime(path))
        except (OSError, ValueError, AttributeError) as e:
            logger.warning("skipping unreadable MISP cluster %s: %s", path, e)
            unread.append(filename)
            continue
        records += len(entries)
        for entry in entries:
            rank = _rank_entry(entry["value"], entry["synonyms"], "", entry["uuid"], keyword)
            if rank:
                found.append({**entry, "match_rank": rank[0], "matched_on": MATCH_LABELS[rank[0]], "matched_value": rank[1]})
    found.sort(key=lambda e: (e["match_rank"], e["value"].lower(), e["cluster"]))
    return {"results": found[:MISP_QUERY_MAX_RESULTS], "total": len(found), "query": keyword,
            "dataset": dataset(min(times, default=0), records, STALE_HOURS, state="partial" if unread and times else "", catalogs_stored=len(times), missing=unread)}


