"""Typed intelligence of the seed lookup of Infra Search. It reads answers that are already loaded and sends nothing.

Each provider has one reader that names every field it uses, so an unknown field never appears by itself. An item is for reading only:
it never becomes a search, and scores of different providers are never compared or combined. See docs/planning/infra-search-revamp/RESULT-CONTRACT.md.
"""

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterable, List

from opendir_hunt import is_listing_title

CATEGORIES = ("network", "registration", "service", "web", "technology", "certificate", "vulnerability", "threat", "malware", "technique", "assessment", "open_directory", "exposure", "history", "reference")
MAX_ITEMS = 100  # for each category of one provider
_EMPTY = (None, "", [], {})
_CVE = re.compile(r"CVE-\d{4}-\d{4,}")


def _d(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _rows(value: Any) -> List[Dict[str, Any]]:
    return [row for row in value if isinstance(row, dict)] if isinstance(value, list) else []


def _text(value: Any, limit: int = 300) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(value)).strip()[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def _texts(value: Any, limit: int = 30) -> List[str]:
    return list(dict.fromkeys(text for item in (value if isinstance(value, list) else [value]) if (text := _text(item, 200))))[:limit]


def _number(value: Any) -> Any:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def _time(value: Any) -> str:
    """The time as the provider wrote it. Only a number of seconds is converted, and anything else is no time."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 4e9:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    text = _text(value, 40)
    return text if re.match(r"(19|20)\d\d-\d\d-\d\d", text) else ""


def _asn(value: Any) -> str:
    match = re.fullmatch(r"(?i)(?:AS)?(\d{1,10})", _text(value))
    return f"AS{int(match[1])}" if match and int(match[1]) else ""


def _link(value: Any) -> str:
    text = _text(value, 500)
    return text if re.match(r"https?://[^\s\"'<>]+$", text) else ""


def hash_type(value: Any) -> str:
    """The algorithm that the form of a hash shows. Values of different algorithms can never be equal, so their names stay apart."""
    text = _text(value)
    if re.fullmatch(r"-?\d{1,20}", text):
        return "MurmurHash3"
    return {32: "MD5", 40: "SHA-1", 64: "SHA-256"}.get(len(text), "") if re.fullmatch(r"(?i)[a-f0-9]+", text) else ""


class _Reader:
    """Collects the items of one provider."""

    def __init__(self, provider: str, seed: str):
        self.provider, self.seed, self.items, self.counts, self.omitted = provider, seed, [], {}, 0

    def add(self, category: str, value: Any, *, semantics: str = "provider_reported", host: Any = "", port: Any = None, transport: Any = "", first: Any = "", last: Any = "", reference: Any = "", **details: Any) -> None:
        text = _text(value)
        details = {name: item for name, item in details.items() if item not in _EMPTY}
        if not text:
            return
        item = {"category": category, "value": text, "provider": self.provider, "sources": [self.provider], "semantics": semantics, "host": _text(host, 253).lower() or None,
                "port": port if isinstance(port, int) and not isinstance(port, bool) and 0 < port <= 65535 else None, "transport": _text(transport, 20).lower() or None, "details": details,
                "first_seen": _time(first) or None, "last_seen": _time(last) or None, "reference": _link(reference) or None, "verification_status": "not_verified"}
        if item in self.items:
            return
        self.counts[category] = self.counts.get(category, 0) + 1
        if self.counts[category] > MAX_ITEMS:
            self.omitted += 1
        else:
            self.items.append(item)

    def network(self, host: Any, asn: Any = "", operator: Any = "", **details: Any) -> None:
        """Who operates the network. This names no owner of the host."""
        number, name = _asn(asn), _text(operator, 200)
        details = {key: value for key, value in details.items() if value not in _EMPTY}
        if number or name or details:
            self.add("network", number or name or next(str(v[0] if isinstance(v, list) else v) for v in details.values()), host=host, asn=number, operator=name, **details)

    def web(self, title: Any, *, server: Any = "", status: Any = None, **kw: Any) -> None:
        title, server = _text(title), _text(server, 200)
        if title or server or status:
            self.add("web", title or server or f"HTTP {status}", title=title, server=server, status=_text(status, 10), **kw)
        if is_listing_title(title):
            place = {name: kw[name] for name in ("host", "port", "transport", "first", "last", "reference", "semantics") if name in kw}
            self.add("open_directory", title, kind="listing_indication", **place)

    def service(self, *, port: Any, protocol: Any = "", product: Any = "", version: Any = "", **kw: Any) -> None:
        port = int(port) if isinstance(port, str) and port.isdigit() else port
        if isinstance(port, int) and 0 < port <= 65535:
            self.add("service", " ".join(filter(None, (_text(product, 100), _text(version, 60)))) or _text(protocol, 60) or "Not identified", semantics="provider_scan", port=port, protocol=_text(protocol, 60), product=_text(product, 100), version=_text(version, 60), **kw)

    def technology(self, name: Any, version: Any = "", **kw: Any) -> None:
        self.add("technology", _text(name, 120), version=_text(version, 60), **kw)

    def vulnerability(self, cve: Any, **kw: Any) -> None:
        """An association by product and version. It is no test and no proof that the host can be attacked."""
        text = _text(cve, 40).upper()
        if _CVE.fullmatch(text):
            self.add("vulnerability", text, semantics="provider_association", **kw)

    def certificate(self, subject: Any, issuer: Any = "", *, names: Any = (), sha256: Any = "", **kw: Any) -> None:
        names, sha256 = _texts(list(names) if isinstance(names, (list, tuple)) else [], 50), _text(sha256, 64).lower()
        if _text(subject) or names or sha256:
            self.add("certificate", _text(subject) or (names[0] if names else sha256), issuer=_text(issuer), names=names, sha256=sha256 if re.fullmatch(r"[a-f0-9]{64}", sha256) else "", **kw)

    def assessment(self, name: str, **kw: Any) -> None:
        """What a provider thinks, on its own scale."""
        if any(value not in _EMPTY for key, value in kw.items() if key not in ("host", "scale", "reference", "first", "last")):
            self.add("assessment", name, semantics="provider_assessment", **kw)


# ---- One reader for each provider ----

def _shodan(r: _Reader, body: Dict[str, Any]) -> None:
    host = _text(body.get("ip")) or r.seed
    place = _d(body.get("location"))
    if body.get("kind") == "host":
        r.network(host, body.get("asn"), body.get("organization"), isp=_text(body.get("isp")), country=_text(place.get("country")), city=_text(place.get("city")), names=_texts(body.get("hostnames")), last=body.get("last_update"))
        r.technology(body.get("os"), host=host, kind="Operating system", last=body.get("last_update"))
        r.assessment("Labels by Shodan", host=host, labels=_texts(body.get("tags")), last=body.get("last_update"))
    for row in _rows(body.get("services")) + _rows(body.get("matches")):
        at = {"host": row.get("ip") or host, "port": row.get("port"), "transport": row.get("transport"), "last": row.get("timestamp")}
        http, ssl = _d(row.get("http")), _d(row.get("ssl"))
        r.service(protocol=row.get("module"), product=row.get("product"), version=row.get("version"), cpe=_texts(row.get("cpe"), 10), **at)
        page_hash = _text(http.get("html_hash"))
        r.web(http.get("title"), server=http.get("server"), status=http.get("status"), semantics="provider_scan", body_hash=f"MurmurHash3 {page_hash}" if page_hash and page_hash != "0" else "", **at)
        for name in _texts(http.get("components"), 25):
            r.technology(name, **at)
        subject, issuer = _d(ssl.get("subject")), _d(ssl.get("issuer"))
        r.certificate(subject.get("CN") or subject.get("cn"), issuer.get("O") or issuer.get("CN") or issuer.get("cn"), names=ssl.get("names"), sha256=ssl.get("fingerprint_sha256"), serial=_text(ssl.get("serial"), 80), valid_from=_text(ssl.get("issued"), 40), valid_to=_text(ssl.get("expires"), 40), **at)
        if body.get("kind") != "host":
            r.network(row.get("ip"), row.get("asn"), row.get("organization"), isp=_text(row.get("isp")), last=row.get("timestamp"))
    for row in _rows(body.get("vulnerabilities")):
        r.vulnerability(row.get("cve"), host=host, cvss=_number(row.get("cvss")), known_exploited=True if row.get("kev") is True else None, provider_verified=row.get("verified") if isinstance(row.get("verified"), bool) else None, ports=_texts(row.get("ports")), summary=_text(row.get("summary"), 400))


def _censys(r: _Reader, body: Dict[str, Any]) -> None:
    hosts = [body] if body.get("kind") == "host" else [_d(hit.get("host")) for hit in _rows(body.get("hits"))]
    for host in filter(None, hosts):
        ip, system, place, whois = _text(host.get("ip")), _d(host.get("autonomous_system")), _d(host.get("location")), _d(host.get("whois"))
        r.network(ip, system.get("asn"), system.get("name") or system.get("organization"), prefix=_text(system.get("bgp_prefix")), network_name=_text(_d(whois.get("network")).get("name")), registrant=_text(_d(whois.get("organization")).get("name")),
                  country=_text(place.get("country")), city=_text(place.get("city")), names=_texts(_d(host.get("dns")).get("reverse")), last=host.get("last_observed"))
        r.assessment("Labels by Censys", host=ip, labels=_texts(host.get("labels")), last=host.get("last_observed"))
        for row in _rows(host.get("services")):
            at = {"host": ip, "port": row.get("port"), "transport": row.get("transport"), "last": row.get("observed_at")}
            software, tls = _rows(row.get("software")), _d(row.get("tls"))
            first = software[0] if software else {}
            r.service(protocol=row.get("protocol"), product=first.get("product"), version=first.get("version"), tls=_text(tls.get("version"), 40), labels=_texts(row.get("labels")), **at)
            for kind, found in (("Software", software), ("Operating system", _rows(row.get("operating_systems"))), ("Hardware", _rows(row.get("hardware")))):
                for item in found:
                    r.technology(item.get("product"), item.get("version"), vendor=_text(item.get("vendor")), cpe=_texts(item.get("cpe"), 10), kind=kind, **at)
            for page in _rows(row.get("http")):
                hashes = _d(page.get("body_hashes"))
                r.web(page.get("title"), server=page.get("server"), status=page.get("status"), path=_text(page.get("path")), semantics="provider_scan",
                      body_hash=next((f"{label} {_text(hashes[name])}" for name, label in (("sha256", "SHA-256"), ("sha1", "SHA-1"), ("md5", "MD5")) if _text(hashes.get(name))), ""), **{**at, "last": page.get("observed_at") or at["last"]})
            cert = _d(row.get("certificate"))
            r.certificate(cert.get("subject_cn") or cert.get("subject_dn"), cert.get("issuer_cn") or cert.get("issuer_dn"), names=cert.get("names"), sha256=cert.get("fingerprint_sha256"), valid_from=_text(cert.get("valid_from"), 40), valid_to=_text(cert.get("valid_to"), 40), **at)
            for name in _texts(row.get("threat_labels")):
                r.add("threat", name, semantics="provider_association", **at)
            for vuln in _rows(row.get("vulnerabilities")):
                r.vulnerability(vuln.get("id"), cvss=_number(vuln.get("cvss")), severity=_text(vuln.get("severity"), 20), known_exploited=True if vuln.get("kev") is True else None, **at)


def _engine(r: _Reader, rows: List[Dict[str, Any]], names: Dict[str, str]) -> None:
    """The flat records of FOFA and Netlas. `names` maps the names used here to those of the engine."""
    for row in rows:
        get = lambda name: row.get(names.get(name, name))
        at = {"host": row.get("ip") or row.get("host") or row.get("domain"), "port": row.get("port"), "transport": row.get("transport") or row.get("base_protocol"), "last": get("time")}
        r.network(at["host"], row.get("asn"), row.get("organization") or get("as_name"), prefix=_text(row.get("network")), network_name=_text(row.get("network_name")), country=_text(row.get("country_name") or row.get("country")), city=_text(row.get("city")), isp=_text(row.get("isp")), last=at["last"])
        r.service(protocol=row.get("protocol"), product=row.get("product"), version=row.get("product_version"), **{**at, "port": int(at["port"]) if str(at["port"] or "").isdigit() else at["port"]})
        at["port"] = int(at["port"]) if str(at["port"] or "").isdigit() else None
        r.web(get("title"), server=get("server"), status=row.get("http_status"), semantics="provider_scan", body_hash=f"SHA-256 {_text(row.get('body_sha256'))}" if _text(row.get("body_sha256")) else "", **at)
        r.technology(row.get("product"), row.get("product_version"), kind=_text(row.get("product_category")), **at)
        r.technology(row.get("os"), kind="Operating system", **at)
        for item in _rows(row.get("software")):
            r.technology(item.get("name"), item.get("version"), kind=_text(item.get("category")), **at)
        cert = _d(row.get("certificate"))
        r.certificate(cert.get("subject_name") or row.get("certificate_subject"), cert.get("issuer_name") or cert.get("issuer_org_name") or row.get("certificate_issuer"), names=cert.get("names") or row.get("certificate_names"), sha256=row.get("certificate_sha256"),
                      serial=_text(cert.get("serial") or row.get("certificate_serial"), 80), valid_from=_text(cert.get("valid_from") or row.get("certificate_valid_from"), 40), valid_to=_text(cert.get("valid_to") or row.get("certificate_valid_to"), 40), **at)


def _fofa(r: _Reader, body: Dict[str, Any]) -> None:
    _engine(r, _rows(body.get("records")), {"time": "observed", "title": "title", "server": "server"})


def _netlas(r: _Reader, body: Dict[str, Any]) -> None:
    _engine(r, _rows(body.get("records")), {"time": "last_seen", "title": "http_title", "server": "http_server", "as_name": "asn_name"})


def _driftnet(r: _Reader, body: Dict[str, Any]) -> None:
    for part in body.values():
        part = _d(part)
        for row in _rows(part.get("registrations")):
            if row.get("type") == "domain":
                r.add("registration", row.get("domain"), host=row.get("domain"), registrar=_text(row.get("registrar")), created=_time(row.get("created")), updated=_time(row.get("updated")), expires=_time(row.get("expires")), nameservers=_texts(row.get("nameservers")), organization=_text(row.get("organization")), country=_text(row.get("country")))
            else:
                r.network(r.seed, row.get("asn"), row.get("as_name") or row.get("organization"), prefix=_text(row.get("cidr")), network_name=_text(row.get("network_name")), registrant=_text(row.get("organization")), country=_text(row.get("country")))
        for row in _rows(part.get("results")):
            cert, banner = _d(row.get("certificate")), next(iter(_rows(row.get("banners"))), {})
            for port in _rows(row.get("ports")):
                at = {"host": row.get("ip") or row.get("host"), "port": port.get("port"), "transport": port.get("transport"), "last": row.get("date")}
                r.service(protocol=banner.get("protocol"), product=row.get("server_header"), **at)
                r.web(next(iter(_texts(row.get("titles"))), ""), server=row.get("server_header"), semantics="provider_scan", **at)
                r.certificate(cert.get("subject"), cert.get("issuer"), names=cert.get("names"), **at)


def _silentpush(r: _Reader, body: Dict[str, Any]) -> None:
    info = _d(body.get("enrichment"))
    if info:
        day = info.get("data_date")
        r.network(r.seed, info.get("asn"), info.get("asname"), prefix=_text(info.get("subnet")), country=_text(info.get("country_name") or info.get("country_code")), names=_texts(info.get("ptr")), last=day)
        r.assessment("Risk score by Silent Push", host=r.seed, score=_number(info.get("risk_score")), scale="0 to 100", decided_by=_text(info.get("risk_decider")), last=day)
        for row in _rows(info.get("scores")):
            r.assessment(_text(row.get("name")), host=r.seed, score=_number(row.get("value")), scale="Scale of Silent Push", last=day)
        flags = {name: value for name, value in _d(info.get("flags")).items() if isinstance(value, bool)}
        r.assessment("Flags by Silent Push", host=r.seed, labels=sorted(name for name, value in flags.items() if value), not_set=sorted(name for name, value in flags.items() if not value), last=day)
        r.assessment("Tags by Silent Push", host=r.seed, labels=_texts(info.get("tags")), last=day)
        if flags.get("Open directory"):
            r.add("open_directory", "Open directory", kind="provider_reported", host=r.seed, last=day)
        if info.get("registrar") or info.get("registered"):
            r.add("registration", r.seed, host=r.seed, registrar=_text(info.get("registrar")), created=_time(info.get("registered")), nameservers=_texts([row.get("host") for row in _rows(info.get("nameservers"))]), first=info.get("first_seen"), last=info.get("last_seen"))
        scan = _d(info.get("scan"))
        titles = _rows(scan.get("html"))
        for row in titles:
            r.web(row.get("title"), host=row.get("host") or row.get("ip") or r.seed, last=row.get("observed_at"), semantics="provider_scan", body_hash=f"MurmurHash3 {_text(row.get('body_murmur3'))}" if _text(row.get("body_murmur3")) else "")
        for row in _rows(scan.get("certificates")):
            r.certificate(row.get("subject"), row.get("issuer"), names=row.get("names"), host=row.get("host") or row.get("ip") or r.seed, valid_from=_time(row.get("valid_from")), valid_to=_time(row.get("valid_to")), last=row.get("observed_at"))
    for row in _rows(body.get("scan_data")):
        r.web(row.get("title"), server=row.get("server"), status=row.get("response"), host=row.get("domain") or row.get("ip"), port=row.get("port"), last=row.get("scan_date"), semantics="provider_scan")
        if str(row.get("datasource") or "").lower() == "opendirectory":
            r.add("open_directory", "Open directory", kind="provider_reported", host=row.get("domain") or row.get("ip"), port=row.get("port"), last=row.get("scan_date"))


def _validin(r: _Reader, body: Dict[str, Any]) -> None:
    known = _d(body.get("reputation"))
    r.assessment("Reputation by Validin", host=r.seed, verdict=_text(known.get("verdict"), 30), score=_number(known.get("score")), scale="Scale of Validin" if known.get("score") is not None else "")
    for row in _rows(known.get("annotations")):
        r.add("threat", row.get("title") or row.get("description") or row.get("value"), semantics="provider_association", host=r.seed, kind="Annotation", description=_text(row.get("description"), 400), topic=_text(row.get("category")), named_source=_text(row.get("source")), reference=next(iter(_texts(row.get("references"))), ""))
    for row in _rows(body.get("osint")):
        r.add("reference", row.get("source"), semantics="reference", host=row.get("key") or r.seed, labels=_texts(row.get("tags")), first=row.get("first_seen"), last=row.get("last_seen"), reference=row.get("url"))
    for row in _rows(body.get("context")):
        if _text(row.get("indicator")).lower() in ("", r.seed):
            r.network(r.seed, row.get("asn"), row.get("organization"), prefix=_text(row.get("cidr")), country=_text(row.get("country")))
    for row in _rows(body.get("http_observations")):
        body_hash = _text(row.get("body_hash"))
        r.web(row.get("title"), server=row.get("server"), status=row.get("status"), host=row.get("host") or row.get("ip"), port=row.get("port"), first=row.get("first_seen"), last=row.get("observed_at") or row.get("last_seen"), semantics="provider_scan", body_hash=f"{hash_type(body_hash) or 'Hash of Validin'} {body_hash}" if body_hash else "")
    for row in _rows(body.get("certificates")):
        r.certificate(row.get("subject"), row.get("issuer"), names=row.get("names"), sha256=row.get("sha256"), host=row.get("key"), valid_from=_time(row.get("valid_from")), valid_to=_time(row.get("valid_to")), first=row.get("logged_at"))
    for row in _rows(body.get("registrations")):
        r.add("registration", row.get("domain") or r.seed, host=row.get("domain") or r.seed, registrar=_text(row.get("registrar")), created=min(_texts(row.get("registered")), default=""), expires=max(_texts(row.get("expires")), default=""), nameservers=_texts(row.get("nameservers")), last=row.get("observed_at"))
    for row in _rows(body.get("dns")):
        r.add("history", f"{_text(row.get('key'), 253)} {_text(row.get('type'), 20)} {_text(row.get('value'), 253)}" if row.get("value") else "", host=row.get("key"), kind="DNS", first=row.get("first_seen"), last=row.get("last_seen"))


def _etugen(r: _Reader, body: Dict[str, Any]) -> None:
    """Exposed files are only numbers and categories. Names, paths, addresses, hashes and contents never get this far, and are not read here either."""
    for row in _rows(body.get("hosts")):
        host = row.get("ip") or next(iter(_texts(row.get("names"))), "")
        at = {"host": host, "first": row.get("first_seen"), "last": row.get("last_seen")}
        portal = f"https://app.etugen.io/search?q={host}" if re.fullmatch(r"[\w.:-]{1,253}", str(host)) else ""
        r.network(host, row.get("asn"), row.get("organization"), prefix=_text(row.get("network")), country=_text(row.get("country") or row.get("country_code")), city=_text(row.get("city")), names=_texts(row.get("reverse_dns")), last=row.get("last_seen"))
        r.assessment("Risk score by Etugen", score=_number(row.get("score")), scale="0 to 100" if _number(row.get("score")) is not None else "", reference=portal, **at)
        for kind, category in (("classifications", "threat"), ("tags", "threat"), ("malware", "malware")):
            for name in _texts(row.get(kind), 50):
                r.add(category, name, semantics="provider_association", kind={"classifications": "Classification", "tags": "Tag", "malware": "Malware family"}[kind], reference=portal, **at)
                if kind != "malware" and re.fullmatch(r"(?i)open[\s_-]?dir(ectory|ectories|s)?", name):
                    r.add("open_directory", name, kind="provider_reported", reference=portal, **at)
        for kind, label in (("actors", "Threat actor"), ("campaigns", "Campaign")):
            for name in _texts(row.get(kind), 50):
                r.add("threat", name, semantics="provider_association", kind=label, reference=portal, **at)
        for name in _texts(row.get("cves"), 50):
            r.vulnerability(name, host=host)
        if row.get("open_directory") is True and not any(re.fullmatch(r"(?i)open[\s_-]?dir(ectory|ectories|s)?", name) for name in _texts(row.get("tags"), 50)):
            r.add("open_directory", "Open directory", kind="provider_reported", reference=portal, **at)
        for item in _rows(row.get("techniques")):
            r.add("technique", item.get("id"), semantics="provider_association", name=_text(item.get("name"), 120), reference=portal, **at)
    for row in _rows(body.get("services")):
        at = {"host": row.get("host"), "port": row.get("port"), "transport": row.get("transport"), "first": row.get("first_seen"), "last": row.get("observed_at")}
        r.service(protocol=row.get("protocol"), product=row.get("product"), version=row.get("version"), **at)
        r.web(row.get("title"), server=row.get("server"), status=row.get("status"), **at)
        for name in _texts(row.get("technologies")):
            r.technology(name, **at)
        cert = _d(row.get("certificate"))
        r.certificate(cert.get("subject"), cert.get("issuer"), names=cert.get("sans"), sha256=cert.get("sha256"), valid_from=_text(cert.get("valid_from"), 40), valid_to=_text(cert.get("valid_to"), 40), **at)
    for name in _texts(body.get("technologies")):
        r.technology(name)
    for row in _rows(body.get("registrations")):
        r.add("registration", row.get("domain") or row.get("network_name") or row.get("organization"), registrar=_text(row.get("registrar")), created=_time(row.get("created")), updated=_time(row.get("updated")), expires=_time(row.get("expires")), nameservers=_texts(row.get("nameservers")), organization=_text(row.get("organization")), country=_text(row.get("country")), last=row.get("observed_at"))
    files = _d(body.get("exposure"))
    if files.get("total"):
        is_ip = _is_ip(r.seed)
        kinds = [{"name": _text(row.get("name"), 60), "count": row["count"]} for row in _rows(files.get("categories")) if _text(row.get("name")) and _number(row.get("count")) is not None][:40]
        exposed = {"host": r.seed if is_ip else "", "first": files.get("first_seen"), "last": files.get("last_seen"), "total": _number(files.get("total")), "loaded": _number(files.get("loaded")), "file_categories": kinds, "hosts": len(_rows(files.get("hosts"))) or None,
                   "reference": f"https://app.etugen.io/trashpile/host/{r.seed}" if is_ip else ""}
        r.add("exposure", "Exposed files, metadata only", **exposed)
        r.add("open_directory", "Exposed files", kind="provider_reported", **exposed)


def _urlscan(r: _Reader, body: Dict[str, Any]) -> None:
    """Only scans of the seed itself. A page that merely loaded something from it is no observation of the seed."""
    for row in _rows(body.get("scans")):
        if row.get("restricted") or row.get("match_kind") not in {"primary", "task", "subdomain", "match"}:
            continue
        at = {"host": row.get("page_domain") or row.get("task_domain") or row.get("page_ip"), "last": row.get("time"), "reference": row.get("result_url")}
        r.web(row.get("page_title"), server=row.get("page_server"), status=row.get("page_status"), semantics="provider_scan", address=_text(row.get("page_ip"), 60), certificate_issuer=_text(row.get("tls_issuer")), **at)
        if row.get("verdict") == "flagged":
            r.assessment("Verdict in URLScan.io", verdict="Flagged as malicious in this scan", brands=_texts(row.get("brands")), **at)


def _greynoise(r: _Reader, body: Dict[str, Any]) -> None:
    labels = [text for name, text in (("noise", "Scans the internet"), ("riot", "Common business service")) if body.get(name) is True]
    r.assessment("Classification by GreyNoise", host=body.get("ip") or r.seed, verdict=_text(body.get("classification"), 40), labels=labels, named=_text(body.get("name")) if _text(body.get("name")).lower() != "unknown" else "", last=body.get("last_seen"), reference=body.get("link"))


def _ripe(r: _Reader, body: Dict[str, Any]) -> None:
    """Routing and registration of the seed. The prefixes that its AS announces are no records of an address."""
    holder, asns = _d(body.get("asn_overview")), _texts(body.get("asns"))
    fields: Dict[str, str] = {}
    for record in body.get("whois") if isinstance(body.get("whois"), list) else []:
        for row in _rows(record):
            fields.setdefault(_text(row.get("key")).lower(), _text(row.get("value")))
    pick = lambda *names: next((fields[name] for name in names if fields.get(name)), "")
    for number in asns or [""]:
        own = not asns or number == asns[0]
        r.network(r.seed, number, holder.get("holder") if own else "", prefix=_text(body.get("prefix")), network_name=pick("netname", "as-name", "asname"), country=pick("country"), registrant=pick("org-name", "orgname", "organization"), routed=body.get("routed") if isinstance(body.get("routed"), bool) else None)
    if any(pick(name) for name in ("inetnum", "inet6num", "netrange", "cidr", "aut-num", "asnumber")):
        r.add("registration", pick("inetnum", "inet6num", "netrange", "cidr", "aut-num", "asnumber"), host=r.seed, network_name=pick("netname", "as-name", "asname"), organization=pick("org-name", "orgname", "organization"), created=_time(pick("created", "regdate")), updated=_time(pick("last-modified", "updated")), status=pick("status", "nettype"), country=pick("country"))


def _crtsh(r: _Reader, body: Dict[str, Any]) -> None:
    for row in _rows(body.get("certificates")):
        r.certificate(row.get("common_name"), row.get("issuer_org") or row.get("issuer_cn"), names=row.get("san"), serial=_text(row.get("serial_number"), 80), valid_from=_time(row.get("not_before")), valid_to=_time(row.get("not_after")), first=row.get("logged_at"),
                      reference=f"https://crt.sh/?id={row['certificate_id']}" if isinstance(row.get("certificate_id"), int) else "")


def _virustotal(r: _Reader, body: Dict[str, Any]) -> None:
    data = _d(body.get("data"))
    about = _d(data.get("attributes"))
    analysed = about.get("last_analysis_date")
    stats = {name: about["last_analysis_stats"][name] for name in ("malicious", "suspicious", "harmless", "undetected", "timeout") if isinstance(_d(about.get("last_analysis_stats")).get(name), int)}
    kind = "ip-address" if _is_ip(r.seed) else "domain"
    reference = f"https://www.virustotal.com/gui/{kind}/{r.seed}" if about and re.fullmatch(r"[\w.:-]{1,253}", r.seed) else ""
    if stats:
        r.assessment("Detections in VirusTotal", host=r.seed, detections=stats, last=analysed, reference=reference)
    r.assessment("Community score in VirusTotal", host=r.seed, score=_number(about.get("reputation")), scale="Votes of the community, no fixed range" if _number(about.get("reputation")) is not None else "", reference=reference)
    r.assessment("Tags in VirusTotal", host=r.seed, labels=_texts(about.get("tags")), reference=reference)
    r.assessment("Categories in VirusTotal", host=r.seed, labels=_texts(list(_d(about.get("categories")).values())), reference=reference)
    for row in _rows(about.get("crowdsourced_context")):
        r.add("threat", row.get("title"), semantics="provider_association", host=r.seed, kind="Published context", description=_text(row.get("details") or row.get("detail"), 400), severity=_text(row.get("severity"), 20), named_source=_text(row.get("source")), last=row.get("timestamp"))
    if _is_ip(r.seed):
        r.network(r.seed, about.get("asn"), about.get("as_owner"), prefix=_text(about.get("network")), country=_text(about.get("country")), registry=_text(about.get("regional_internet_registry")))
    # RDAP describes the registration. Its notices and remarks are legal texts and are not read.
    rdap = _d(about.get("rdap"))
    events = {_text(row.get("event_action")).lower(): _time(row.get("event_date")) for row in _rows(rdap.get("events"))}
    created, updated, expires = _time(about.get("creation_date")) or events.get("registration", ""), events.get("last changed", "") or _time(about.get("last_update_date")), _time(about.get("expiration_date")) or events.get("expiration", "")
    name = _text(rdap.get("name") or rdap.get("ldh_name") or rdap.get("handle"))
    if name or created or about.get("registrar"):
        r.add("registration", name or r.seed, host=r.seed, registrar=_text(about.get("registrar")), handle=_text(rdap.get("handle")), country=_text(rdap.get("country")), status=", ".join(_texts(rdap.get("status"))), created=created, updated=updated, expires=expires, last=about.get("last_whois_date") or about.get("whois_date"))
    cert = _d(about.get("last_https_certificate"))
    valid = _d(cert.get("validity"))
    names = _d(cert.get("extensions")).get("subject_alternative_name")
    r.certificate(_d(cert.get("subject")).get("CN"), _d(cert.get("issuer")).get("O") or _d(cert.get("issuer")).get("CN"), names=names, sha256=cert.get("thumbprint_sha256"), host=r.seed, valid_from=_text(valid.get("not_before"), 40), valid_to=_text(valid.get("not_after"), 40), last=about.get("last_https_certificate_date"))
    for row in _rows(data.get("scanning_technologies")):
        item = {**row, **_d(row.get("attributes"))}
        ports = [port for port in item["ports"] if isinstance(port, int)] if isinstance(item.get("ports"), list) else []
        r.technology(item.get("product") or item.get("vendor"), item.get("version"), host=r.seed, vendor=_text(item.get("vendor"), 120), cpe=_texts(item.get("cpe"), 10), ports=[str(port) for port in ports[:20]])
        for cve in item["cves"][:50] if isinstance(item.get("cves"), list) else []:
            r.vulnerability(cve.get("id") or cve.get("name") if isinstance(cve, dict) else cve, host=r.seed, product=_text(item.get("product"), 120))


READERS: Dict[str, Callable[[_Reader, Dict[str, Any]], None]] = {
    "shodan": _shodan, "censys": _censys, "fofa": _fofa, "netlas": _netlas, "driftnet": _driftnet, "silentpush": _silentpush, "validin": _validin, "etugen": _etugen,
    "urlscan": _urlscan, "greynoise": _greynoise, "ripe": _ripe, "crtsh": _crtsh, "virustotal": _virustotal,
}


def _is_ip(value: Any) -> bool:
    try:
        return bool(ipaddress.ip_address(str(value or "")))
    except ValueError:
        return False


def read(provider: str, answer: Any, seed: str) -> _Reader:
    """The items of one answer. An answer without the expected form gives none and never stops the others."""
    reader = _Reader(provider, str(seed or "").strip().lower())
    if provider in READERS and isinstance(answer, dict) and not answer.get("error"):
        body = answer["normalized"] if isinstance(answer.get("normalized"), dict) else answer
        try:
            READERS[provider](reader, body)
        except (TypeError, ValueError, AttributeError, KeyError, OverflowError):
            reader.unread = True  # what was read before the unexpected part stays
    return reader


def build(seed: str, results: Dict[str, Any], permissions: Callable[[Iterable[str]], Dict[str, bool]]) -> Dict[str, Any]:
    """Every item with its permissions, in the order of the categories. Equal statements of several providers stay apart, each with its own source."""
    readers = [read(str(name).lower(), answer, seed) for name, answer in results.items() if isinstance(answer, dict)]
    items = sorted((item for reader in readers for item in reader.items), key=lambda i: (CATEGORIES.index(i["category"]), i["port"] or 0, i["value"].lower(), i["provider"]))
    own = str(seed or "").strip().lower()
    items += _associations(own, items)
    allowed: Dict[str, Dict[str, bool]] = {}
    for item in items:
        key = "|".join(item["sources"])
        item["permissions"] = allowed.setdefault(key, permissions(item["sources"]))
    return {"items": items, "omitted": sum(reader.omitted for reader in readers), "unread": sorted(reader.provider for reader in readers if getattr(reader, "unread", False))}


def _associations(seed: str, items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """An open directory and a threat label on the same host. Nothing connects the two, and the item says so."""
    out = []
    listed = {item["host"] for item in items if item["category"] == "open_directory" and item["host"]}
    for host in sorted(listed):
        labels = [item for item in items if item["category"] in {"threat", "malware"} and item["host"] == host]
        for provider in sorted({item["provider"] for item in labels}):
            mine = [item for item in labels if item["provider"] == provider]
            out.append({"category": "open_directory", "value": ", ".join(dict.fromkeys(item["value"] for item in mine[:6])), "provider": provider, "sources": [provider], "semantics": "provider_association", "host": host, "port": None, "transport": None,
                        "details": {"kind": "unverified_association"}, "first_seen": min((i["first_seen"] for i in mine if i["first_seen"]), default=None), "last_seen": max((i["last_seen"] for i in mine if i["last_seen"]), default=None), "reference": mine[0]["reference"], "verification_status": "not_verified"})
    return out


def operators(seed: str, provider: str, answer: Any) -> List[str]:
    """Names of the network operator of the seed itself in one answer."""
    own = str(seed or "").strip().lower()
    return list(dict.fromkeys(item["details"]["operator"] for item in read(provider, answer, own).items if item["category"] == "network" and item["host"] == own and item["details"].get("operator")))
