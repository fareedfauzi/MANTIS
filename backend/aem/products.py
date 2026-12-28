"""Product names and versions: which spellings mean the same product, and which version is older."""
from __future__ import annotations

import re
from typing import Any, List, Tuple

# Spelling -> "vendor:product" of the NVD product dictionary.
ALIASES = {
    "apache": "apache:http_server", "httpd": "apache:http_server", "apache_httpd": "apache:http_server", "apache_http_server": "apache:http_server", "apache2": "apache:http_server",
    "tomcat": "apache:tomcat", "apache_tomcat": "apache:tomcat", "apache_tomcat_coyote_jsp_engine": "apache:tomcat", "struts": "apache:struts", "log4j": "apache:log4j", "activemq": "apache:activemq", "solr": "apache:solr",
    "nginx": "f5:nginx", "nginx:nginx": "f5:nginx", "igor_sysoev:nginx": "f5:nginx", "big_ip": "f5:big-ip", "openssh": "openbsd:openssh", "openssl": "openssl:openssl",
    "fortigate": "fortinet:fortios", "fortios": "fortinet:fortios", "fortiweb": "fortinet:fortiweb", "fortimanager": "fortinet:fortimanager", "forticlient_ems": "fortinet:forticlient_ems",
    "pan_os": "paloaltonetworks:pan-os", "panos": "paloaltonetworks:pan-os", "palo_alto_networks:pan_os": "paloaltonetworks:pan-os", "globalprotect": "paloaltonetworks:globalprotect",
    "netscaler": "citrix:netscaler_application_delivery_controller", "citrix_adc": "citrix:netscaler_application_delivery_controller", "netscaler_adc": "citrix:netscaler_application_delivery_controller",
    "ivanti_connect_secure": "ivanti:connect_secure", "pulse_connect_secure": "ivanti:connect_secure", "exchange": "microsoft:exchange_server", "exchange_server": "microsoft:exchange_server",
    "iis": "microsoft:internet_information_services", "microsoft_iis_httpd": "microsoft:internet_information_services", "sharepoint": "microsoft:sharepoint_server", "sql_server": "microsoft:sql_server", "mssql": "microsoft:sql_server",
    "esxi": "vmware:esxi", "vcenter": "vmware:vcenter_server", "vcenter_server": "vmware:vcenter_server", "postgres": "postgresql:postgresql", "postgresql": "postgresql:postgresql", "postgresql_db": "postgresql:postgresql",
    "mysql": "oracle:mysql", "mysql_server": "oracle:mysql", "oracle:mysql_server": "oracle:mysql", "mariadb": "mariadb:mariadb", "redis": "redis:redis", "redis_key_value_store": "redis:redis", "mongodb": "mongodb:mongodb", "elasticsearch": "elastic:elasticsearch", "kibana": "elastic:kibana",
    "weblogic": "oracle:weblogic_server", "confluence": "atlassian:confluence_server", "jira": "atlassian:jira", "gitlab": "gitlab:gitlab", "jenkins": "jenkins:jenkins", "wordpress": "wordpress:wordpress",
    "drupal": "drupal:drupal", "joomla": "joomla:joomla\\!", "php": "php:php", "grafana": "grafana:grafana", "moveit_transfer": "progress:moveit_transfer", "screenconnect": "connectwise:screenconnect",
    "docker": "docker:docker", "kubernetes": "kubernetes:kubernetes", "cisco_ios_xe": "cisco:ios_xe", "cisco:ios_xe_software": "cisco:ios_xe", "cisco:ios_xe_web_ui": "cisco:ios_xe", "cisco_asa": "cisco:adaptive_security_appliance_software", "sonicos": "sonicwall:sonicos", "exim": "exim:exim", "zimbra": "synacor:zimbra_collaboration_suite",
}
# Everyday words. Without a vendor they do not name a product.
AMBIGUOUS = frozenset("access agent api app auth box bridge build cache chat client cloud code connect console core crm dashboard desktop drive edge engine express flash flow forms gateway go home hub ios java linux mail manager "
                      "media mobile monitor network notes office one platform player plus portal project pulse reader remote scanner search secure security server service shield signal sites space spark store studio swift teams tools "
                      "ubuntu unity update viewer vision vpn web windows word work zoom".split())
# Named in most articles, so a mention alone says little.
COMMON = frozenset("android chrome docker firefox github ios java javascript linux macos node.js office python php windows wordpress".split())
_VENDOR_WORDS = re.compile(r"_(?:inc|incorporated|llc|ltd|limited|corp|corporation|company|gmbh|ag|software_foundation|foundation|project)$")
_DISTRO = re.compile(r"ubuntu|debian|[+~]deb|\bdeb\d|\.el\d|\.fc\d+|\.amzn|\.suse|lp15\d|-r\d+$|\+dfsg|~bpo", re.I)
_PRE_RELEASE = {"dev": -4, "alpha": -3, "a": -3, "beta": -2, "b": -2, "pre": -1, "rc": -1, "preview": -1}


def slug(text: Any) -> str:
    text = re.sub(r"[\s\-_/]+", "_", re.sub(r"\\(.)", r"\1", str(text or "")).strip().lower()).strip("_")
    return re.sub(r"[^\w.+!]", "", text)


def key(vendor: str, product: str, cpe: str = "") -> str:
    """"vendor:product". The vendor is empty when nobody named it."""
    if parts := cpe_parts(cpe):
        vendor, product = parts[1], parts[2]
    maker, name = _VENDOR_WORDS.sub("", slug(vendor)), slug(product)
    if maker and name.startswith(maker + "_"):
        name = name[len(maker) + 1:]
    alias = ALIASES.get(f"{maker}:{name}") or ALIASES.get(f"{maker}_{name}") or ALIASES.get(name)
    if alias and (not maker or maker.replace("_", "") in (alias.split(":")[0].replace("-", ""), name) or f"{maker}:{name}" in ALIASES):
        maker, name = alias.split(":")
        return f"{slug(maker)}:{slug(name)}"
    return f"{maker}:{name}"


def is_ambiguous(product_key: str) -> bool:
    vendor, name = product_key.split(":", 1)
    return not vendor and (name in AMBIGUOUS or len(name) < 3)


def same_product(one: str, other: str) -> bool:
    """The vendor counts only when both name it."""
    (a_vendor, a_name), (b_vendor, b_name) = one.split(":", 1), other.split(":", 1)
    return a_name == b_name and (not a_vendor or not b_vendor or a_vendor.replace("_", "") == b_vendor.replace("_", ""))


# ---- CPE ----
def cpe_parts(cpe: str) -> Tuple[str, str, str, str] | None:
    """(part, vendor, product, version) of a CPE 2.2 or 2.3 name."""
    parts = re.split(r"(?<!\\):", cpe_23(cpe))
    return (parts[2], parts[3], parts[4], "" if parts[5] in ("*", "-") else re.sub(r"\\(.)", r"\1", parts[5])) if len(parts) == 13 else None


def cpe_23(cpe: str) -> str:
    """CPE 2.3 form of a CPE 2.2 or 2.3 name. Empty when the text is neither."""
    text = str(cpe or "").strip()
    if text.lower().startswith("cpe:2.3:"):
        parts = re.split(r"(?<!\\):", text)
        return ":".join(["cpe", "2.3", *(p.lower() or "*" for p in parts[2:])]) if len(parts) == 13 and parts[2].lower() in "aoh" else ""
    match = re.fullmatch(r"(?i)cpe:/([aoh])((?::[^:]*){1,6})", text)
    if not match:
        return ""
    def component(value: str) -> str:
        value = re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m[1], 16)), value).lower()
        return re.sub(r"([^\w.\\-])", r"\\\1", value) if value not in ("", "-", "*") else value or "*"
    fields = match[2][1:].split(":")
    extra: List[str] = []
    if len(fields) > 4 and fields[4].startswith("~"):  # the edition packs five fields of version 2.3
        extra = (fields[4].split("~")[1:] + [""] * 5)[:5]
        fields[4] = extra[0]
    vendor, product, version, update, edition, language = (fields + [""] * 6)[:6]
    return ":".join(["cpe", "2.3", match[1].lower(), *(component(v) for v in (vendor, product, version, update, edition, language, *(extra[1:] or [""] * 4)))])


# ---- Versions ----
def is_distribution_build(version: str) -> bool:
    """Linux distributions repair faults without raising the version of the product."""
    return bool(_DISTRO.search(version or ""))


def _tokens(version: str) -> List[Tuple[int, Any]] | None:
    text = re.sub(r"^\d+:", "", str(version or "").strip().lower()).removeprefix("version ").removeprefix("v")
    if match := _DISTRO.search(text):  # "1.18.0-6ubuntu14" and "8.0p1-19.el8" are builds of 1.18.0 and 8.0p1
        text = text[:match.start()]
        text = text[:text.rfind("-")] if "-" in text else text
    if not re.match(r"\d", text) or re.search(r"[*,<>= ]", text.strip()):
        return None
    out: List[Tuple[int, Any]] = []
    for part in re.findall(r"\d+|[a-z]+", text.split("+")[0]):
        out.append((1, int(part)) if part.isdigit() else (_PRE_RELEASE[part], 0) if part in _PRE_RELEASE and (len(part) > 1 or out) and _is_pre(text, part) else (2, part))
    return out


def _is_pre(text: str, part: str) -> bool:
    # "1.2b1" can be a beta or a patch letter such as 1.0.2k. A single letter counts as a beta only when a number follows.
    return len(part) > 1 or bool(re.search(rf"\d{part}\d", text))


def compare(one: str, other: str) -> int | None:
    """-1, 0 or 1. None when one of them is not a version."""
    a, b = _tokens(one), _tokens(other)
    if a is None or b is None:
        return None
    for i in range(max(len(a), len(b))):
        x, y = a[i] if i < len(a) else (1, 0), b[i] if i < len(b) else (1, 0)
        if x == y:
            continue
        # A missing part is older than a patch letter and newer than a test release.
        return (x > y) - (x < y) if x[0] != y[0] or type(x[1]) is type(y[1]) else None
    return 0


def in_range(version: str, limits: dict) -> bool | None:
    """Whether `version` lies in one NVD range. None when it cannot be compared."""
    if limits.get("exact"):
        result = compare(version, limits["exact"])
        return None if result is None else result == 0
    bounds = ((limits.get("from"), (0, 1)), (limits.get("after"), (1,)), (limits.get("before"), (-1,)), (limits.get("up_to"), (-1, 0)))
    for bound, wanted in bounds:
        if bound:
            result = compare(version, bound)
            if result is None:
                return None
            if result not in wanted:
                return False
    return True
