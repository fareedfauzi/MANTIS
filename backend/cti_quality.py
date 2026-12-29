"""CTI Articles: description, publisher, relevance and duplicate rules.

Everything here is derived from the stored article. The original title, text, link and feed are never changed.
"""
import re
import urllib.parse
from typing import Any, Dict, List

# Sites that republish other publishers' stories.
AGGREGATORS = {"malware.news", "news.securenza.be"}
GENERAL_NEWS = {"news.securenza.be", "arstechnica.com"}
_VIDEO_HOSTS = {"youtube.com", "youtu.be", "vimeo.com", "tiktok.com"}

_PUBLISHERS = {
    "scworld.com": "SC Media", "malware.news": "Malware.news", "isc.sans.edu": "SANS Internet Storm Center",
    "welivesecurity.com": "WeLiveSecurity (ESET)", "cloudblog.withgoogle.com": "Google Threat Intelligence",
    "cloud.google.com": "Google Threat Intelligence", "therecord.media": "The Record", "blog.rapid7.com": "Rapid7", "rapid7.com": "Rapid7",
    "arstechnica.com": "Ars Technica", "news.securenza.be": "Securenza News", "googleprojectzero.blogspot.com": "Google Project Zero",
    "sentinelone.com": "SentinelLABS", "sansec.io": "Sansec", "malware-traffic-analysis.net": "Malware-Traffic-Analysis.net",
    "blog.quarkslab.com": "Quarkslab", "detect.fyi": "Detect FYI", "thehackernews.com": "The Hacker News", "greynoise.io": "GreyNoise",
    "reversinglabs.com": "ReversingLabs", "proofpoint.com": "Proofpoint", "youtube.com": "YouTube", "bleepingcomputer.com": "BleepingComputer",
    "medium.com": "Medium", "securityaffairs.com": "Security Affairs", "securityaffairs.co": "Security Affairs", "databreaches.net": "DataBreaches.net",
    "eset.com": "WeLiveSecurity (ESET)", "malwarebytes.com": "Malwarebytes", "socradar.io": "SOCRadar", "projectzero.google": "Google Project Zero",
    "techcrunch.com": "TechCrunch", "wordfence.com": "Wordfence", "arcticwolf.com": "Arctic Wolf", "security.com": "Symantec", "slashdot.org": "Slashdot",
    "asec.ahnlab.com": "AhnLab ASEC", "blogs.jpcert.or.jp": "JPCERT/CC", "bitsight.com": "Bitsight", "eclypsium.com": "Eclypsium", "reuters.com": "Reuters",
}


def host_of(url: str) -> str:
    try:
        host = (urllib.parse.urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""
    return host[4:] if host.startswith("www.") else host


def _lookup(host: str) -> str:
    while host.count(".") >= 1:
        if host in _PUBLISHERS:
            return _PUBLISHERS[host]
        host = host.split(".", 1)[1]
    return ""


def source_label(source: Dict[str, Any]) -> str:
    """Readable name of a feed. A name that the user typed always wins."""
    name = (source.get("name") or "").strip()
    if source.get("custom_name"):
        return name
    host = (source.get("domain") or "").lower().removeprefix("www.")
    match = re.fullmatch(r"Stories by (.+) on Medium", name)
    if match:
        return match.group(1)
    return _lookup(host) or re.split(r" [|–] | - (?:Latest|Blog|Medium)", name)[0].strip() or host


def publisher_of(url: str, source: Dict[str, Any], text: str = "") -> str:
    """The site that wrote the story, when it differs from the feed that delivered it."""
    host, own = host_of(url), (source.get("domain") or "").lower().removeprefix("www.")
    if own in AGGREGATORS:
        origin = re.search(r"Article Link:\s*(https?://\S+)", text or "")
        host = host_of(origin.group(1)) if origin else host
    if not host or host == own or host.endswith("." + own) or own.endswith("." + host) or host == "feeds.feedburner.com":
        return ""
    label = _lookup(host)
    return "" if label and label == source_label(source) else label or host


_PROMOTIONS = [re.compile(p, re.I) for p in (
    r"Introduction to Malware Binary Triage \(IMBT\) Course\s+Looking to level up your skills\?.*?(?:Enroll Now[^\n]*|for any flavor of[^\n]*|(?=\n\n)|$)",
    r"Note: Create your free account in SOCFortress[^\n]*", r"Article Link:\s*https?://\S+", r"^\s*\d+ posts? - \d+ participants?.*$",
)]
_FORUM_LINES = [re.compile(p, re.I | re.M) for p in (r"^\W*Note: Affiliate link[^\n]*", r"^\d+ posts? - \d+ participants?.*$", r"^Read full topic.*$")]
_LABEL_LINE = re.compile(r"^[^.!?。]{0,160}$")


def describe(text: str, title: str = "", limit: int = 320) -> str:
    """First paragraph that says something: without advertising, topic labels, headings and the repeated title."""
    for pattern in _PROMOTIONS:
        text = pattern.sub("", text or "")
    paragraphs = [re.sub(r"\s+", " ", p).strip() for p in re.split(r"\n\s*\n", text)]
    title_key = re.sub(r"\W+", "", title).lower()
    useful = [p for p in paragraphs if len(p) >= 60 and not (_LABEL_LINE.match(p) and (" , " in p or len(p) < 90))
              and re.sub(r"\W+", "", p).lower() != title_key]
    out = " ".join((useful or [p for p in paragraphs if p])[:2])
    if len(out) <= limit:
        return out
    return out[:limit].rsplit(" ", 1)[0].rstrip(" ,;:") + "…"


_SECURITY = re.compile(
    r"\b(?:cyber\w*|malware|ransomware|phish\w*|smish\w*|vish\w*|infostealer\w*|stealer\w*|trojan\w*|backdoor\w*|botnet\w*|spyware|rootkit\w*|"
    r"exploit\w*|vulnerabilit\w+|zero[- ]day\w*|cve-\d{4}-\d+|hack(?:s|ed|er|ers|ing)?|breach(?:es|ed)?|data leak\w*|leaked|threat actors?|threat intel\w*|"
    r"apt\d*|espionage|ddos|patch(?:es|ed)?|encrypt\w*|credential\w*|passwords?|sim[- ]swap\w*|scam\w*|fraud\w*|supply[- ]chain attack\w*|"
    r"infosec|security (?:flaw|bug|update|advisory|researchers?|patch|incident)s?|command[- ]and[- ]control|c2|payloads?|deepfake\w*|cisa|ncsc|"
    r"attack(?:s|ed|er|ers)?|flaws?|hijack\w*|skimm\w*|cryptograph\w*|sanction\w*|bugs?|intrusion\w*|surveillance|privacy|"
    r"authentication|firewall\w*|vpn|siem|edr|soc|dfir|forensic\w*|sandbox\w*|jailbreak\w*|prompt injection)\b", re.I)


def relevance(article: Dict[str, Any], category: str, source_domain: str = "") -> str:
    """'cti' or 'other'. Research, vendor and security news feeds are trusted; a mixed news feed must show it."""
    if host_of(article.get("url", "")) in _VIDEO_HOSTS:
        return "other"
    text = article.get("content_text") or ""
    if source_domain.lower().removeprefix("www.") in AGGREGATORS:
        origin = re.search(r"Article Link:\s*(https?://\S+)", text)
        if origin and (host_of(origin.group(1)) in _VIDEO_HOSTS or len(own_text(text)) < 120):
            return "other"  # a link to a video, or a link and advertising
    if category not in ("Media", "Community") or _SECURITY.search(article.get("title") or ""):
        return "cti"
    hits = {m.lower() for m in _SECURITY.findall((article.get("content_text") or "")[:2500])}
    return "cti" if len(hits) >= (3 if source_domain.lower().removeprefix("www.") in GENERAL_NEWS else 1) else "other"


def own_text(text: str) -> str:
    """The text without the advertising and the forum lines that an aggregator adds."""
    for pattern in _PROMOTIONS + _FORUM_LINES:
        text = pattern.sub("", text or "")
    return text.strip()


def title_key(title: str) -> str:
    key = re.sub(r"\W+", "", title or "").lower()
    return key if len(key) >= 20 else ""


def pick_original(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Of several copies of a story, the one from its own publisher, then the first stored."""
    return min(rows, key=lambda r: ((r.get("domain") or "").lower().removeprefix("www.") in AGGREGATORS, r["id"]))


# ---- Indicators or ordinary references ----
_REFERENCE_HOSTS = set("""
github.com gitlab.com githubusercontent.com twitter.com x.com t.co facebook.com instagram.com linkedin.com youtube.com youtu.be tiktok.com reddit.com
medium.com microsoft.com google.com goo.gl apple.com mozilla.org python.org npmjs.com pypi.org nist.gov cisa.gov mitre.org first.org cve.org sans.edu
wikipedia.org wikimedia.org reuters.com bloomberg.com bbc.com bbc.co.uk cnn.com nytimes.com wsj.com theguardian.com dw.com ft.com forbes.com wired.com
techcrunch.com theregister.com zdnet.com bleepingcomputer.com krebsonsecurity.com securityweek.com darkreading.com thehackernews.com therecord.media
virustotal.com shodan.io censys.io censys.com urlscan.io any.run hybrid-analysis.com joesandbox.com abuse.ch alienvault.com malpedia.caad.fkie.fraunhofer.de
cloudflare.com amazon.com akamai.com cisco.com talosintelligence.com paloaltonetworks.com crowdstrike.com mandiant.com fireeye.com kaspersky.com securelist.com
eset.com welivesecurity.com trendmicro.com sophos.com symantec.com broadcom.com fortinet.com checkpoint.com sentinelone.com proofpoint.com recordedfuture.com
rapid7.com tenable.com qualys.com malwarebytes.com bitdefender.com mcafee.com ibm.com oracle.com vmware.com redhat.com ubuntu.com debian.org kernel.org
apache.org nginx.org docker.com kubernetes.io openai.com anthropic.com huggingface.co stackoverflow.com w3.org ietf.org iana.org icann.org schema.org
shutterstock.com gettyimages.com booking.com europa.eu gov.uk fbi.gov justice.gov state.gov whitehouse.gov ic3.gov europol.europa.eu interpol.int
databreaches.net haveibeenpwned.com socradar.io infostealers.com scworld.com techradar.com securityaffairs.com malware.news feedburner.com discord.com
telegram.org signal.org whatsapp.com zoom.us slack.com dropbox.com salesforce.com okta.com owasp.org attack.mitre.org example.com example.org example.net
third-party.com socfortress.co misteye.io authorize.net ledger.com malware-traffic-analysis.net securityweekly.com cyberscoop.com infosecurity-magazine.com arstechnica.com slashdot.org
""".split())
_IOC_HEADING = re.compile(r"(?:indicators? of compromise|\bIOCs?\b|network indicators|c2 (?:servers?|domains?|addresses|infrastructure)|malicious (?:domains?|urls?|ips?))[^\n]{0,60}(?:\n|:)", re.I)


def _known_host(host: str) -> bool:
    while "." in host:
        if host in _REFERENCE_HOSTS:
            return True
        host = host.split(".", 1)[1]
    return False


def indicator_role(kind: str, value: str, observed: str, text: str, own_hosts: set) -> str:
    """'indicator' when the article presents the value as threat data, otherwise 'reference'.

    Authors defang malicious addresses or list them under a heading. A plain link is a citation.
    """
    if kind not in ("domain", "url", "ipv4", "ipv6"):
        return "indicator"
    if kind in ("ipv4", "ipv6"):
        import ipaddress
        try:
            return "indicator" if ipaddress.ip_address(value).is_global and value not in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9") else "reference"
        except ValueError:
            return "reference"
    host = host_of(value) if kind == "url" else value.removeprefix("www.")
    if host in own_hosts or any(host.endswith("." + own) for own in own_hosts if own):
        return "reference"
    if re.search(r"\[|\(\.\)|\{\.\}|\(dot\)|hxxp", observed or "", re.I):
        return "indicator" if not (kind == "domain" and host in _REFERENCE_HOSTS) else "reference"
    if _known_host(host):
        return "reference"
    heading = _IOC_HEADING.search(text or "")
    return "indicator" if heading and (text.find(observed or value, heading.end()) >= 0) else "reference"


def tag_indicators(found, article: Dict[str, Any], source_domain: str = "") -> List[tuple]:
    """Adds the role to extracted (type, value, observed) rows."""
    own = {host_of(article.get("url", "")), (source_domain or "").lower().removeprefix("www.")} - {""}
    text = article.get("content_text") or ""
    return [(kind, value, observed, indicator_role(kind, value, observed, text, own)) for kind, value, observed in found]
