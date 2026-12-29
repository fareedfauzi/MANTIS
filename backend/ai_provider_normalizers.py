import ipaddress
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

from ai_pivot_policy import (
    CA_AND_CERT_DOMAINS,
    CERT_SUPPORT_HOST_TERMS,
    CERT_SUPPORT_PATH_RE,
    PLACEHOLDER_RE,
    PUBLIC_RESOLVERS,
    REPORTING_AND_SANDBOX_DOMAINS,
    SHARED_PLATFORM_DOMAINS,
)
from intel_query import is_domain, is_hash, is_ip, is_url, normalize_domain, normalize_ip, normalize_url


from ioc_utils import DOMAIN_RE, HASH_RE, IP_RE, URL_RE
from vt_stats import completed_engines
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)

ACTOR_KEYS = {"actor", "actors", "adversary", "adversaries", "threat_actor", "threat_actors", "apt", "group", "groups"}
MALWARE_KEYS = {"malware", "malware_family", "malware_families", "family", "families", "signature", "suggested_threat_label"}
REPORT_KEYS = {"pulse", "pulses", "report", "reports", "article", "articles", "title", "name"}


# Commercial intelligence whose license does not clearly allow processing by an AI service. The user can still read it in MANTIS.
# FOFA, ZoomEye, Netlas and LeakIX: their terms do not mention AI services. FOFA forbids to show its content elsewhere, and LeakIX data is confidential.
# ORKL collects reports of other publishers and states no terms for them. OpenPhish allows personal use only.
# Censys, DNSDumpster, Driftnet, Etugen, URLScan.io and both web archives: nothing in their terms allows it. abuse.ch forbids to improve AI products with URLhaus data without consent.
_WITHHELD_RE = re.compile(r"(tip|leak_?lookup|vulncheck|crowdstrike_(falcon_)?intel(ligence)?|recorded_future_intel|gti(_.*)?|securitytrails|snusbase|leakradar|hackcheck|grayhat_?warfare|gitguardian|intruder|opendir_hunt|fofa|zoomeye|netlas|leakix(_subdomains)?|silent_?push|validin(_pdns)?|censys|dnsdumpster|driftnet|etugen|phishstats|(dyn_)?openphish(_.*)?|orkl(_cti)?(_library)?|threatcluster(_.*)?|misp(_(intelligence|instance|lookup))?|threat_?actor_?usernames|crt_?sh(_.*)?|ripe(stat)?(_.*)?|ransom_?look(_io)?|rwlive|ransomware_?live(_pro)?|ransom_yara_explorer|ransomware_monitor_yara|twitter(_x)?|twitterapi(_io)?|tweet_?feed|urlscan(_io)?|urlhaus|archive|internet_archive|wayback(_machine)?|common_?crawl|kaspersky|(ktip|kaspersky_(tip|dangerous|malicious|phishing|botnet))(_.*)?)")
_WITHHELD_RESULTS = {"tip", "crowdstrike_intel", "recorded_future_intel", "gti", "gti_assessment", "securitytrails", "fofa", "zoomeye", "netlas", "leakix", "leakix_subdomains", "silentpush", "validin", "censys", "dnsdumpster", "driftnet", "etugen", "phishstats", "openphish", "orkl", "threatcluster", "misp", "threatactorusernames", "urlscan", "urlhaus", "commoncrawl", "crtsh", "ripe", "ransomlook", "rwlive", "ransom_yara_explorer", "twitter", "tweetfeed"}
# Lookups with a NetAPI account are not under CC BY 4.0 like its public lists (https://netapi.com/tos/, 4.2 and 4.3). They are in lookups that were saved before.
_NETAPI_ACCOUNT = ("enrichment", "reverse_ip")  # names of these providers in a lookup result
_SOURCE_FIELDS = ("source", "provider", "evidence_source", "source_id", "source_label", "feed")
# Sources whose terms for AI services nobody has verified yet, or that need the consent of the publisher. They stay out of AI requests
# until an administrator names them in MANTIS_AI_TERMS_CONFIRMED, for example "virustotal,shodan". The sources above cannot be confirmed there.
AI_UNCONFIRMED = {
    "virustotal": r"vt|virus_?total", "alienvault": r"otx|alien_?vault(_otx)?", "abuseipdb": r"abuse_?ipdb", "greynoise": r"grey_?noise", "shodan": r"shodan",
    "pulsedive": r"pulsedive", "threatbook": r"threatbook(_community)?", "hybrid-analysis": r"hybrid_analysis", "triage": r"triage(_sandbox)?|tria_ge", "malshare": r"mal_?share",
    "github": r"github(_(code|repos|repositories|threat_intel_repos))?", "sans": r"sans(_isc)?|dshield(_.*)?", "malware_news": r"malware_news(_.*)?",
    "threatfox": r"threat_?fox(_.*)?|feodo(_tracker)?|sslbl", "malwarebazaar": r"malware_?bazaar(_.*)?", "yaraify": r"yaraify(_.*)?",
    "x_monitor": r"x_monitor(ing)?", "cti_articles": r"cti_(articles?|mentions|article_mentions)", "rss_intel": r"rss_intel|local_rss(_mentions)?", "yara_forge": r"yara_forge|local_yara(_rules)?"}
_AI_UNCONFIRMED_RE = {source: re.compile(names) for source, names in AI_UNCONFIRMED.items()}
AI_WITHHELD_NOTE = "Not sent to the AI service: the license of this provider does not clearly allow it."


def _named_in(variable: str) -> set:
    return {name.strip().lower().replace("hybrid_analysis", "hybrid-analysis") for name in os.environ.get(variable, "").split(",") if name.strip()}


def ai_confirmed(source: str) -> bool:
    """True when the administrator confirmed that AI services may process this source of AI_UNCONFIRMED."""
    return source in _named_in("MANTIS_AI_TERMS_CONFIRMED")


# ---- Files that leave MANTIS, and cases that several people read ----
# This permission is separate from the one for AI services. Only sources whose license allows passing the data on are open.
# NetAPI lists and RansomLook: CC BY 4.0. TweetFeed: CC0. AOF Intelligence: MIT. MISP Galaxy: CC0 or BSD.
EXPORT_OPEN = frozenset({"netapi", "ransomlook", "tweetfeed", "offensive_ai_intel", "misp_galaxy"})
# Sources that an administrator can name in MANTIS_EXPORT_TERMS_CONFIRMED. All other sources stay closed, also unknown ones.
EXPORT_CONFIRMABLE = frozenset({*AI_UNCONFIRMED, "reputation_feeds", "threat_actor_knowledge", "malware_tools_knowledge", "vulnerability_intel"})


# Reputation feeds by ID that name such a license: StevenBlack (MIT), NetAPI (CC BY 4.0), IPsum (Unlicense), TweetFeed (CC0), mthcht (MIT), Carbon Black (MIT), AOF (MIT).
_OPEN_FEED_RE = re.compile(r"(?i)stevenblack|netapi_(ip|domains)_active|offensive_ai_intel|dyn_(ipsum|tweetfeed\.live|mthcht|carbonblack)_[a-z0-9]+")


def feed_may_export(feed_id: Any) -> bool:
    """Whether records of this reputation feed may leave MANTIS. A feed without a named license stays closed."""
    return bool(_OPEN_FEED_RE.fullmatch(str(feed_id or ""))) or may_export("reputation_feeds") and not re.match(r"(?i)kaspersky|(dyn_)?(openphish|threatcluster)", str(feed_id or ""))


def may_export(source: Any) -> bool:
    """Whether records of this source, by ID or by label, may leave MANTIS. A permission for AI services does not count here."""
    name = re.sub(r"[^a-z0-9]+", "_", str(source or "").lower()).strip("_")
    if name in EXPORT_OPEN:
        return True
    if not name or _WITHHELD_RE.fullmatch(name):
        return False
    known = next((key for key, names in _AI_UNCONFIRMED_RE.items() if names.fullmatch(name)), name)
    return known in EXPORT_CONFIRMABLE and known in _named_in("MANTIS_EXPORT_TERMS_CONFIRMED")


# Sources that an administrator can name in MANTIS_STORAGE_TERMS_CONFIRMED, because the own contract allows saving their records.
STORE_CONFIRMABLE = EXPORT_CONFIRMABLE | {"fofa", "zoomeye", "netlas", "censys", "silentpush", "driftnet", "validin", "etugen", "urlscan", "crtsh", "ripe", "ransomware_live"}


def may_store(source: Any, workstation: bool) -> bool:
    """Whether MANTIS may save records of this source in an investigation. Independent of the permissions for exports and for AI services.

    Open licenses: always. On a workstation, also sources without a known restriction, because the results stay on the computer of the analyst who asked.
    Restricted sources (_WITHHELD_RE), and every other source on a Team Server, need a confirmation. Unknown sources and Kaspersky TIP stay closed."""
    name = re.sub(r"[^a-z0-9]+", "_", str(source or "").lower()).strip("_")
    if name in EXPORT_OPEN:
        return True
    known = next((key for key, names in _AI_UNCONFIRMED_RE.items() if names.fullmatch(name)), name)
    if known not in STORE_CONFIRMABLE:
        return False
    return known in _named_in("MANTIS_STORAGE_TERMS_CONFIRMED") or workstation and not _WITHHELD_RE.fullmatch(name)


def article_text_allowed(article: Any) -> bool:
    """Whether AI services may read the text of an article: all texts are confirmed, or its address is on a site in MANTIS_AI_ARTICLE_DOMAINS."""
    if ai_confirmed("cti_articles"):
        return True
    try:
        host = (urlsplit(str((article or {}).get("url") or "")).hostname or "").lower() if isinstance(article, dict) else ""
    except ValueError:
        return False
    return bool(host) and any("." in site and (host == site or host.endswith("." + site)) for site in _named_in("MANTIS_AI_ARTICLE_DOMAINS"))


def is_withheld(source: Any) -> bool:
    """Every provider named in _WITHHELD_RE, and those of AI_UNCONFIRMED that nobody confirmed. An antivirus verdict named Kaspersky inside another provider's answer has no source field."""
    if not isinstance(source, str):
        return False
    name = re.sub(r"[^a-z0-9]+", "_", source.lower()).strip("_")
    return bool(_WITHHELD_RE.fullmatch(name)) or any(names.fullmatch(name) and not ai_confirmed(key) for key, names in _AI_UNCONFIRMED_RE.items())


def article_for_ai(value: Any) -> Any:
    """Articles without their text. Title, publisher, date, link and extracted indicators stay. The text needs a confirmed license."""
    if article_text_allowed(value):
        return value
    if isinstance(value, list):
        return [article_for_ai(v) for v in value]
    if isinstance(value, dict):
        return {k: article_for_ai(v) for k, v in value.items() if k not in ("excerpt", "content_text", "content_html", "article_text", "text", "description")}
    return value


def yara_for_ai(value: Any) -> Any:
    """Rules without their text and strings. Rules that analysts wrote in MANTIS (repository "custom") are complete, unless the metadata limits the sharing."""
    if isinstance(value, list):
        return [yara_for_ai(v) for v in value]
    if isinstance(value, dict):
        rights = value.get("rights")
        own = not (isinstance(rights, dict) and rights.get("restricted")) and (ai_confirmed("yara_forge") or str(value.get("repository") or value.get("repo") or value.get("repo_id") or "") == "custom")
        return dict(value) if own else {k: yara_for_ai(v) for k, v in value.items() if k not in ("source", "content", "strings", "condition", "matched_value")}
    return value


def without_restricted(value: Any, depth: int = 0) -> Any:
    """A copy without records whose source is withheld, at any depth. The original stays unchanged."""
    if depth > 60:
        return None
    if isinstance(value, list):
        return [without_restricted(v, depth + 1) for v in value if not (isinstance(v, dict) and _restricted_record(v))]
    if isinstance(value, dict):
        if value.get("_restrictions"):  # a tagged record of enterprise_providers
            return {"withheld": AI_WITHHELD_NOTE}
        if value.get("provider") == "netapi":
            value = {k: v for k, v in value.items() if k not in _NETAPI_ACCOUNT}
        out = {k: {"withheld": AI_WITHHELD_NOTE} if isinstance(v, dict) and v and (_withheld_result(k) or _restricted_record(v)) or isinstance(v, list) and v and (_withheld_result(k) or k == "archive" and isinstance(v[0], list)) else without_restricted(v, depth + 1) for k, v in value.items()}
        if isinstance(out.get("findings"), dict):  # keyed by provider
            out["findings"] = {k: {"withheld": AI_WITHHELD_NOTE} if is_withheld(k) else v for k, v in out["findings"].items()}
        return out
    return value


def has_restrictions(value: Any, depth: int = 0) -> bool:
    """Whether a tagged commercial record is anywhere in this value."""
    if depth > 60:
        return True
    if isinstance(value, dict):
        return bool(value.get("_restrictions")) or any(has_restrictions(v, depth + 1) for v in value.values())
    return isinstance(value, list) and any(has_restrictions(v, depth + 1) for v in value)


def _withheld_result(key: str) -> bool:
    """Whether this key of a lookup result holds the answer of a withheld provider."""
    return key in _WITHHELD_RESULTS or key in {"vt", "otx", "abuseipdb_block", "cti_mentions", "github_repos", *AI_UNCONFIRMED} and is_withheld(key)


def _restricted_record(row: Dict[str, Any]) -> bool:
    """A record that several providers contributed to is withheld when one of them is, because its fields do not say who stated them."""
    def named(entry: Any) -> bool:
        return is_withheld(entry) or isinstance(entry, dict) and any(is_withheld(entry.get(f)) for f in (*_SOURCE_FIELDS, "name", "id"))
    return bool(row.get("_restrictions")) or any(is_withheld(row.get(f)) for f in _SOURCE_FIELDS) or any(named(entry) for f in ("sources", "providers", "evidence") if isinstance(row.get(f), list) for entry in row[f])


# Pages with data of an own organization, credentials or private messages. The browser leaves their text out (data-ai-withheld).
# This is the second lock, for an old page in a browser and for direct requests.
AI_CLOSED_PAGES = re.compile(r"(?i)aem|credential-stealer|breach-watcher|opendir|tg-[a-z-]+")
_CLOSED_PAGE_KEYS = ("page", "query", "findings", "providers", "artifacts", "context_meta")  # the last IOC search and its results, which have rules of their own


def withhold_restricted(context: Any) -> Any:
    """The page context without records of the withheld providers, and without the content of closed pages."""
    if isinstance(context, dict) and AI_CLOSED_PAGES.fullmatch(str(context.get("page") or "").strip()):
        meta = context.get("context_meta") if isinstance(context.get("context_meta"), dict) else {}
        context = {**{k: context[k] for k in _CLOSED_PAGE_KEYS if k in context}, "context_meta": {**meta, "page_withheld": True}}
    return without_restricted(context)


def normalize_case_findings(context: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    root = _root(context)
    out = {"observations": [], "claims": [], "relationships": []}
    findings = context.get("findings") if isinstance(context, dict) else {}
    if isinstance(findings, dict):
        for source, value in findings.items():
            normalized = normalize_provider(str(source), value, root=root)
            _merge(out, normalized)
    for source, value in _provider_like_top_level(context):
        normalized = normalize_provider(source, value, root=root)
        _merge(out, normalized)
    return _dedupe(out)


def normalize_provider(source: str, data: Any, root: Optional[Dict[str, str]] = None) -> Dict[str, List[Dict[str, Any]]]:
    source = str(source or "source").strip() or "source"
    root = root or {}
    out = {"observations": [], "claims": [], "relationships": []}
    lowered = source.lower()
    # The strings and metadata of a rule say what it looks for, not what was observed.
    if is_withheld(source) or lowered in {"yara_forge", "local_yara", "local yara rules"}:
        return out
    data = without_restricted(data)
    if lowered in {"github", "github_repos"} and isinstance(data, dict) and isinstance(data.get("items"), list):
        # Git object IDs and links to GitHub itself are not observed hashes, URLs or domains.
        own = {"sha", "short_sha", "api_url", "url", "repository_url", "path", "name", "title"}
        data = {**data, "items": [{k: v for k, v in item.items() if k not in own} if isinstance(item, dict) else item for item in data["items"]],
                # A file name such as notes.md would read as a domain.
                "relationships": [{**r, "source": next((i.get("repository") or "" for i in data["items"] if isinstance(i, dict) and i.get("path") == r.get("source")), r.get("source"))} for r in data.get("relationships") or [] if isinstance(r, dict) and r.get("relation") != "contains"]}
    if lowered == "triage":
        data = public_sandbox_data(data)
    if lowered == "yaraify" and isinstance(data, dict):
        _normalize_yaraify(source, data, out)
        # Metadata of local rules is not something the provider observed.
        data = {k: v for k, v in data.items() if k != "local_rules"}
    _extract_artifacts(data, source, out)
    if lowered in {"alienvault", "alienvault_otx", "otx"}:
        _normalize_otx(source, data, root, out)
    elif lowered in {"threatfox"}:
        _normalize_threatfox(source, data, root, out)
    elif lowered in {"malwarebazaar"}:
        _normalize_malwarebazaar(source, data, root, out)
    elif lowered in {"virustotal", "vt"}:
        _normalize_virustotal(source, data, root, out)
    elif lowered in {"triage", "triage_sandbox"}:
        _normalize_sandbox(source, data, root, out)
    elif lowered in {"hybrid-analysis", "hybrid_analysis"}:
        _normalize_sandbox(source, data, root, out)
    elif lowered in {"abuseipdb"}:
        _normalize_abuseipdb(source, data, root, out)
    elif lowered in {"greynoise"}:
        _normalize_greynoise(source, data, root, out)
    elif lowered in {"netapi"}:
        _normalize_netapi(source, data, root, out)
    elif lowered in {"offensive_ai_intel", "offensive ai intelligence", "aof intelligence"}:
        _normalize_offensive_ai_intel(source, data, root, out)
    elif lowered in {"shodan"}:
        _normalize_infra(source, data, root, out)
    elif lowered in {"pulsedive"}:
        _normalize_pulsedive(source, data, root, out)
    elif lowered in {"malware_news", "cti_articles", "cti_mentions", "rss_intel", "cb"}:
        _normalize_reporting(source, data, root, out)
    elif lowered in {"binary_lab", "omni_idb", "omniidb"}:
        _normalize_binary_lab(source, data, root, out)
    _normalize_generic_claims(source, data, root, out)
    _normalize_embedded_relationships(source, data, root, out)
    return _dedupe(out)


def _normalize_offensive_ai_intel(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Preserve local framework, source, research, actor and timestamp evidence."""
    if not isinstance(data, dict):
        return
    for record in (data.get("matches") or [])[:200]:
        if not isinstance(record, dict):
            continue
        value = str(record.get("indicator") or root.get("value") or "")
        kind = str(record.get("indicator_type") or root.get("type") or "indicator")
        aggregated = record.get("aggregated") if isinstance(record.get("aggregated"), dict) else {}
        for framework in aggregated.get("frameworks") or []:
            _add_relation(out, {"type": kind, "value": value}, "associated_ai_framework",
                          {"type": "framework", "value": str(framework)}, source, record)
        if aggregated.get("asn"):
            _add_relation(out, {"type": kind, "value": value}, "published_asn",
                          {"type": "asn", "value": str(aggregated["asn"])}, source, aggregated)
        for upstream in aggregated.get("sources") or []:
            name = (upstream.get("name") or upstream.get("id")) if isinstance(upstream, dict) else str(upstream)
            if name:
                _add_observation(out, "upstream_source", str(name), source,
                    f"Offensive AI Intelligence records {name} as an upstream source for {value}; duplicate upstream records are not independent corroboration.",
                    "published_context", upstream)
        for incident in record.get("curated_incidents") or []:
            campaign = str(incident.get("campaign") or "")
            if campaign:
                _add_relation(out, {"type": kind, "value": value}, "research_linked_campaign",
                              {"type": "campaign", "value": campaign}, source, incident)
            research = incident.get("research") if isinstance(incident.get("research"), dict) else {}
            for actor in research.get("threat_actors") or []:
                if isinstance(actor, dict) and actor.get("name"):
                    _add_relation(out, {"type": kind, "value": value}, "documented_threat_actor_context",
                                  {"type": "actor", "value": str(actor["name"])}, source, incident)
            reference = incident.get("reference") or research.get("url")
            if reference:
                _add_observation(out, "research_reference", str(reference), source,
                    f"Curated research reference for {value}: {reference}", "curated_incident",
                    {"url": reference, "published_at": research.get("published_at"), "title": research.get("title")})


def _normalize_netapi(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    """Normalize NetAPI honeypot/reputation/passive-hosting evidence with strict provenance.

    Explicitly distinguishes honeypot sightings and passive co-hosting from confirmed
    compromise, active C2, or threat-actor attribution.
    """
    if not isinstance(data, dict):
        return
    status = str(data.get("status") or "")
    val = str(data.get("value") or root.get("value") or "")
    itype = str(data.get("indicator_type") or root.get("type") or "")
    if data.get("listed_now") or data.get("listed_ever"):
        state_lbl = "active (48h)" if data.get("listed_now") else "historical (30d)"
        detail = data.get("primary_attack_type") or data.get("classification_label") or data.get("block_reason") or status
        _add_observation(
            out,
            "honeypot_reputation" if itype == "ip" else "domain_reputation",
            f"{state_lbl}: {detail}",
            source,
            f"NetAPI ({state_lbl}) observed {val}: {detail}. First seen: {data.get('first_seen') or 'unknown'}, last seen: {data.get('last_seen') or 'unknown'}. (Honeypot/feed observation, not confirmed compromise or C2 attribution.)",
            "provider_telemetry",
            {
                "status": status,
                "first_seen": data.get("first_seen") or "",
                "last_seen": data.get("last_seen") or "",
                "sensors": data.get("sensors") or 0,
                "threat_type": data.get("threat_type") or "",
                "attribution": data.get("attribution") or "NetAPI Nightwatch (CC BY 4.0)",
            },
        )
    for cve in (data.get("cves") or [])[:12]:
        _add_observation(
            out,
            "cve_exploitation_attempt",
            str(cve),
            source,
            f"NetAPI Nightwatch honeypot observed exploitation attempt associated with {cve} from {val} (attempt telemetry, not confirmed compromise).",
            "provider_telemetry",
            {"cve": cve, "last_seen": data.get("last_seen") or ""},
        )
    for fam in (data.get("malware_families") or [])[:8]:
        _add_observation(
            out,
            "malware_family_label",
            str(fam),
            source,
            f"NetAPI labeled attack activity from {val} under family '{fam}'.",
            "provider_telemetry",
            {"family": fam},
        )
    enr = data.get("enrichment") if isinstance(data.get("enrichment"), dict) else {}
    if enr.get("available") and enr.get("hosting_ip"):
        _add_observation(
            out,
            "hosting_ip",
            str(enr["hosting_ip"]),
            source,
            f"NetAPI passive domain metadata resolved {val} to hosting IP {enr['hosting_ip']} (ASN {enr.get('asn') or 'unknown'}, co-hosted domains: {enr.get('co_hosted_domain_count')}).",
            "passive_hosting",
            {"hosting_ip": enr["hosting_ip"], "asn": enr.get("asn"), "co_hosted_domain_count": enr.get("co_hosted_domain_count")},
        )
    rip = data.get("reverse_ip") if isinstance(data.get("reverse_ip"), dict) else {}
    if rip.get("available") and rip.get("total"):
        _add_observation(
            out,
            "co_hosted_domains",
            str(rip["total"]),
            source,
            f"NetAPI reverse IP reports {rip['total']} domain(s) co-hosted on {val} (passive hosting context only, not attribution).",
            "passive_hosting",
            {"total": rip["total"], "sample": (rip.get("domains") or [])[:10]},
        )


def _normalize_virustotal(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    attrs = _first_dict(data, ["attributes"]) or (data if isinstance(data, dict) else {})
    stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else attrs.get("stats") if isinstance(attrs.get("stats"), dict) else {}
    if stats:
        malicious = _int(stats.get("malicious")) + _int(stats.get("suspicious"))
        total = completed_engines(stats)
        if total:
            _add_observation(out, "detection_summary", f"{malicious}/{total}", source, f"VirusTotal reports {malicious}/{total} engines as malicious or suspicious.", "provider_summary", stats)
    classification = _first_dict(attrs, ["popular_threat_classification"])
    if classification:
        label = _clean(classification.get("suggested_threat_label"))
        if label:
            _add_claim(out, "malware", label, source, f"VirusTotal popular threat classification suggests {label}.", "external_provider", classification)
        for item in _as_list(classification.get("popular_threat_name")):
            value = _clean(item.get("value") if isinstance(item, dict) else item)
            if value:
                _add_claim(out, "malware", value, source, f"VirusTotal names malware/tool context {value}.", "external_provider", item)
    
    for h_type in ("md5", "sha1", "sha256", "vhash", "tlsh"):
        h_val = _clean(attrs.get(h_type))
        if h_val:
            _add_observation(out, "hash", h_val, source, f"VirusTotal reports {h_type.upper()} {h_val}.", "provider_metadata", h_val)
    
    pe_info = attrs.get("pe_info")
    if isinstance(pe_info, dict):
        imphash = _clean(pe_info.get("imphash"))
        if imphash:
            _add_observation(out, "hash", imphash, source, f"VirusTotal reports imphash {imphash}.", "provider_metadata", imphash)
        rich_hash = _clean(pe_info.get("rich_pe_header_hash"))
        if rich_hash:
            _add_observation(out, "hash", rich_hash, source, f"VirusTotal reports Rich PE header hash {rich_hash}.", "provider_metadata", rich_hash)

    cert = attrs.get("last_https_certificate")
    if isinstance(cert, dict):
        thumbprint = _clean(cert.get("thumbprint") or (cert.get("cert_signature") or {}).get("thumbprint"))
        if thumbprint:
            _add_observation(out, "certificate_fingerprint", thumbprint, source, f"VirusTotal observed certificate {thumbprint}.", "provider_metadata", cert)
    
    rels = data.get("relationships")
    if isinstance(rels, dict):
        for rel_type, rel_data in rels.items():
            if not isinstance(rel_data, dict):
                continue
            r_data = rel_data.get("data")
            if not isinstance(r_data, list):
                if isinstance(r_data, dict):
                    r_data = [r_data]
                else:
                    continue
            for item in r_data[:50]:
                if not isinstance(item, dict):
                    continue
                t_type = _clean(item.get("type"))
                t_id = _clean(item.get("id"))
                if t_type and t_id:
                    _add_relation(out, root, rel_type, {"type": t_type, "value": t_id}, source, item)
                    if t_type in ("domain", "ip", "url", "file"):
                        obs_type = "hash" if t_type == "file" else t_type
                        _add_observation(out, obs_type, t_id, source, f"VirusTotal relationship {rel_type} -> {t_id}.", "sandbox_behavior", item)

def _normalize_otx(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    normalized = _first_dict(data, ["normalized"]) or {}
    pulses = normalized.get("pulses") if isinstance(normalized, dict) else None
    if not isinstance(pulses, list):
        pulses = _find_lists_by_key(data, {"pulses", "pulse_info"})[:1]
        pulses = pulses[0] if pulses and isinstance(pulses[0], list) else []
    for pulse in pulses[:25]:
        if not isinstance(pulse, dict):
            continue
        title = _clean(pulse.get("name") or pulse.get("title"))
        if title:
            _add_claim(out, "report", title, source, f"AlienVault OTX pulse/report references {title}.", "provider_report", pulse)
            _add_relation(out, root, "reported_by", {"type": "report", "value": title}, source, pulse)
        actor = _clean(pulse.get("adversary") or pulse.get("actor"))
        if actor:
            _add_claim(out, "actor", actor, source, f"AlienVault OTX pulse names actor/cluster {actor}.", "external_provider", pulse)
            _add_relation(out, root, "reported_by", {"type": "actor", "value": actor}, source, pulse)
        for fam in _as_list(pulse.get("malware_families") or pulse.get("malware")):
            value = _clean(fam)
            if value:
                _add_claim(out, "malware", value, source, f"AlienVault OTX pulse names malware/tool family {value}.", "external_provider", pulse)
                _add_relation(out, root, "associated_malware_claim", {"type": "malware", "value": value}, source, pulse)
        for ref in _as_list(pulse.get("references")):
            ref_val = _clean(ref)
            if ref_val:
                _add_observation(out, "url", ref_val, source, f"AlienVault OTX pulse references URL {ref_val}.", "provider_report", pulse)
        for ind in _as_list(pulse.get("indicators")):
            if not isinstance(ind, dict):
                continue
            i_val = _clean(ind.get("indicator"))
            i_type = _clean(ind.get("type")).lower()
            if i_val:
                obs_type = "ip" if "ip" in i_type else "domain" if "domain" in i_type else "hash" if "hash" in i_type or "md5" in i_type else "url" if "url" in i_type else i_type
                _add_observation(out, obs_type, i_val, source, f"AlienVault OTX pulse contains {i_type} {i_val}.", "provider_report", ind)
                _add_relation(out, root, "pulse_indicator", {"type": obs_type, "value": i_val}, source, ind)


def _normalize_threatfox(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    # Text matches are other indicators, so their malware is no claim about this one.
    broader = {str(x) for x in (data.get("broader_ids") or [])} if isinstance(data, dict) else set()
    for row in [r for r in _rows(data) if str(r.get("id")) not in broader][:50]:
        malware = _clean(row.get("malware") or row.get("malware_printable") or row.get("malware_alias"))
        if malware:
            _add_claim(out, "malware", malware, source, f"ThreatFox associates the IOC with malware/tool {malware}.", "curated_ioc", row)
            _add_relation(out, root, "associated_malware_claim", {"type": "malware", "value": malware}, source, row)
        threat_type = _clean(row.get("threat_type"))
        if threat_type:
            _add_observation(out, "threat_type", threat_type, source, f"ThreatFox classifies the IOC as {threat_type}.", "provider_summary", row)
        ioc_value = _clean(row.get("ioc_value") or row.get("ioc"))
        ioc_type = _clean(row.get("ioc_type"))
        if ioc_value:
            obs_type = "ip" if "ip" in ioc_type else "domain" if "domain" in ioc_type else "hash" if "hash" in ioc_type else "url" if "url" in ioc_type else "ioc"
            _add_observation(out, obs_type, ioc_value, source, f"ThreatFox reported IOC {ioc_value}.", "curated_ioc", row)
            _add_relation(out, root, "threatfox_ioc", {"type": obs_type, "value": ioc_value}, source, row)
        for tag in _as_list(row.get("tags"))[:20]:
            value = _clean(tag)
            if value:
                _add_observation(out, "tag", value, source, f"ThreatFox tag: {value}.", "provider_tag", row)


def _normalize_malwarebazaar(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:50]:
        signature = _clean(row.get("signature"))
        if signature:
            _add_claim(out, "malware", signature, source, f"MalwareBazaar sample signature is {signature}.", "sample_repository", row)
            _add_relation(out, root, "sample_signature", {"type": "malware", "value": signature}, source, row)
        for tag in _as_list(row.get("tags"))[:20]:
            value = _clean(tag)
            if value:
                _add_observation(out, "tag", value, source, f"MalwareBazaar tag: {value}.", "provider_tag", row)
        for h_type in ("sha256_hash", "md5_hash", "sha1_hash", "sha3_384_hash", "imphash", "tlsh"):
            h_val = _clean(row.get(h_type))
            if h_val:
                h_name = h_type.replace("_hash", "")
                _add_observation(out, "hash", h_val, source, f"MalwareBazaar sample {h_name} is {h_val}.", "sample_repository", h_val)
        delivery = _clean(row.get("delivery_method"))
        if delivery:
            _add_observation(out, "delivery_method", delivery, source, f"MalwareBazaar delivery method: {delivery}.", "sample_repository", delivery)
        filename = _clean(row.get("file_name"))
        if filename:
            _add_observation(out, "filename", filename, source, f"MalwareBazaar filename: {filename}.", "sample_repository", filename)


def local_rule_references(data: Any) -> List[Dict[str, Any]]:
    local = data.get("local_rules") if isinstance(data, dict) else None
    rows = local.get("references") if isinstance(local, dict) else None
    return [r for r in rows if isinstance(r, dict) and r.get("rule")] if isinstance(rows, list) else []


def _normalize_yaraify(source: str, data: Dict[str, Any], out: Dict[str, List[Dict[str, Any]]]) -> None:
    from intel_query import yaraify_summary
    for rule in yaraify_summary(data)["rules"][:40]:
        place = "the file" if rule["where"] == "file" else "a file unpacked from it"
        _add_observation(out, "yara_rule", rule["name"], source, f"YARAify reports that YARA rule {rule['name']} matched {place}.", "provider_detection", rule)
    for rule in local_rule_references(data)[:20]:
        text = f"Local YARA rule {rule['rule']} names this hash in its metadata field {rule.get('field')}. This is a reference by the rule author, not a detection, and no local scan was run."
        _add_observation(out, "yara_rule_reference", rule["rule"], "Local YARA rules", text, "metadata_reference",
                         {k: rule.get(k) for k in ("repository", "rule", "field", "hash", "family")})


def public_sandbox_data(data: Any) -> Any:
    """A sandbox answer without private analyses and ransom notes, which can name a victim. Those stay out of AI requests."""
    if isinstance(data, dict) and isinstance(data.get("normalized"), list):
        data = {**data, "normalized": [{k: v for k, v in n.items() if k != "ransom_notes"} if isinstance(n, dict) else n for n in data["normalized"]]}
    rows = data.get("data") if isinstance(data, dict) else None
    hidden = {str(r.get("id") or "") for r in rows if isinstance(r, dict) and r.get("private") is True} if isinstance(rows, list) else set()
    if not hidden:
        return data
    reports = data.get("normalized") if isinstance(data.get("normalized"), list) else []
    return {**data, "data": [r for r in rows if not (isinstance(r, dict) and str(r.get("id") or "") in hidden)],
            "normalized": [n for n in reports if isinstance(n, dict) and str((n.get("sample") or {}).get("id") or "") not in hidden]}


def _sandbox_analyses(source: str, data: Any) -> List[Dict[str, Any]]:
    """Analyses of Triage or Hybrid Analysis in one form. A missing score stays None."""
    if not isinstance(data, dict):
        return []
    norm, found = data.get("normalized"), []
    if source.lower() == "triage":
        for n in norm if isinstance(norm, list) else []:
            if isinstance(n, dict):
                sample, malware = n.get("sample") or {}, n.get("malware") or {}
                found.append({"id": sample.get("id"), "score": sample.get("score"), "scale": 10, "verdict": "", "families": malware.get("families") or [], "file": (n.get("hashes") or {}).get("sha256"),
                              "signals": [x.get("name") or x.get("label") for x in n.get("signatures") or [] if isinstance(x, dict)] + list(n.get("ttps") or []) + list(malware.get("tags") or [])})
    elif isinstance(norm, dict):
        overall = norm.get("assessment") or {}
        if overall.get("verdict") or overall.get("threat_score") is not None:
            found.append({"id": "", "score": overall.get("threat_score"), "scale": 100, "verdict": overall.get("verdict"), "families": overall.get("families") or [overall.get("vx_family")], "file": (norm.get("sample") or {}).get("sha256"), "signals": overall.get("tags") or []})
        for r in norm.get("reports") or []:
            if isinstance(r, dict):
                found.append({"id": r.get("id"), "score": r.get("threat_score"), "scale": 100, "verdict": r.get("verdict"), "families": [r.get("vx_family")], "file": r.get("sha256"), "signals": [], "environment": r.get("environment")})
    return found


def _normalize_sandbox(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for run in _sandbox_analyses(source, data)[:60]:
        name = f"{source} analysis {run['id']}" if run["id"] else f"{source} file overview"
        for family in filter(None, map(_clean, run["families"])):
            _add_claim(out, "malware", family, source, f"{name} names malware/tool family {family}.", "sandbox_behavior", run)
            _add_relation(out, root, "sandbox_family", {"type": "malware", "value": family}, source, run)
        rating = ", ".join(filter(None, [f"verdict {run['verdict']}" if run["verdict"] else "", f"score {run['score']}/{run['scale']}" if run["score"] is not None else ""]))
        if rating:
            where = f" in {run['environment']}" if run.get("environment") else ""
            _add_observation(out, "sandbox_verdict", rating, source, f"{name}{where}: {rating}. This is the provider's own rating. A low score is no proof that the file is benign, and repeated runs of one file are not independent.", "sandbox_behavior", run)
        for label in filter(None, (_clean(x) for x in run["signals"][:40])):
            _add_observation(out, "behavior", label, source, f"{source} behavior signal: {label}.", "sandbox_behavior", {"analysis": run["id"], "signal": label})


def _normalize_abuseipdb(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    normalized = _first_dict(data, ["normalized"]) or (data if isinstance(data, dict) else {})
    # Report comments are free text by unknown users and can contain log data, so they are left out.
    facts = {k: v for k, v in normalized.items() if k not in {"recent_reports", "reports", "raw", "relationships"}}
    score = next((normalized[k] for k in ("score", "abuse_confidence_score", "abuseConfidenceScore") if normalized.get(k) is not None), None)
    days = normalized.get("max_age_days")
    if score is not None:
        score = _clean(score) or str(score)
        _add_observation(out, "reputation_score", score, source, f"AbuseIPDB abuse confidence score is {score}{f' for the last {days} days' if days else ''}.", "reputation", facts)
    total = _clean(normalized.get("total_reports") or normalized.get("totalReports"))
    if total:
        _add_observation(out, "report_count", total, source, f"AbuseIPDB users filed {total} unverified report(s).", "reputation", facts)


def _normalize_greynoise(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    row = data if isinstance(data, dict) else {}
    if row.get("lookup_status"):
        return
    classification = _clean(row.get("classification"))
    noise = row.get("noise")
    riot = row.get("riot")
    if classification:
        _add_observation(out, "noise_classification", classification, source, f"GreyNoise classifies the IP as {classification}.", "noise_context", row)
    if noise is not None:
        _add_observation(out, "internet_noise", str(bool(noise)).lower(), source, "GreyNoise saw the IP scan the internet." if noise else "GreyNoise did not see the IP scan the internet.", "noise_context", row)
    if riot is not None:
        _add_observation(out, "benign_service", str(bool(riot)).lower(), source, "The IP belongs to a known business service (GreyNoise)." if riot else "The IP is not in the GreyNoise business service data.", "noise_context", row)


def _normalize_infra(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:80]:
        org = _clean(row.get("org") or row.get("organization") or row.get("asn_name") or row.get("autonomous_system_organization"))
        asn = _clean(row.get("asn") or row.get("autonomous_system_number"))
        if org:
            _add_observation(out, "hosting_org", org, source, f"{source} reports hosting/org context {org}.", "infra_context", row)
        if asn:
            _add_observation(out, "asn", asn, source, f"{source} reports ASN {asn}.", "infra_context", row)
        for port in _as_list(row.get("ports") or row.get("open_ports"))[:30]:
            val = _clean(port)
            if val:
                _add_observation(out, "open_port", val, source, f"{source} reports open port {val}.", "infra_context", row)


def _normalize_pulsedive(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    row = data if isinstance(data, dict) else {}
    norm = row.get("normalized") if isinstance(row.get("normalized"), dict) else {}
    indicator = norm.get("indicator") if isinstance(norm.get("indicator"), dict) else {}
    risk = _clean(indicator.get("risk") or row.get("risk") or row.get("risk_recommended"))
    if risk:
        _add_observation(out, "reputation_score", risk, source, f"Pulsedive risk is {risk}.", "reputation", row)
    for item in _as_list(norm.get("threats"))[:20]:
        name = _clean(item.get("name")) if isinstance(item, dict) else ""
        if name:  # a dated link in Pulsedive, not a finding about the indicator itself
            _add_observation(out, "historical_threat_association", name, source, f"Pulsedive once linked the indicator to {name}.", "external_provider", item)
    threat = _clean(row.get("threat") or row.get("threats")) if not norm else ""
    if threat:
        _add_claim(out, "threat", threat, source, f"Pulsedive threat context includes {threat}.", "external_provider", row)


def _normalize_reporting(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    for row in _rows(data)[:80]:
        title = _clean(row.get("title") or row.get("name") or row.get("headline"))
        if title:
            _add_claim(out, "report", title, source, f"{source} references report/article {title}.", "reporting_context", row)
        for key in ("actors", "threat_actors", "actor", "group"):
            for actor in _scalar_values(row.get(key)):
                _add_claim(out, "actor", actor, source, f"{source} reporting mentions actor/cluster {actor}.", "reporting_context", row)
                _add_relation(out, root, "report_mentions_actor", {"type": "actor", "value": actor}, source, row)
        for key in ("malware", "families", "malware_families", "tools"):
            for malware in _scalar_values(row.get(key)):
                _add_claim(out, "malware", malware, source, f"{source} reporting mentions malware/tool {malware}.", "reporting_context", row)
                _add_relation(out, root, "report_mentions_malware", {"type": "malware", "value": malware}, source, row)


def _normalize_binary_lab(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]]) -> None:
    if not isinstance(data, dict):
        return
    sample = data.get("sample") or {}
    sample_name = _clean(sample.get("name") or sample.get("path"))
    if sample_name:
        _add_observation(out, "filename", sample_name, source, f"Analyzed binary sample: {sample_name}.", "static_analysis", sample)

    meta = data.get("metadata") or {}
    fmt = _clean(meta.get("executable_format") or sample.get("kind"))
    arch = _clean(meta.get("language_id") or meta.get("compiler_spec") or meta.get("architecture"))
    funcs = meta.get("total_functions")
    if fmt or arch:
        detail = f"Binary format: {fmt or 'Native'}" + (f", architecture: {arch}" if arch else "") + (f", {funcs} functions" if funcs else "")
        _add_observation(out, "file_metadata", detail, source, detail, "static_analysis", meta)

    for ind in (data.get("indicators") or [])[:50]:
        text = _clean(ind)
        if text:
            _add_observation(out, "behavior", text, source, f"Binary Lab triage indicator: {text}.", "static_analysis", ind)
            _add_relation(out, root, "exhibits_behavior", {"type": "behavior", "value": text}, source, ind)

    for net in (data.get("network_indicators") or [])[:40]:
        val = _clean(net)
        typ = "url" if val.startswith(("http://", "https://")) else ("ip" if re.match(r"^\d+\.\d+\.\d+\.\d+$", val) else "domain")
        _add_observation(out, typ, val, source, f"Binary Lab extracted string IOC: {val}.", "static_analysis", net)
        _add_relation(out, root, "communicates_with", {"type": typ, "value": val}, source, net)

    for imp in (data.get("imports") or [])[:30]:
        text = _clean(imp)
        if text:
            _add_observation(out, "imported_api", text, source, f"Imported API: {text}.", "static_analysis", imp)

    report_text = _clean(data.get("report_summary") or data.get("report"))
    if report_text:
        _add_claim(out, "malware_report", report_text[:300], source, f"Binary Lab analysis summary: {report_text[:300]}.", "static_analysis", report_text)

    attribution_text = _clean(data.get("threat_attribution"))
    if attribution_text:
        first_lines = [l.strip().lstrip(">").strip() for l in attribution_text.splitlines() if l.strip() and not l.startswith("#")]
        summary = " ".join(first_lines[:4])[:300]
        _add_claim(out, "threat_attribution", summary, source, f"Threat attribution finding: {summary}", "static_analysis", attribution_text[:2000])


def _normalize_generic_claims(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]], parent_key: str = "", budget: Optional[Dict[str, int]] = None) -> None:
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 1800:
        return
    budget["nodes"] += 1
    if isinstance(data, dict):
        for key, value in list(data.items())[:120]:
            key_l = str(key or "").lower()
            if key_l in ACTOR_KEYS:
                for item in _scalar_values(value):
                    _add_claim(out, "actor", item, source, f"{source} names actor/cluster {item}.", "external_provider", {key: value})
                    _add_relation(out, root, "reported_actor_claim", {"type": "actor", "value": item}, source, {key: value})
            elif key_l in MALWARE_KEYS:
                for item in _scalar_values(value):
                    _add_claim(out, "malware", item, source, f"{source} names malware/tool context {item}.", "external_provider", {key: value})
                    _add_relation(out, root, "reported_malware_claim", {"type": "malware", "value": item}, source, {key: value})
            elif key_l in REPORT_KEYS and isinstance(value, str):
                item = _clean(value)
                if item and len(item) > 5:
                    _add_claim(out, "report", item, source, f"{source} references report/pulse {item}.", "provider_report", {key: value})
            _normalize_generic_claims(source, value, root, out, key_l, budget)
    elif isinstance(data, list):
        for item in data[:120]:
            _normalize_generic_claims(source, item, root, out, parent_key, budget)


def _normalize_embedded_relationships(source: str, data: Any, root: Dict[str, str], out: Dict[str, List[Dict[str, Any]]], budget: Optional[Dict[str, int]] = None) -> None:
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 1200:
        return
    budget["nodes"] += 1
    if isinstance(data, dict):
        rels = data.get("relationships")
        if isinstance(rels, list):
            for rel in rels[:80]:
                if not isinstance(rel, dict):
                    continue
                src = {"type": _clean(rel.get("source_type")) or root.get("type") or "artifact", "value": _clean(rel.get("source")) or root.get("value") or ""}
                dst = {"type": _clean(rel.get("target_type")) or "entity", "value": _clean(rel.get("target"))}
                relation = _clean(rel.get("relation")) or "related_to"
                _add_relation(out, src, relation, dst, source, rel)
        for value in list(data.values())[:120]:
            _normalize_embedded_relationships(source, value, root, out, budget)
    elif isinstance(data, list):
        for item in data[:120]:
            _normalize_embedded_relationships(source, item, root, out, budget)


def _extract_artifacts(data: Any, source: str, out: Dict[str, List[Dict[str, Any]]], budget: Optional[Dict[str, int]] = None, field_context: str = "") -> None:
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 2000:
        return
    budget["nodes"] += 1
    if isinstance(data, dict):
        for key, value in list(data.items())[:140]:
            sub_field = f"{field_context}.{key}" if field_context else str(key)
            _extract_artifacts(value, source, out, budget, sub_field)
    elif isinstance(data, list):
        for item in data[:120]:
            _extract_artifacts(item, source, out, budget, field_context)
    elif isinstance(data, str):
        text = data[:8000]
        ctx_desc = f" (field: {field_context})" if field_context else ""
        for value in URL_RE.findall(text)[:60]:
            _add_observation(out, "url", normalize_url(value.rstrip("),.;")), source, f"URL observed in {source}{ctx_desc}.", "observed", value)
        for value in HASH_RE.findall(text)[:60]:
            _add_observation(out, "hash", value.lower(), source, f"Hash observed in {source}{ctx_desc}.", "observed", value)
        for value in CVE_RE.findall(text)[:40]:
            _add_observation(out, "cve", value.upper(), source, f"CVE observed in {source}{ctx_desc}.", "observed", value)
        for value in IP_RE.findall(text)[:60]:
            _add_observation(out, "ip", normalize_ip(value), source, f"IP observed in {source}{ctx_desc}.", "observed", value)
        for value in DOMAIN_RE.findall(text)[:80]:
            domain = normalize_domain(value)
            if is_domain(domain) and not domain.endswith((".local", ".example", ".test")):
                _add_observation(out, "domain", domain, source, f"Domain observed in {source}{ctx_desc}.", "observed", value)


def classify_noise(typ: str, value: str) -> Tuple[bool, str]:
    """
    Evaluates whether an IOC is likely benign, shared, or noise.
    Returns (pivot_value: bool, noise_reason: str).
    """
    text = str(value or "").strip().lower()
    if not text:
        return False, "empty_value"

    if typ == "ip":
        try:
            parsed = ipaddress.ip_address(text)
            if str(parsed) in PUBLIC_RESOLVERS:
                return False, "public_dns_resolver"
            if (
                parsed.is_private
                or parsed.is_loopback
                or parsed.is_link_local
                or parsed.is_multicast
                or parsed.is_reserved
                or parsed.is_unspecified
            ):
                return False, "non_routable_ip"
        except ValueError:
            pass

    if typ in ("domain", "url"):
        domain = text
        if "://" in domain:
            from urllib.parse import urlparse
            try:
                parsed_url = urlparse(domain)
                domain = parsed_url.hostname or text
            except ValueError:
                return False, "invalid_url"
            if CERT_SUPPORT_PATH_RE.search(parsed_url.path or ""):
                return False, "ca_support_endpoint"

        for ca_d in CA_AND_CERT_DOMAINS:
            if domain == ca_d or domain.endswith(f".{ca_d}"):
                return False, "ca_support_endpoint"

        parts = domain.split(".")
        if parts and parts[0] in CERT_SUPPORT_HOST_TERMS:
            return False, "ca_support_endpoint"

        if domain in {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com", "dns.google"}:
            return False, "shared_service_domain"
        if domain in {"malware.news", "attack.mitre.org"}:
            return False, "security_reporting_domain"

        for shared_d in SHARED_PLATFORM_DOMAINS:
            if domain == shared_d or domain.endswith(f".{shared_d}"):
                return False, "shared_cloud_infrastructure"

        for rep_d in REPORTING_AND_SANDBOX_DOMAINS:
            if domain == rep_d or domain.endswith(f".{rep_d}"):
                return False, "security_reporting_domain"

        generic_clouds = {
            "amazonaws.com", "azure.com", "microsoft.com", "google.com",
            "googleapis.com", "1e100.net", "cloudfront.net", "appspot.com",
            "windows.net", "live.com", "office.com"
        }
        for gc in generic_clouds:
            if domain == gc or domain.endswith(f".{gc}"):
                return False, "shared_cloud_infrastructure"

    return True, ""


def _add_observation(out: Dict[str, List[Dict[str, Any]]], typ: str, value: str, source: str, statement: str, confidence: str, raw: Any) -> None:
    value = _normalize_value(typ, value)
    if not value:
        return
    pivot_val, noise_reason = classify_noise(typ, value)
    out["observations"].append({
        "type": typ,
        "value": value,
        "source": source,
        "statement": statement,
        "confidence": confidence,
        "evidence_type": "OBSERVATION",
        "pivot_value": pivot_val,
        "noise_reason": noise_reason,
        "raw": _small_raw(raw)
    })


def _add_claim(out: Dict[str, List[Dict[str, Any]]], claim_type: str, value: str, source: str, statement: str, confidence: str, raw: Any) -> None:
    value = _clean(value)
    if not value:
        return
    src_lower = str(source).lower()
    is_report = (
        src_lower in {"malware_news", "cti_articles", "rss_intel", "orkl", "cb", "report", "article"}
        or claim_type.lower() in REPORT_KEYS
    )
    ev_type = "REPORT_CLAIM" if is_report else "PROVIDER_CLAIM"
    pivot_val, noise_reason = classify_noise("claim", value)
    out["claims"].append({
        "claim_type": claim_type,
        "value": value[:300],
        "source": source,
        "statement": statement,
        "confidence": confidence,
        "evidence_type": ev_type,
        "pivot_value": pivot_val,
        "noise_reason": noise_reason,
        "raw": _small_raw(raw)
    })


def _add_relation(out: Dict[str, List[Dict[str, Any]]], src: Dict[str, str], relation: str, dst: Dict[str, str], source: str, raw: Any) -> None:
    source_value = _clean(src.get("value"))
    target_value = _clean(dst.get("value"))
    if not source_value or not target_value:
        return
    src_type = _clean(src.get("type")) or "artifact"
    dst_type = _clean(dst.get("type")) or "entity"
    rel_name = _clean(relation) or "related_to"
    out["relationships"].append({
        "source_type": src_type,
        "source_value": source_value[:500],
        "relation": rel_name,
        "target_type": dst_type,
        "target_value": target_value[:500],
        "source_entity": f"{src_type}:{source_value[:500]}",
        "target_entity": f"{dst_type}:{target_value[:500]}",
        "evidence_source": source,
        "evidence_ids": [],
        "raw": _small_raw(raw),
    })


def _root(context: Dict[str, Any]) -> Dict[str, str]:
    query = context.get("query") if isinstance(context, dict) else {}
    return {
        "type": str(context.get("page") or "artifact") if isinstance(context, dict) else "artifact",
        "value": str(query.get("value") or "").strip() if isinstance(query, dict) else "",
    }


def _provider_like_top_level(context: Dict[str, Any]) -> List[Tuple[str, Any]]:
    if not isinstance(context, dict):
        return []
    skip = {"page", "title", "query", "providers", "artifacts", "context_meta", "visible_text", "findings", "intelligence", "intel_summary",
            "sources_queried", "not_queried"}
    out = []
    for key, value in context.items():
        if key in skip or not isinstance(value, (dict, list)):
            continue
        out.append((str(key), value))
    return out


def _rows(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, dict):
        if isinstance(data.get("data"), list):
            return [x for x in data["data"] if isinstance(x, dict)]
        if isinstance(data.get("results"), list):
            return [x for x in data["results"] if isinstance(x, dict)]
        if isinstance(data.get("urls"), list):
            return [x for x in data["urls"] if isinstance(x, dict)]
        if isinstance(data.get("payloads"), list):
            return [x for x in data["payloads"] if isinstance(x, dict)]
        return [data]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []


def _find_lists_by_key(data: Any, keys: Iterable[str], out: Optional[List[List[Any]]] = None, budget: Optional[Dict[str, int]] = None) -> List[List[Any]]:
    if out is None:
        out = []
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 1000:
        return out
    budget["nodes"] += 1
    if isinstance(data, dict):
        for key, value in data.items():
            if str(key).lower() in keys and isinstance(value, list):
                out.append(value)
            _find_lists_by_key(value, keys, out, budget)
    elif isinstance(data, list):
        for item in data[:120]:
            _find_lists_by_key(item, keys, out, budget)
    return out


def _first_dict(data: Any, keys: Iterable[str]) -> Dict[str, Any]:
    if not isinstance(data, dict):
        return {}
    current = data
    for key in keys:
        value = current.get(key) if isinstance(current, dict) else None
        if not isinstance(value, dict):
            return {}
        current = value
    return current


def _scalar_values(value: Any) -> List[str]:
    if isinstance(value, str):
        return [_clean(value)] if _clean(value) else []
    if isinstance(value, dict):
        vals = []
        for key in ("name", "value", "label", "family", "malware", "actor"):
            if key in value:
                vals.extend(_scalar_values(value.get(key)))
        return vals
    if isinstance(value, list):
        vals = []
        for item in value[:30]:
            vals.extend(_scalar_values(item))
        return vals
    return []


def _as_list(value: Any) -> List[Any]:
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _clean(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip(" \t\r\n\"'")
    if not text or PLACEHOLDER_RE.match(text) or "truncated-depth" in text.lower() or "more item(s) omitted" in text.lower():
        return ""
    return text[:500]


def _normalize_value(typ: str, value: str) -> str:
    value = _clean(value)
    if not value:
        return ""
    if typ == "domain":
        value = normalize_domain(value)
        return value if is_domain(value) else ""
    if typ == "ip":
        value = normalize_ip(value)
        return value if is_ip(value) else ""
    if typ == "url":
        value = normalize_url(value)
        return value if is_url(value) else ""
    if typ == "hash":
        value = value.lower()
        return value if is_hash(value) else ""
    return value[:500]


def _small_raw(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(k)[:80]: _small_raw(v) for k, v in list(value.items())[:12]}
    if isinstance(value, list):
        return [_small_raw(v) for v in value[:12]]
    if isinstance(value, str):
        return value[:700]
    return value


def _merge(target: Dict[str, List[Dict[str, Any]]], source: Dict[str, List[Dict[str, Any]]]) -> None:
    for key in ("observations", "claims", "relationships"):
        target[key].extend(source.get(key) or [])


def _dedupe(data: Dict[str, List[Dict[str, Any]]]) -> Dict[str, List[Dict[str, Any]]]:
    keys = {
        "observations": ("type", "value", "source"),
        "claims": ("claim_type", "value", "source"),
        "relationships": ("source_type", "source_value", "relation", "target_type", "target_value", "evidence_source"),
    }
    out: Dict[str, List[Dict[str, Any]]] = {}
    ev_idx = 1
    val_to_ev_ids: Dict[str, List[str]] = {}

    for bucket, fields in keys.items():
        seen = set()
        rows = []
        for row in data.get(bucket) or []:
            key = tuple(str(row.get(field) or "").lower() for field in fields)
            if key in seen or not any(key):
                continue
            seen.add(key)
            if bucket in ("observations", "claims"):
                ev_id = str(row.get("evidence_id") or "").strip() or f"ev-{ev_idx:03d}"
                ev_idx += 1
                row["evidence_id"] = ev_id
                val_key = str(row.get("value") or "").strip().lower()
                if val_key:
                    val_to_ev_ids.setdefault(val_key, []).append(ev_id)
            rows.append(row)
        out[bucket] = rows

    # Link evidence_ids into relationships
    for rel in out.get("relationships") or []:
        s_val = str(rel.get("source_value") or "").strip().lower()
        t_val = str(rel.get("target_value") or "").strip().lower()
        linked = list(rel.get("evidence_ids") or [])
        for v in (s_val, t_val):
            for eid in val_to_ev_ids.get(v, []):
                if eid not in linked:
                    linked.append(eid)
        rel["evidence_ids"] = linked

    return out


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
