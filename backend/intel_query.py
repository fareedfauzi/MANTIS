import contextvars
import contextlib
import functools
import requests
import deployment_config
import persistent_snapshot
import json
import math
import os
import urllib3
import re
import base64
import urllib.parse
import ipaddress
import sqlite3
import time
import threading
import uuid
_PROVIDER_CACHE_LOCK = threading.Lock()
_PROVIDER_CACHE_MAX_ENTRIES = 512

def _bounded_cache_get(cache: dict, key: str, ttl: float):
    with _PROVIDER_CACHE_LOCK:
        entry = cache.get(key)
        if not entry:
            return None
        ts = entry[0] if isinstance(entry, tuple) else entry.get('time', entry.get('ts', 0))
        if time.time() - ts < ttl:
            return entry[1] if isinstance(entry, tuple) else entry.get('value', entry.get('data'))
        cache.pop(key, None)
        return None

def _bounded_cache_set(cache: dict, key: str, value, *, as_tuple: bool = False, max_entries: int = _PROVIDER_CACHE_MAX_ENTRIES) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(cache) >= max_entries:
            oldest_key = next(iter(cache), None)
            if oldest_key is not None:
                cache.pop(oldest_key, None)
        cache[key] = (time.time(), value) if as_tuple else {'time': time.time(), 'value': value}
import html
import hashlib
import logging
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from collections import Counter
import requests
import json
import os
import urllib3
import re
import base64
import urllib.parse
import ipaddress
import sqlite3
import time
import html
import hashlib
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from collections import Counter
from typing import Dict, Any, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor as _ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from misp_query import query_misp_galaxy, query_misp_ioc
import tweetfeed_service

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
logger = logging.getLogger("mantis.twitterapi")


class ThreadPoolExecutor(_ThreadPoolExecutor):
    """Worker threads that know the analyst of the lookup. Without this the provider caches of all analysts would share one owner."""

    def submit(self, fn: Any, /, *args: Any, **kwargs: Any) -> Any:
        return super().submit(contextvars.copy_context().run, fn, *args, **kwargs)

def _local(name: str, empty: Dict[str, Any], read: Any) -> Dict[str, Any]:
    """Answer of a local source. A failed read is an error without the technical text, never an empty result."""
    try:
        return read()
    except Exception:
        logging.getLogger("mantis.local").exception("%s lookup failed", name)
        return {**empty, "error": f"The local data of {name} could not be read.", "dataset": {"state": "unavailable", "updated_at": "", "records": None}}


def query_local_rss(indicator: str) -> Dict[str, Any]:
    """Articles of the local RSS database. An indicator is compared as a whole, other words are looked for in the titles."""
    import rss_manager
    return _local("Local RSS", {"data": [], "total": 0}, lambda: rss_manager.lookup(indicator, exact_only=bool(_exact_ioc_search_kind((indicator or "").strip()))))


def query_local_yara_rules(keyword: str, tip_key: str = "") -> Dict[str, Any]:
    """Local rules that name a hash or a word. This reads the rule index and scans nothing."""
    import yara_repos
    return _local("Local YARA Rules", {"matches": [], "total": 0}, lambda: yara_repos.lookup_rules(keyword))


def _failure(error: BaseException, label: str = "The source") -> str:
    """Why a request failed. The text of the exception stays out, because it quotes the address and can quote a key."""
    if isinstance(error, requests.exceptions.Timeout):
        return f"{label} timed out."
    if isinstance(error, requests.exceptions.RequestException):
        return f"{label} could not be reached."
    logger.warning("%s failed: %s", label, type(error).__name__)
    return f"{label} sent an unreadable answer or could not be processed."


def _json_request(method: str, url: str, label: str = "request", **kwargs) -> Any:
    try:
        resp = requests.request(method, url, timeout=kwargs.pop("timeout", 15), **kwargs)
        content_type = resp.headers.get("content-type", "")
        if resp.status_code == 204:
            return {"data": []}
        if resp.status_code == 200:
            try:
                return resp.json()
            except ValueError:
                return {"text": resp.text}
        if resp.status_code == 404:
            return {"error": "Not Found"}
        if "html" in content_type.lower() or resp.text.lstrip().lower().startswith(("<!doctype html", "<html")):
            if resp.status_code in (401, 403):
                return {"error": f"{label} access denied ({resp.status_code}); provider returned an HTML challenge page"}
            return {"error": f"{label} provider returned HTML instead of JSON ({resp.status_code})"}
        return {"error": f"{label} status {resp.status_code}"}
    except Exception as e:
        return {"error": f"{label} failed", "message": _failure(e, label)}

def _keep_success(results: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in results.items() if v is not None and not (isinstance(v, dict) and v.get("error"))}

# Single source-of-truth provider capability registry.
# ALLOWED_SOURCES (backend validation) and GET /api/meta/sources (frontend
# selector) are both derived from this. Keep per-lookup flags in sync with
# what each provider function actually supports.
SOURCE_CAPABILITIES = {
    "offensive_ai_intel": {"label": "AOF Intelligence", "key": None, "icon": "smart_toy", "category": "threat_intelligence", "hash": False, "domain": True, "ip": True, "url": True, "keyword": True, "infra": True, "passive_only": True, "submission": False, "local_cache": True},
    "virustotal": {"label": "VirusTotal", "key": "vt", "icon": "security", "category": "ioc", "aliases": ["vt"], "hash": True, "domain": True, "ip": True, "url": True, "keyword": False, "infra": True},
    "threatfox": {"label": "ThreatFox", "key": "abusech", "icon": "bug_report", "category": "ioc", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "infra": False},
    "malwarebazaar": {"label": "MalwareBazaar", "key": "abusech", "icon": "database", "category": "malware", "hash": True, "domain": False, "ip": False, "url": False, "keyword": True, "infra": False},
    "yaraify": {"label": "YARAify", "key": "abusech", "icon": "code", "category": "malware", "hash": True, "domain": False, "ip": False, "url": False, "keyword": True, "infra": False},
    "alienvault": {"label": "AlienVault OTX", "key": "otx", "icon": "sensors", "category": "ioc", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "infra": False},
    "triage": {"label": "Triage Sandbox", "key": "triage", "icon": "code", "category": "malware", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "infra": False},
    "hybrid-analysis": {"label": "Hybrid Analysis", "key": "ha", "icon": "memory", "category": "sandbox_intelligence", "aliases": ["hybrid_analysis"], "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
    "malshare": {"label": "MalShare", "key": "malshare", "icon": "share", "category": "malware_repository", "hash": True, "domain": False, "ip": False, "url": False, "keyword": True, "threat_actor": False, "infra": False, "passive_only": True, "submission": False, "bulk_hash": True, "file_type_search": True, "recent_samples": True, "sample_download": False},
    "tip": {"label": "Kaspersky TIP", "key": "tip", "icon": "security", "category": "ioc", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "infra": False},
    "dnsdumpster": {"label": "DNSDumpster", "key": "dnsdumpster", "requires_api_key": True, "key_required": True, "icon": "account_tree", "category": "dns_infrastructure", "hash": False, "domain": True, "ip": False, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "domain_lookup": True, "dns_records": True, "banners": True, "cidr_banners": True, "pagination": True, "domain_map": True, "plan_dependent": True},
    "urlscan": {"label": "URLScan.io", "key": "urlscan", "requires_api_key": True, "key_required": True, "icon": "search", "category": "web_intelligence", "hash": False, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
    "reputation_feeds": {"label": "Reputation Feeds", "key": None, "icon": "sensors", "category": "threat_intelligence", "hash": True, "domain": True, "ip": True, "url": True, "keyword": False, "infra": False, "passive_only": True},
    "c2_exposure": {"label": "C2 & Attack Tool Exposure", "key": None, "icon": "cell_tower", "category": "local_intelligence", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "infra": False, "passive_only": True},
    "threatbook": {"label": "ThreatBook Community", "key": "threatbook", "icon": "menu_book", "category": "ip_intelligence", "community": True, "hash": False, "domain": False, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": False},
    "orkl": {"label": "ORKL CTI", "key": None, "icon": "menu_book", "category": "cti_library", "hash": False, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": True, "cve": True, "infra": False},
    "shodan": {"label": "Shodan", "key": "shodan", "requires_api_key": False, "optional_api_key": True, "key_required": True, "icon": "public", "category": "internet_infrastructure", "hash": False, "domain": False, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "host_lookup": True, "historical_host": "plan_dependent", "banner_search": True, "facets": True, "dns": "plan_dependent", "vulnerability_context": "plan_dependent"},
    "censys": {"label": "Censys", "key": "censys", "requires_api_key": True, "key_required": True, "icon": "search", "category": "internet_infrastructure", "hash": False, "domain": False, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "host_lookup": True, "web_property_lookup": True, "certificate_lookup": True, "global_search": "plan_dependent", "aggregate": "plan_dependent", "host_history": "plan_dependent", "adversary_investigation": "plan_dependent", "live_rescan": False},
    "silentpush": {"label": "Silent Push", "key": "silentpush", "requires_api_key": True, "key_required": True, "icon": "visibility_off", "category": "threat_infrastructure", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "domain_enrichment": True, "ipv4_enrichment": True, "ipv6_enrichment": True, "padns": True, "reverse_padns": True, "domain_search": True, "spql": "plan_dependent", "existing_scan_data": "plan_dependent", "threat_ranking": "plan_dependent", "iofa": "plan_dependent", "live_scan": False, "live_screenshot": False, "feed_mutation": False},
    "driftnet": {"label": "Driftnet", "key": "driftnet", "requires_api_key": True, "key_required": True, "icon": "lan", "category": "internet_infrastructure", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "internet_scan": True, "domain_scan": True, "open_ports": True, "passive_dns": True, "reverse_dns": True, "whois": True, "bgp": True, "certificate_transparency": True, "favicon": True, "ja4": True, "ja4t": True, "jarm": True, "http_body_search": True, "prioritization": False, "active_collection": False},
    "netlas": {"label": "Netlas", "key": "netlas", "requires_api_key": False, "optional_api_key": True, "key_required": True, "icon": "public", "category": "internet_infrastructure", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "response_search": True, "certificate_search": False, "dns_search": False, "facets": False, "active_scan": False},
    "zoomeye": {"label": "ZoomEye", "key": "zoomeye", "requires_api_key": True, "key_required": True, "icon": "search", "category": "internet_infrastructure", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False, "host_search": True, "service_search": True, "banner_search": True, "active_scan": False},
    "pulsedive": {"label": "Pulsedive", "key": "pulsedive", "requires_api_key": False, "optional_api_key": True, "icon": "waves", "category": "threat_intelligence", "hash": False, "domain": True, "ip": True, "url": True, "keyword": True, "infra": True, "threat_actor": True, "passive_only": True, "submission": False, "indicator_lookup": True, "indicator_links": True, "indicator_properties": True, "historical_properties": True, "explore": True, "threats": True, "threat_indicators": True, "feeds": True, "feed_indicators": True, "analyze": False, "scan": False, "probe": False, "submit": False},
    "validin": {"label": "Validin", "key": "validin", "requires_api_key": True, "key_required": True, "icon": "security", "category": "dns_infrastructure", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "infra": True, "passive_only": True, "submission": False, "dns_history": True, "subdomains": True, "http_observations": True, "certificate_transparency": True, "certificate_search": "plan_dependent", "fingerprint_pivots": True, "threat_intelligence": "plan_dependent", "reputation": "plan_dependent", "registration_history": "plan_dependent", "advanced_search": "plan_dependent", "live_scan": False, "custom_crawling": False, "monitoring_mutation": False},
    "etugen": {"label": "Etugen", "key": "etugen", "requires_api_key": True, "key_required": True, "passive_only": True, "submission": False, "icon": "my_location", "category": "infrastructure", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "infra": True},
    "fofa": {"label": "FOFA", "key": "fofa", "requires_api_key": False, "optional_api_key": True, "key_required": True, "icon": "search", "category": "internet_infrastructure", "hash": False, "domain": False, "ip": False, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False, "asset_search": True, "ip_search": True, "domain_search": True, "asn_search": True, "certificate_search": "plan_dependent", "jarm_search": True, "ja3s_search": True, "fingerprint_search": "plan_dependent", "product_search": "plan_dependent", "continuous_pagination": "api_supported", "historical_search": "plan_dependent", "asset_refresh": False, "active_scan": False},
    "archive": {"label": "Internet Archive", "key": None, "icon": "account_balance", "category": "historical_web_intelligence", "hash": False, "domain": True, "ip": False, "url": True, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False, "wayback": True, "historical_urls": True, "timeline": True, "save_page": False},
    "abuseipdb": {"label": "AbuseIPDB", "key": "abuseipdb", "icon": "person_search", "category": "ip_reputation", "hash": False, "domain": False, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
    "threatcluster": {"label": "ThreatCluster", "key": "threatcluster", "requires_api_key": True, "key_required": True, "icon": "hub", "category": "threat_intelligence", "hash": True, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "yara_forge": {"label": "Local Yara Rules", "key": None, "icon": "code", "category": "local_rules", "hash": True, "domain": False, "ip": False, "url": False, "keyword": True, "infra": False},
    "ransomlook": {"label": "RansomLook", "key": None, "icon": "manage_search", "category": "ransomware", "hash": False, "domain": False, "ip": False, "url": False, "keyword": True, "threat_actor": True, "ransomware_group": True, "ransomware_victim": True, "infra": False},
    "rwlive": {"label": "Ransomware.live", "key": "rwlive", "requires_api_key": False, "optional_api_key": True, "icon": "monitoring", "category": "ransomware", "hash": False, "domain": True, "ip": False, "url": False, "keyword": True, "threat_actor": True, "ransomware_group": True, "ransomware_victim": True, "country": True, "sector": True, "yara": True, "infra": False, "passive_only": True, "api_pro": True},
    "misp": {"label": "MISP Intelligence", "key": "misp", "requires_api_key": True, "key_required": True, "icon": "account_tree", "category": "threat_intelligence", "hash": True, "domain": True, "ip": True, "url": True, "keyword": False, "infra": False, "passive_only": True, "read_only": True, "submission": False, "contextual_correlation": True, "events": True, "related_indicators": True, "galaxies": True, "taxonomies": True, "warninglists": True, "sightings": True, "event_reports": True, "enrichment": False, "mutation": False},
    "misp_galaxy": {"label": "MISP Galaxy", "key": None, "icon": "public", "category": "knowledge_base", "hash": False, "domain": False, "ip": False, "url": False, "keyword": True, "infra": False},
    "threat_actor_knowledge": {"label": "Threat Actor", "key": None, "icon": "person_search", "category": "knowledge_base", "hash": False, "domain": False, "ip": False, "url": False, "keyword": True, "threat_actor": True, "infra": False, "passive_only": True},
    "malware_tools_knowledge": {"label": "Malware & Tools", "key": None, "icon": "build", "category": "knowledge_base", "hash": False, "domain": False, "ip": False, "url": False, "keyword": True, "infra": False, "passive_only": True},
    "vulnerability_intel": {"label": "Vulnerability Intelligence", "key": None, "icon": "bug_report", "category": "vulnerability", "hash": False, "domain": False, "ip": False, "url": False, "keyword": True, "cve": True, "infra": False, "passive_only": True},
    "x_monitor": {"label": "X Monitor", "key": None, "icon": "tag", "category": "social_intelligence", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": True, "infra": False, "passive_only": True},
    "threatactorusernames": {"label": "ThreatActorUsernames", "key": None, "icon": "person_search", "category": "cti", "hash": False, "domain": False, "ip": False, "url": False, "keyword": True, "threat_actor": True, "infra": False, "passive_only": True, "submission": False},
    "github_repos": {"label": "GitHub Intel Sources", "key": "github", "requires_api_key": True, "optional_api_key": False, "key_required": True, "icon": "code", "category": "code_intelligence", "hash": True, "domain": False, "ip": False, "url": False, "keyword": True, "infra": False, "passive_only": True, "submission": False, "repository_search": True},
    "tweetfeed": {"label": "TweetFeed", "key": None, "icon": "rss_feed", "category": "social_ioc_intelligence", "hash": True, "domain": True, "ip": True, "url": True, "keyword": False, "infra": False, "passive_only": True, "submission": False, "exact_ioc_lookup": True, "campaign_context": True, "reporter_context": True},
    "github": {"label": "GitHub", "key": "github", "requires_api_key": True, "optional_api_key": False, "key_required": True, "icon": "code", "category": "code_intelligence", "hash": True, "domain": False, "ip": False, "url": True, "keyword": True, "threat_actor": False, "infra": False, "passive_only": True, "submission": False, "code_search": True, "repository_search": True, "repository_details": True, "commit_intelligence": True, "user_search": True, "organization_search": True, "issues": True, "releases": True},
    "malware_news": {"label": "Malware.News", "key": None, "icon": "newspaper", "category": "cti_content", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "rss_intel": {"label": "Local RSS", "key": None, "icon": "rss_feed", "category": "osint", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "infra": False},
    "cti_articles": {"label": "CTI Articles", "key": None, "icon": "description", "category": "local_articles", "hash": True, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "urlhaus": {"label": "URLhaus", "key": "abusech", "icon": "link_off", "category": "malware", "hash": True, "domain": False, "ip": False, "url": True, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "greynoise": {"label": "GreyNoise", "key": "greynoise", "requires_api_key": False, "optional_api_key": True, "icon": "cloud", "category": "internet_intelligence", "hash": False, "domain": False, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
    "crtsh": {"label": "crt.sh", "key": None, "icon": "verified_user", "category": "certificate_transparency", "hash": False, "domain": True, "ip": False, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
    "ripe": {"label": "RIPEstat", "key": None, "icon": "lan", "category": "routing", "hash": False, "domain": False, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
    "leakix": {"label": "LeakIX", "key": "leakix", "requires_api_key": True, "key_required": True, "icon": "visibility", "category": "internet_intelligence", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "phishstats": {"label": "PhishStats", "key": "phishstats", "requires_api_key": False, "optional_api_key": True, "icon": "phishing", "category": "phishing", "hash": False, "domain": True, "ip": True, "url": True, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "openphish": {"label": "OpenPhish", "key": None, "icon": "phishing", "category": "phishing", "hash": False, "domain": True, "ip": False, "url": True, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "commoncrawl": {"label": "Common Crawl", "key": None, "icon": "inventory_2", "category": "historical", "hash": False, "domain": True, "ip": False, "url": False, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "sans": {"label": "SANS ISC", "key": None, "icon": "security", "category": "internet_intelligence", "hash": False, "domain": True, "ip": True, "url": False, "keyword": False, "threat_actor": False, "infra": False, "passive_only": True, "submission": False},
    "netapi": {"label": "NetAPI", "key": "netapi", "requires_api_key": False, "optional_api_key": True, "icon": "radar", "category": "internet_intelligence", "hash": False, "domain": True, "ip": True, "url": True, "keyword": True, "threat_actor": False, "infra": True, "passive_only": True, "submission": False},
}

_LOOKUP_TYPES = ("hash", "domain", "ip", "url", "keyword", "infra")

def _build_allowed_sources() -> Dict[str, set]:
    allowed: Dict[str, set] = {t: set() for t in _LOOKUP_TYPES}
    for pid, meta in SOURCE_CAPABILITIES.items():
        names = [pid] + list(meta.get("aliases", []))
        for lookup in _LOOKUP_TYPES:
            if meta.get(lookup):
                allowed[lookup].update(names)
    return allowed

ALLOWED_SOURCES = _build_allowed_sources()

# Frontend key-id -> server-side env vars probed for a configured key.
# Mirrors each provider's own resolution code; used only to report
# `server_key` presence to the UI (never the secret itself).
SERVER_KEY_ENVS = {
    "vt": ("VT_API_KEY", "VIRUSTOTAL_API_KEY", "MANTIS_VT_KEY", "IOCINTEL_VT_KEY"),
    "shodan": ("SHODAN_API_KEY", "MANTIS_SHODAN_KEY", "IOCINTEL_SHODAN_KEY"),
    "censys": ("CENSYS_PAT", "CENSYS_API_KEY", "CENSYS_API_TOKEN",
               "MANTIS_CENSYS_PAT", "MANTIS_CENSYS_KEY",
               "IOCINTEL_CENSYS_PAT", "IOCINTEL_CENSYS_KEY"),
    "silentpush": ("SILENT_PUSH_API_KEY", "SILENTPUSH_API_KEY", "SILENT_PUSH_KEY",
                   "MANTIS_SILENTPUSH_KEY", "MANTIS_SILENT_PUSH_KEY",
                   "IOCINTEL_SILENTPUSH_KEY", "IOCINTEL_SILENT_PUSH_KEY", "MANTIS_SILENTPUSH_API_KEY"),
    "validin": ("VALIDIN_API_KEY", "MANTIS_VALIDIN_API_KEY"),
    "driftnet": ("DRIFTNET_API_TOKEN", "DRIFTNET_API_KEY", "DRIFTNET_TOKEN",
                 "MANTIS_DRIFTNET_TOKEN", "MANTIS_DRIFTNET_KEY", "MANTIS_DRIFTNET_API_TOKEN",
                 "IOCINTEL_DRIFTNET_TOKEN", "IOCINTEL_DRIFTNET_KEY"),
    "pulsedive": ("PULSEDIVE_API_KEY", "PULSEDIVE_KEY",
                  "MANTIS_PULSEDIVE_KEY", "MANTIS_PULSEDIVE_TOKEN",
                  "IOCINTEL_PULSEDIVE_KEY", "IOCINTEL_PULSEDIVE_TOKEN"),
    "fofa": ("FOFA_API_KEY", "MANTIS_FOFA_KEY", "IOCINTEL_FOFA_KEY", "FOFA_KEY", "MANTIS_FOFA_API_KEY"),
    "etugen": ("ETUGEN_API_KEY", "MANTIS_ETUGEN_API_KEY"),
    "urlscan": ("URLSCAN_API_KEY", "MANTIS_URLSCAN_API_KEY"),
    "phishstats": ("PHISHSTATS_API_KEY", "MANTIS_PHISHSTATS_API_KEY"),
    "netlas": ("NETLAS_API_KEY", "MANTIS_NETLAS_API_KEY", "IOCINTEL_NETLAS_API_KEY"),
    "zoomeye": ("ZOOMEYE_API_KEY", "MANTIS_ZOOMEYE_API_KEY", "IOCINTEL_ZOOMEYE_API_KEY"),
    "leakix": ("LEAKIX_API_KEY", "MANTIS_LEAKIX_API_KEY", "IOCINTEL_LEAKIX_API_KEY"),
    "dnsdumpster": ("DNSDUMPSTER_API_KEY", "MANTIS_DNSDUMPSTER_KEY",
                    "IOCINTEL_DNSDUMPSTER_KEY"),
    "github": ("GITHUB_TOKEN", "GITHUB_API_TOKEN"),
    "rwlive": ("RANSOMWARE_LIVE_API_KEY",),
    "misp": ("MISP_API_KEY", "MISP_AUTH_KEY", "MANTIS_MISP_KEY", "MANTIS_MISP_API_KEY",
             "IOCINTEL_MISP_KEY", "IOCINTEL_MISP_API_KEY"),
    "twitter": ("TWITTERAPI_IO_KEY", "MANTIS_TWITTER_KEY"),
    "netapi": ("NETAPI_API_KEY", "MANTIS_NETAPI_KEY", "IOCINTEL_NETAPI_KEY"),
    "leaklookup": ("LEAK_LOOKUP_API_KEY",),
}


# A Team Server lets analysts use its key of these providers only when the administrator sets the variable.
SHARED_KEY_SWITCHES = {provider: f"MANTIS_{provider.upper()}_SHARED_KEY" for provider in ("shodan", "fofa", "zoomeye", "netlas", "leakix", "silentpush", "validin", "censys", "dnsdumpster", "driftnet", "etugen", "urlscan", "phishstats", "greynoise", "misp", "netapi", "rwlive", "twitter", "vt", "github", "pulsedive", "abusech", "malshare", "otx", "ha", "triage", "tip", "leaklookup")}

# Kaspersky TIP. Not in SERVER_KEY_ENVS: the server uses it only for its feeds and actor snapshots, and an IOC Search needs the token of the analyst.
TIP_KEY_ENVS = ("TIP_API_KEY", "KASPERSKY_TIP_API_KEY", "MANTIS_KASPERSKY_TIP_KEY", "KTIP_API_KEY")


def _server_key_shared(provider: str) -> bool:
    """On a workstation the key of the server is the key of the analyst. A Team Server shares it only when the administrator says so."""
    return not deployment_config.is_server_mode() or (os.environ.get(SHARED_KEY_SWITCHES[provider]) or "").strip().lower() in {"1", "true", "yes", "on"}


def provider_server_key(provider: str, names: Any = None) -> str:
    """The key of the server from the first variable that is set, or nothing when analysts may not use it.

    Every module that needs the server key of these providers must ask here."""
    names = names or SERVER_KEY_ENVS.get(provider, ())  # some providers, such as ThreatCluster, have no key of the server
    if not names or not _server_key_shared(provider):
        return ""
    return next((os.environ[name].strip() for name in names if (os.environ.get(name) or "").strip()), "")


# What a provider last said about a key. Only in memory, under a hash of the key, and never a reason to block a request.
_KEY_NOTES: Dict[str, Dict[str, str]] = {}
_KEY_CODES = {"auth": "rejected", "key": "rejected", "expired": "rejected", "plan": "no_permission", "denied": "no_permission", "permission": "no_permission", "scope": "no_permission"}


_KEY_REFUSED = re.compile(r"\b401\b|(rejected|did not accept) the (API |Auth-)?(key|token)", re.I)


def _key_id(key_id: str, key: str) -> str:
    return f"{key_id}:{hashlib.sha256(key.encode()).hexdigest()}"


def note_key(key_id: str, key: str, code: Any = "") -> None:
    """Remembers that a provider accepted (no code) or refused a key. A timeout or a limit says nothing about the key."""
    if not key or code and code not in _KEY_CODES:
        return
    _KEY_NOTES.pop(_key_id(key_id, key), None)
    _KEY_NOTES[_key_id(key_id, key)] = {"problem": _KEY_CODES.get(code, "accepted"), "at": _utc_now()}
    while len(_KEY_NOTES) > 1000:
        _KEY_NOTES.pop(next(iter(_KEY_NOTES)), None)


def key_note(key_id: str, key: str) -> Optional[Dict[str, str]]:
    return dict(_KEY_NOTES[_key_id(key_id, key)]) if key and _key_id(key_id, key) in _KEY_NOTES else None


def note_lookup_keys(results: Any, keys: Dict[str, str]) -> None:
    """Reads from the answers of a lookup whether the providers accepted the keys. Sends no request."""
    seen: Dict[str, set] = {}
    for source, answer in (results.items() if isinstance(results, dict) else ()):
        key_id = (SOURCE_CAPABILITIES.get(source) or {}).get("key") if isinstance(source, str) else None
        if not key_id or not isinstance(answer, dict) or answer.get("missing_key"):
            continue
        # Older sources state a refusal only in their text. An answer counts as proof only when it says that it is not a cached one.
        code = answer.get("error_code") or ("key" if _KEY_REFUSED.search(str(answer.get("error") or "")) else "")
        if code or not answer.get("error") and answer.get("cached") is False:
            seen.setdefault(key_id, set()).add(code)
    for key_id, codes in seen.items():
        # Some sources answer without a key, so success proves only a key that is always needed. Several sources can share one key.
        code = next((c for c in ("auth", "key", "expired", "plan", "denied", "permission", "scope") if c in codes), None)
        needed = all(m.get("key_required") or m.get("requires_api_key", True) and not m.get("optional_api_key") for m in SOURCE_CAPABILITIES.values() if m.get("key") == key_id)
        if code or "" in codes and needed:
            note_key(key_id, _provider_key(key_id, keys.get(key_id, "")), code or "")


def has_server_key(key_id: str) -> bool:
    """True when a server-side env key is configured for a provider key-id."""
    if not key_id or key_id in SHARED_KEY_SWITCHES and not _server_key_shared(key_id):
        return False
    return any((os.environ.get(name) or "").strip()
               for name in SERVER_KEY_ENVS.get(key_id, ()))


def get_source_metadata() -> Dict[str, List[Dict[str, Any]]]:
    """Frontend-friendly source registry grouped by lookup type.

    Internal provider IDs are excluded.

    `server_key` reports whether a server-side env key is configured, so the
    UI can leave a pill unlocked even when the browser holds no key.
    `key_required` marks providers that error out when NO key exists anywhere
    (browser or server); keyless-capable ones (Pulsedive, GitHub, …) omit it.
    """
    import enterprise_providers
    from ai_provider_normalizers import ai_confirmed, may_export
    tabs: Dict[str, List[Dict[str, Any]]] = {}
    for lookup in _LOOKUP_TYPES:
        tabs[lookup] = [
            {
                "id": pid,
                "label": meta.get("label", pid),
                "key": meta.get("key"),
                "icon": meta.get("icon"),
                "category": meta.get("category"),
                "requires_api_key": bool(meta.get("requires_api_key", meta.get("key") is not None)),
                "optional_api_key": bool(meta.get("optional_api_key", False)),
                "key_required": bool(meta.get("key_required", False)),
                "server_key": has_server_key(meta.get("key")),
                "ai_confirmed": ai_confirmed(pid),
                "export_allowed": may_export(pid),
                "types": list({"keyword": KEYWORD_TYPES, "infra": INFRA_TYPES, "hash": HASH_TYPES}.get(lookup, {}).get(pid, ())),
                "capabilities": {
                    k: v for k, v in meta.items()
                    if k not in {"label", "key", "icon", "category", "internal", "requires_api_key", "optional_api_key", "key_required"}
                },
            }
            for pid, meta in SOURCE_CAPABILITIES.items()
            if meta.get(lookup) and not meta.get("internal")
        ]
        if enterprise_providers.live() and lookup in ("hash", "domain", "ip", "url"):
            # Not in SOURCE_CAPABILITIES: only the page of an analyst may ask them, never a background job or an AI agent.
            tabs[lookup] += [{"id": pid, "label": enterprise_providers.PROVIDERS[pid]["label"], "key": pid, "icon": "shield", "category": "threat_intelligence", "requires_api_key": True, "optional_api_key": False,
                              "key_required": True, "server_key": False, "ai_confirmed": False, "export_allowed": False, "types": [], "capabilities": {}} for pid in ("crowdstrike_intel", "recorded_future_intel")]
        if enterprise_providers.live() and lookup == "domain":
            tabs[lookup].append({**tabs[lookup][-1], "id": "securitytrails", "label": "SecurityTrails", "key": "securitytrails", "icon": "dns", "category": "dns_infrastructure"})
    return tabs

SOURCE_EXPANSIONS = {
    "hash": {},
    "domain": {},
    "ip": {},
    "url": {},
    "infra": {},
    "keyword": {},
}

# Search types that a source answers, when it does not answer all of them. `offers` reads this, so the page and the dispatch cannot disagree.
# test_ioc_dispatch.py compares it with what is really queried.
_IOC_WORDS = ("domain", "ip", "url", "hash")
_NAMES = ("all", "tag", "signature", "malware_family", "threat_actor", "ransomware_group", "campaign", "tool")
_ARTICLES = (*_NAMES, "ransomware_victim", "ransomware_country", "ransomware_sector", "cve", *_IOC_WORDS)
KEYWORD_TYPES: Dict[str, Tuple[str, ...]] = {
    "offensive_ai_intel": ("all", "tag", "malware_family", "threat_actor", "campaign", "tool", *_IOC_WORDS),
    "threatfox": ("all", "tag", "signature", "malware_family"),
    "malwarebazaar": ("all", "tag", "signature", "malware_family", "yara", "clamav", "imphash", "tlsh", "telfhash", "gimphash", "icon_dhash", "file_type", "cert_subject", "cert_issuer", "cert_serial"),
    "yaraify": ("all", "yara", "clamav", "imphash", "tlsh", "telfhash", "gimphash", "icon_dhash"),
    "alienvault": ("all", "otx_pulse"),
    "triage": ("all", "triage_family", "triage_tag", "triage_botnet", "triage_wallet", "triage_domain", "triage_ip", "triage_url", "triage_hash", "triage_c2"),
    "hybrid-analysis": ("tag", "malware_family", "file_type"),
    "malshare": ("all", "file_type", "filename", "malshare_search"),
    "tip": ("all",),
    "urlscan": ("all",),
    "orkl": ("all", "malware_family", "threat_actor", "cve", "campaign", "tool", "certificate", *_IOC_WORDS),
    "pulsedive": ("all", "signature", "malware_family", "threat_actor", "ransomware_group", "campaign", "tool", "certificate", "domain", "ip", "url"),
    "yara_forge": (*_NAMES, "yara", "cve", "hash"),
    "ransomlook": ("all", "threat_actor", "ransomware_group", "ransomware_victim"),
    "rwlive": ("all", "threat_actor", "ransomware_group", "ransomware_victim", "ransomware_country", "ransomware_sector", "yara"),
    "misp_galaxy": _NAMES,
    "threat_actor_knowledge": ("all", "tag", "threat_actor", "ransomware_group", "campaign"),
    "malware_tools_knowledge": ("all", "tag", "signature", "malware_family", "ransomware_group", "tool", "triage_family"),
    "vulnerability_intel": ("all", "cve"),
    "x_monitor": _ARTICLES,
    "threatactorusernames": ("all", "threat_actor"),
    "github_repos": ("all", "campaign", "tool", "certificate", *_IOC_WORDS),
    "malware_news": ("all", "malware_family", "threat_actor", "ransomware_group", "ransomware_victim", "cve", *_IOC_WORDS),
    "rss_intel": _ARTICLES,
    "cti_articles": _ARTICLES,
    "netapi": ("all",),
}
# "fingerprint" is a favicon, JARM or certificate value that Validin recognizes. Other words are not sent to it.
INFRA_TYPES: Dict[str, Tuple[str, ...]] = {
    "virustotal": ("ip", "domain"), "hybrid-analysis": ("ip", "domain"), "greynoise": ("ip",), "netapi": ("ip", "domain"), "crtsh": ("domain",), "ripe": ("ip", "asn"),
    "abuseipdb": ("ip", "cidr"), "dnsdumpster": ("cidr",), "validin": ("ip", "cidr", "domain", "fingerprint"), "silentpush": ("ip", "domain", "keyword"),
    "pulsedive": ("ip", "domain", "asn", "keyword"), "etugen": ("ip", "domain", "asn", "keyword"), "urlscan": ("ip", "domain", "asn", "keyword"),
}
HASH_TYPES: Dict[str, Tuple[str, ...]] = {"urlhaus": ("sha256",)}


def offers(source: str, lookup: str, kind: str = "") -> bool:
    types = {"keyword": KEYWORD_TYPES, "infra": INFRA_TYPES, "hash": HASH_TYPES}.get(lookup, {}).get(source)
    return not kind or types is None or kind in types


def _allowed_sources(query_type: str, sources: List[str] = None) -> set:
    allowed = ALLOWED_SOURCES.get(query_type, set())
    requested = set(sources or [])
    if not requested:
        requested = set(allowed)
    expanded = set(requested)
    for source in list(requested):
        expanded.update(SOURCE_EXPANSIONS.get(query_type, {}).get(source, set()))
    return expanded & allowed

def is_not_found_error(data: Any) -> bool:
    if not isinstance(data, dict):
        return False
    message = str(data.get("error") or data.get("message") or data.get("detail") or "").strip().lower()
    return message in {"not found", "no data", "no results", "404", "http 404"}


_SECRET_PARAM_RE = re.compile(r"(?i)([?&](?:[a-z_-]*key|[a-z_-]*token|secret|auth|password)=)[^&\s'\")]+")


# Headers and form fields that a library can quote in an error.
_SECRET_HEADER_RE = re.compile(r"""(?i)(["']?(?:x-rftoken|x-apikey|client_secret|authorization)["']?\s*[:=]\s*["']?(?:bearer\s+)?)[^\s"'&,}]+""")


def _note_unqueried(res: Dict[str, Any], lookup: str, requested: Any, futures: Dict[str, Any], keys: Dict[str, str]) -> None:
    """Say why a requested source was not queried, so that it is not read as "no records".

    A list, because consumers treat every dict in the result as a provider response."""
    skipped = []
    for source in dict.fromkeys(requested or []):
        meta = SOURCE_CAPABILITIES.get(source)
        answered = {source, source.replace("_", "-"), "cti_mentions" if source == "cti_articles" else source}
        if not meta or answered & set(futures):
            continue
        key = meta.get("key")
        kind = {"keyword": res.get("query_type"), "infra": res.get("infra_query_type")}.get(lookup) or ""
        missing = meta.get(lookup) and offers(source, lookup, kind) and key and not str(keys.get(f"{key}_key") or "").strip()
        skipped.append({"source": source, "reason": "api_key_required" if missing else "unsupported"})
    if skipped:
        res["not_queried"] = skipped


def _collect_futures(futures: Dict[str, Any]) -> Dict[str, Any]:
    results: Dict[str, Any] = {}
    for key, future in futures.items():
        try:
            results[key] = future.result()
        except Exception as e:
            results[key] = {"error": _failure(e)}
        # Request errors quote the full URL, which can hold an API key.
        if isinstance(results[key], dict) and isinstance(results[key].get("error"), str):
            results[key]["error"] = _SECRET_HEADER_RE.sub(r"\1[redacted]", _SECRET_PARAM_RE.sub(r"\1[redacted]", results[key]["error"]))
    return results

def _collect_callables(callables: Dict[str, Any], max_workers: int = 8) -> Dict[str, Any]:
    if not callables:
        return {}
    with ThreadPoolExecutor(max_workers=min(max_workers, len(callables))) as executor:
        futures = {name: executor.submit(fn) for name, fn in callables.items()}
        return _collect_futures(futures)

def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

VT_RELATION_MAP = {
    "contacted_domains": "communicates_with",
    "contacted_ips": "communicates_with",
    "contacted_urls": "communicates_with",
    "communicating_files": "communicates_with",
    "downloaded_files": "downloads",
    "dropped_files": "drops",
    "embedded_urls": "contains",
    "embedded_ips": "contains",
    "bundled_files": "contains",
    "compressed_parents": "contained_by",
    "execution_parents": "contained_by",
    "referrer_files": "refers_to",
    "similar_files": "similar_to",
    "resolutions": "resolves_to",
    "subdomains": "resolves_to",
    "redirecting_urls": "redirects",
    "redirects_to": "redirects_to",
    "historical_ssl_certificates": "associated_with_certificate",
    "historical_whois": "associated_with_registration",
    "related_threat_actors": "associated_with_actor",
    "related_references": "mentioned_in",
    "collections": "mentioned_in",
    "comments": "mentioned_in",
}

def normalize_vt_relation_items(relation: str, items: List[Any]) -> List[Dict[str, Any]]:
    normalized = []
    relation_type = VT_RELATION_MAP.get(relation, relation)
    for item in items or []:
        if not isinstance(item, dict):
            continue
        attr = item.get("attributes") or {}
        value = attr.get("url") or attr.get("ip_address") or attr.get("host_name") or item.get("id")
        normalized.append({
            "relation": relation_type,
            "provider_relation": relation,
            "source": "virustotal",
            "target_type": item.get("type"),
            "value": value,
            "id": item.get("id"),
        })
    return normalized

# Shared IOC defanging/refanging utilities (usable by Malware.News, GitHub,
# Twitter/X, RSS/article and other text-oriented CTI providers — never by
# structured IOC APIs, which receive canonical values only).
# Small centralized set of common CTI conventions; no Cartesian explosion.
DEFANG_DOT_ALTERNATIVE = r"\[\.\] |\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}".replace(" ", "")
DEFANG_SCHEME_MAP = (("hxxps", "https"), ("hxxp", "http"))


def refang_value(value: str) -> str:
    """Restore a defanged IOC to canonical form (hxxp->http, [.] '(.)' etc)."""
    text = (value or "").strip()
    lowered = text.lower()
    for defanged, canonical in DEFANG_SCHEME_MAP:
        if lowered.startswith(defanged + "://") or lowered.startswith(defanged + "[:]//"):
            text = canonical + text[len(defanged):]
            lowered = text.lower()
            break
    text = re.sub(r"\[:\]//", "://", text)
    text = re.sub(DEFANG_DOT_ALTERNATIVE, ".", text, flags=re.IGNORECASE)
    return text.strip()


def is_defanged(value: str) -> bool:
    text = (value or "").strip()
    if not text:
        return False
    lowered = text.lower()
    if lowered.startswith(("hxxp://", "hxxps://", "hxxp[:]//", "hxxps[:]//")):
        return True
    return bool(re.search(DEFANG_DOT_ALTERNATIVE, text, re.IGNORECASE))


def defang_search_variants(canonical: str, kind: str) -> List[str]:
    """Canonical + a small controlled set of defanged search variants."""
    canonical = (canonical or "").strip()
    if not canonical:
        return []
    kind = (kind or "").strip().lower()
    if kind == "domain":
        host = canonical.lower().rstrip(".")
        return list(dict.fromkeys([host, host.replace(".", "[.]"),
                                   host.replace(".", "(.)"),
                                   host.replace(".", "[dot]")]))
    if kind in {"ip", "ipv4"}:
        return list(dict.fromkeys([canonical, canonical.replace(".", "[.]"),
                                   canonical.replace(".", "(.)"),
                                   canonical.replace(".", "[dot]")]))
    if kind == "url":
        parsed = urllib.parse.urlsplit(canonical if "://" in canonical else f"//{canonical}")
        host = (parsed.hostname or "").rstrip(".")
        if not host:
            return [canonical]
        scheme = (parsed.scheme or "https").lower()
        hx_scheme = "hxxps" if scheme == "https" else "hxxp"
        rest = urllib.parse.urlunsplit(("", parsed.netloc.replace(host, host.replace(".", "[.]")),
                                        parsed.path or "", parsed.query or "", ""))
        variants = [canonical, f"{hx_scheme}:{rest}", f"{hx_scheme}[:]{rest}",
                    f"{scheme}[:]{rest}"]
        return list(dict.fromkeys(variants))[:5]
    return [canonical]


def classify_canonical_ioc(value: str) -> str:
    """Return domain/ip/url/hash/'' for a canonical candidate."""
    value = (value or "").strip()
    if not value:
        return ""
    if is_ip(value):
        return "ip"
    if is_url(value):
        return "url"
    if get_hash_type(value) in {"md5", "sha1", "sha256"}:
        return "hash"
    if is_domain(value):
        return "domain"
    return ""


def _exact_ioc_search_kind(value: str) -> str:
    raw = (value or "").strip()
    if not raw:
        return ""
    canonical = refang_value(raw) if is_defanged(raw) else raw
    kind = classify_canonical_ioc(canonical)
    if kind:
        return kind
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", canonical, re.IGNORECASE):
        return "cve"
    return ""


def _text_contains_exact_ioc(text: str, value: str) -> bool:
    """Exact IOC containment for article providers.

    This intentionally avoids keyword token matching: IP/domain lookups must
    not match partial labels such as "100", "10", or "dns".
    """
    canonical = refang_value(value) if is_defanged(value) else (value or "").strip()
    kind = _exact_ioc_search_kind(canonical)
    if not kind:
        return False
    haystack = refang_value(str(text or "")).lower()
    needle = canonical.lower()
    if kind == "ip":
        pattern = rf"(?<![0-9A-Fa-f:.]){re.escape(needle)}(?![0-9A-Fa-f:.])"
    elif kind == "domain":
        pattern = rf"(?<![A-Za-z0-9_.-]){re.escape(needle.rstrip('.'))}(?![A-Za-z0-9_.-])"
    elif kind == "url":
        pattern = rf"(?<![A-Za-z0-9]){re.escape(needle.rstrip('/'))}(?:/)?(?![A-Za-z0-9/?#&=._:-])"
    elif kind == "hash":
        pattern = rf"(?<![A-Fa-f0-9]){re.escape(needle)}(?![A-Fa-f0-9])"
    elif kind == "cve":
        pattern = rf"(?<![A-Za-z0-9-]){re.escape(needle)}(?![A-Za-z0-9-])"
    else:
        return False
    return bool(re.search(pattern, haystack, re.IGNORECASE))


def _report_contains_exact_ioc(report: Dict[str, Any], value: str) -> bool:
    if not isinstance(report, dict):
        return False
    canonical = refang_value(value) if is_defanged(value) else (value or "").strip()
    kind = _exact_ioc_search_kind(canonical)
    if not kind:
        return False
    iocs = report.get("extracted_iocs") if isinstance(report.get("extracted_iocs"), dict) else {}
    keys = {
        "domain": ("domains",),
        "ip": ("ips", "ipv4", "ipv6"),
        "url": ("urls",),
        "hash": ("hashes", "md5", "sha1", "sha256", "sha3_384", "sha512"),
        "cve": ("cves",),
    }.get(kind, ())
    canonical_cmp = canonical.lower().rstrip(".") if kind == "domain" else canonical.lower().rstrip("/") if kind == "url" else canonical.lower()
    for key in keys:
        vals = iocs.get(key) if isinstance(iocs, dict) else []
        vals = vals if isinstance(vals, list) else ([vals] if vals else [])
        for val in vals:
            normalized = refang_value(str(val or "")).lower()
            if kind == "domain":
                normalized = normalized.rstrip(".")
            elif kind == "url":
                normalized = normalized.rstrip("/")
            if normalized == canonical_cmp:
                return True
    fallback_text = "\n".join(str(report.get(key) or "") for key in ("title", "report_names", "original_urls", "raw"))
    return _text_contains_exact_ioc(fallback_text, canonical)


MALWARE_NEWS_BASE = "https://malware.news"
MALWARE_NEWS_UA = "Mozilla/5.0 (compatible; MANTIS-CTI/1.0; passive research client)"
# Verified live category map (categories.json).
MALWARE_NEWS_CATEGORIES = {8: "Malware News", 10: "Malware Analysis", 11: "Forensics",
                           9: "Mirai Botnet", 1: "Uncategorized"}
_MALWARE_NEWS_CACHE: Dict[str, Any] = {}
_MALWARE_NEWS_CACHE_TTL = {"search": 1800, "topic": 21600}

def _malware_news_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _MALWARE_NEWS_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _MALWARE_NEWS_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _malware_news_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_MALWARE_NEWS_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _MALWARE_NEWS_CACHE.pop(next(iter(_MALWARE_NEWS_CACHE)), None)
        try:
            _MALWARE_NEWS_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _malware_news_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))

_RATE_PAUSES: Dict[str, Any] = {}


def _rate_limited(answer: Any) -> bool:
    return isinstance(answer, dict) and "429" in str(answer.get("error") or "")


def _paused(provider: str, key: str = "") -> Any:
    """The last rate limit error of a provider for this key. A new request would only be refused again."""
    return _store_get(_RATE_PAUSES, f"{provider}:{_key_owner(key)}")


def _pause(provider: str, key: str, answer: Any, seconds: int = 60) -> Any:
    if _rate_limited(answer):
        _store_set(_RATE_PAUSES, f"{provider}:{_key_owner(key)}", dict(answer), seconds)
    return answer


def _malware_news_get(path: str, params: Dict[str, Any] = None, timeout: int = 20) -> Any:
    """Read-only Discourse GET helper (search.json, topic .json). No
    write/post/reply/like endpoints exist here; only GET is ever issued."""
    try:
        resp = requests.get(f"{MALWARE_NEWS_BASE}{path}", headers={"User-Agent": MALWARE_NEWS_UA,
                            "Accept": "application/json"}, params=params or {}, timeout=timeout)
        if resp.status_code == 200:
            try:
                return resp.json()
            except ValueError:
                return {"error": "Malware.News returned a malformed response"}
        if resp.status_code in {401, 403}:
            return {"error": "Malware.News access denied (HTTP {})".format(resp.status_code)}
        if resp.status_code == 404:
            return {"error": "The Malware.News page does not exist (HTTP 404)"}
        if resp.status_code == 429:
            return {"error": "Malware.News rate limit exceeded (HTTP 429)"}
        if 500 <= resp.status_code < 600:
            return {"error": f"Malware.News provider error (HTTP {resp.status_code})"}
        return {"error": f"Malware.News request failed (HTTP {resp.status_code})"}
    except requests.exceptions.Timeout:
        return {"error": "Malware.News request timeout"}
    except Exception:
        return {"error": "Malware.News connection failed"}

def _malware_news_strip(text: str) -> str:
    cleaned = html.unescape(re.sub(r"<[^>]+>", " ", str(text or "")))
    return re.sub(r"\s+", " ", cleaned).strip()

def _malware_news_topic_url(topic_id: Any, slug: str = "") -> str:
    try:
        tid = int(topic_id)
    except (TypeError, ValueError):
        return ""
    if slug and re.match(r"^[A-Za-z0-9_\-]+$", slug):
        return f"https://malware.news/t/{slug}/{tid}"
    return f"https://malware.news/t/{tid}"

def extract_malware_news_iocs(text: str) -> Dict[str, Any]:
    """Analyst-triggered pivots only; a mention proves nothing malicious.

    Recognizes canonical and common defanged forms. Returns canonical values
    in the plain lists plus a details list preserving each observed form:
    {type, value, observed_value, defanged}.
    """
    found: Dict[str, Any] = {"domains": [], "ips": [], "urls": [],
                             "hashes": [], "cves": [], "details": []}
    if not isinstance(text, str) or not text:
        return found
    seen_canonical = set()

    def record(ioc_type: str, observed: str, canonical: str) -> None:
        key = (ioc_type, canonical)
        if canonical and key not in seen_canonical:
            seen_canonical.add(key)
            found[{"domain": "domains", "ip": "ips", "url": "urls",
                   "hash": "hashes", "cve": "cves"}[ioc_type]].append(canonical)
            found["details"].append({"type": ioc_type, "value": canonical,
                                     "observed_value": observed,
                                     "defanged": observed != canonical})

    for match in re.finditer(r"\b(?:CVE-\d{4}-\d{4,7})\b", text, re.IGNORECASE):
        record("cve", match.group(0), match.group(0).upper())
    for match in re.finditer(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b", text):
        record("hash", match.group(0), match.group(0).lower())
    for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        candidate = match.group(0)
        try:
            if isinstance(ipaddress.ip_address(candidate), ipaddress.IPv4Address):
                record("ip", candidate, candidate)
        except ValueError:
            continue
    # Defanged IPv4: 1[.]2[.]3[.]4, 1(.)2(.)3(.)4, 1[dot]2[dot]3[dot]4 ...
    octet = r"\d{1,3}"
    sep = r"(?:\.|\[\.\] |\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\})".replace(" ", "")
    for match in re.finditer(rf"\b{octet}(?:{sep}{octet}){{3}}\b", text, re.IGNORECASE):
        observed = match.group(0)
        if not is_defanged(observed):
            continue
        canonical = refang_value(observed)
        try:
            if isinstance(ipaddress.ip_address(canonical), ipaddress.IPv4Address):
                record("ip", observed, canonical)
        except ValueError:
            continue
    for match in re.finditer(r"(?:https?|hxxps?)[:]?//[^\s)\"'<>`]+", text, re.IGNORECASE):
        observed = match.group(0).rstrip(".,;:!?")
        canonical = refang_value(observed)
        if not is_url(canonical):
            continue
        record("url", observed, canonical)
        host = urllib.parse.urlsplit(canonical).hostname or ""
        host = host.strip().lower()
        if host and not host.endswith("malware.news"):
            if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
                record("ip", observed, host)
            elif "." in host:
                record("domain", observed, host.lstrip("."))
    for match in re.finditer(r"(?<![A-Za-z0-9@_./:-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?![A-Za-z0-9_./:-])", text):
        candidate = match.group(0).strip().lower().rstrip(".")
        if candidate.endswith("malware.news"):
            continue
        if "@" in text[max(0, match.start() - 1):match.end() + 1]:
            continue
        record("domain", match.group(0), candidate)
    # Defanged domains: example[.]com, example(.)com, example[dot]com ...
    for match in re.finditer(r"[A-Za-z0-9_.\-\[\]\(\)\{\}]*?(?:" + DEFANG_DOT_ALTERNATIVE + r")[A-Za-z0-9_.\-\[\]\(\)\{\}]*", text, re.IGNORECASE):
        observed = match.group(0).strip(".,;:!?()[]{} \t")
        if not observed or not is_defanged(observed):
            continue
        canonical = refang_value(observed).lower().rstrip(".")
        if is_domain(canonical) and not canonical.endswith("malware.news"):
            record("domain", observed, canonical)
    for key in ("domains", "ips", "urls", "hashes", "cves"):
        found[key] = found[key][:25]
    found["details"] = found["details"][:60]
    return found

def normalize_malware_news_result(topic: Dict[str, Any], post: Dict[str, Any],
                                  query: str, query_type: str = "all",
                                  category_names: Dict[int, str] = None) -> Dict[str, Any]:
    topic = topic if isinstance(topic, dict) else {}
    post = post if isinstance(post, dict) else {}
    topic_id = topic.get("id") if isinstance(topic.get("id"), int) else post.get("topic_id")
    title = str(topic.get("title") or "") or _malware_news_strip(topic.get("fancy_title"))
    excerpt = _malware_news_strip(post.get("blurb") or "")
    category_id = topic.get("category_id")
    category = (category_names or {}).get(category_id) or MALWARE_NEWS_CATEGORIES.get(category_id) or (f"Category {category_id}" if isinstance(category_id, int) else "")
    # Discourse sends tags as names or, in newer versions, as objects.
    tags = [str(tag.get("name") or "") if isinstance(tag, dict) else str(tag or "") for tag in topic.get("tags") or []] if isinstance(topic.get("tags"), list) else []
    original = topic.get("featured_link")
    result = {
        "source": "Malware.News",
        "topic_id": topic_id if isinstance(topic_id, int) else None,
        "post_id": post.get("id") if isinstance(post.get("id"), int) else None,
        "post_number": post.get("post_number"),
        "title": title,
        "url": _malware_news_topic_url(topic_id, topic.get("slug") or ""),
        "author": post.get("username") or "",
        "created_at": post.get("created_at") or topic.get("created_at") or "",
        "topic_created_at": topic.get("created_at") or "",
        "category": category,
        "tags": [tag for tag in tags if tag][:30],
        "original_url": original if isinstance(original, str) and re.match(r"https?://", original, re.IGNORECASE) else "",
        "excerpt": excerpt[:2000],
        "match": query,
        "metadata": {"like_count": post.get("like_count"),
                     "posts_count": topic.get("posts_count"),
                     "reply_count": topic.get("reply_count"),
                     "last_posted_at": topic.get("last_posted_at") or ""},
    }
    relationships = []
    anchor = result["url"] or title or f"topic:{topic_id}"
    for domain in extract_malware_news_iocs(f"{title}\n{excerpt}")["domains"]:
        relationships.append({"source": anchor, "relation": "mentions", "target": domain, "target_type": "domain"})
    for ip in extract_malware_news_iocs(f"{title}\n{excerpt}")["ips"]:
        relationships.append({"source": anchor, "relation": "mentions", "target": ip, "target_type": "ip"})
    for url in extract_malware_news_iocs(f"{title}\n{excerpt}")["urls"]:
        if "malware.news" not in url:
            relationships.append({"source": anchor, "relation": "mentions", "target": url, "target_type": "url"})
    for file_hash in extract_malware_news_iocs(f"{title}\n{excerpt}")["hashes"]:
        relationships.append({"source": anchor, "relation": "mentions", "target": file_hash, "target_type": "hash"})
    for cve in extract_malware_news_iocs(f"{title}\n{excerpt}")["cves"]:
        relationships.append({"source": anchor, "relation": "references", "target": cve, "target_type": "cve"})
    # The searched term appears in the text. That is a mention, not an association with the family or actor.
    if query_type in {"malware_family", "threat_actor"} and query:
        haystack = f"{title}\n{excerpt}".lower()
        if query.lower() in haystack:
            relationships.append({"source": anchor, "relation": "mentions", "target": query, "target_type": query_type})
    seen, deduped = set(), []
    for rel in relationships:
        key = (rel["source"], rel["relation"], rel["target"])
        if key not in seen:
            seen.add(key)
            deduped.append(rel)
    result["relationships"] = deduped
    return result

def _malware_news_search_variants(query: str) -> List[str]:
    """Canonical query plus a small controlled set of defanged variants, only
    when the query validates as a domain/IPv4/URL. Plain keywords search once."""
    base = refang_value(query) if is_defanged(query) else (query or "").strip()
    kind = classify_canonical_ioc(base)
    if kind == "domain":
        return defang_search_variants(base.lower().rstrip("."), "domain")
    if kind == "ip":
        return defang_search_variants(base, "ip")
    if kind == "url":
        return defang_search_variants(base, "url")
    return [query]

def _malware_news_check_search(raw: Any) -> Dict[str, Any]:
    """The search answer, or an error. An unexpected answer must not look like an empty result."""
    if _malware_news_is_error(raw):
        return raw
    malformed = {"error": "Malware.News returned a malformed response"}
    if not isinstance(raw, dict) or not ({"posts", "topics", "grouped_search_result"} & set(raw)):
        return malformed
    if any(not isinstance(raw.get(name), (list, type(None))) for name in ("posts", "topics", "categories")):
        return malformed
    grouped = raw.get("grouped_search_result")
    if isinstance(grouped, dict) and grouped.get("error"):
        return {"error": f"Malware.News did not accept the search: {_malware_news_strip(grouped['error'])[:200]}"}
    return raw

def query_malware_news(query: str, query_type: str = "all") -> Dict[str, Any]:
    query = (query or "").strip()
    if not query:
        return {"error": "Empty Malware.News query"}
    query_type = (query_type or "all").strip().lower() or "all"
    canonical = refang_value(query) if is_defanged(query) else query
    variants = _malware_news_search_variants(query)
    cache_key = f"malware_news:search:{canonical.lower()}:{query_type}"
    cached = _malware_news_cache_get(cache_key)
    if cached is not None:
        return cached

    paused = _paused("malware_news")
    if paused:
        return paused
    # The first spelling goes alone. After a rate limit the others would only be refused as well.
    raws: Dict[str, Any] = {variants[0]: _pause("malware_news", "", _malware_news_get("/search.json", {"q": variants[0]}))}
    if len(variants) > 1 and not _rate_limited(raws[variants[0]]):
        with ThreadPoolExecutor(max_workers=min(len(variants), 5)) as executor:
            futures = {variant: executor.submit(_malware_news_get, "/search.json", {"q": variant})
                       for variant in variants[1:]}
            for variant, future in futures.items():
                try:
                    raws[variant] = future.result()
                except Exception as exc:
                    logging.getLogger("mantis.malware_news").warning("Malware.News search failed: %s", type(exc).__name__)
                    raws[variant] = {"error": "Malware.News search failed"}

    topics: Dict[int, Dict[str, Any]] = {}
    category_names: Dict[int, str] = {}
    hits: List[tuple] = []
    first_term, errors, more_available = "", [], False
    for variant in variants:
        if variant not in raws:
            continue
        raw = _malware_news_check_search(raws[variant])
        if _malware_news_is_error(raw):
            errors.append(raw)
            continue
        grouped = raw.get("grouped_search_result") if isinstance(raw.get("grouped_search_result"), dict) else {}
        first_term = first_term or str(grouped.get("term") or "")
        more_available = more_available or bool(grouped.get("more_posts") or grouped.get("more_full_page_results"))
        for category in raw.get("categories") or []:
            if isinstance(category, dict) and category.get("name"):
                category_names.setdefault(category.get("id"), str(category["name"]))
        for topic in raw.get("topics") or []:
            if isinstance(topic, dict) and isinstance(topic.get("id"), int):
                topics.setdefault(topic["id"], topic)
        hits.extend((variant, post) for post in raw.get("posts") or [] if isinstance(post, dict))

    # One entry per topic, in the order of the provider. The exact check comes first, because each variant has its own excerpt.
    exact_ioc_search = bool(_exact_ioc_search_kind(canonical))
    found: Dict[Any, Dict[str, Any]] = {}
    posts_seen, left_out = set(), set()
    for variant, post in hits:
        topic_id = post.get("topic_id")
        key = topic_id if isinstance(topic_id, int) else f"post-{post.get('id')}"
        entry = normalize_malware_news_result(topics.get(topic_id, {}), post, canonical, query_type, category_names)
        if not (entry["title"] or entry["excerpt"] or entry["topic_id"] is not None):
            continue
        if exact_ioc_search and not _text_contains_exact_ioc(f"{entry['title']}\n{entry['excerpt']}", canonical):
            left_out.add(key)
            continue
        new_post = (key, post.get("id")) not in posts_seen
        posts_seen.add((key, post.get("id")))
        if key in found:
            found[key]["matching_posts"] += new_post
            if variant not in found[key]["matched_variants"]:
                found[key]["matched_variants"].append(variant)
            continue
        entry.update({"search_value": canonical, "matched_variant": variant, "match": variant, "matched_variants": [variant], "matching_posts": 1,
                      "match_context": "canonical" if variant == canonical else "defanged"})
        # Backward-compatible flat fields used by older cards.
        entry.update({"topic_url": entry["url"], "snippet": entry["excerpt"], "date": entry["created_at"], "username": entry["author"]})
        found[key] = entry

    results = list(found.values())
    if errors and not results:
        return errors[0]
    left_out -= set(found)
    notes = []
    if errors:
        notes.append(f"{len(errors)} of {len(variants)} spellings of this indicator could not be searched, so articles can be missing.")
    if left_out:
        notes.append(f"{len(left_out)} more search {'hit does' if len(left_out) == 1 else 'hits do'} not show the exact indicator in the title or excerpt and {'is' if len(left_out) == 1 else 'are'} not listed.")
    if more_available:
        notes.append("Malware.News reports more matches than it returned. MANTIS loads only the first answer.")
    result = {
        "query": first_term or canonical,
        "search_value": canonical,
        "total": len(results),
        "data": results,
        "query_type": query_type,
    }
    if notes:
        result["note"] = " ".join(notes)
    if not results:
        result["lookup_status"] = "no_records"
    if not errors:  # an incomplete answer is searched again next time
        _malware_news_cache_set(cache_key, result, _MALWARE_NEWS_CACHE_TTL["search"])
    return result

def query_malware_news_topic(topic_id: int, slug: str = "") -> Dict[str, Any]:
    """Lazy topic enrichment: metadata, content excerpt, original sources,
    related topics. Full article bodies are never bulk-fetched."""
    try:
        tid = int(topic_id)
    except (TypeError, ValueError):
        return {"error": "Invalid Malware.News topic ID"}
    if tid <= 0:
        return {"error": "Invalid Malware.News topic ID"}
    slug = (slug or "").strip()
    if slug and not re.match(r"^[A-Za-z0-9_\-]+$", slug):
        slug = ""
    cache_key = f"malware_news:topic:{tid}"
    cached = _malware_news_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _malware_news_get(f"/t/{slug}/{tid}.json" if slug else f"/t/{tid}.json")
    if _malware_news_is_error(raw):
        return raw
    if not isinstance(raw, dict):
        return {"error": "Malware.News returned a malformed response"}
    posts = ((raw.get("post_stream") or {}) if isinstance(raw.get("post_stream"), dict) else {}).get("posts") or []
    first = next((p for p in posts if isinstance(p, dict)), {})
    cooked_html = first.get("cooked") or ""
    cooked = _malware_news_strip(cooked_html)
    hrefs = [u for u in dict.fromkeys(re.findall(r'href="(https?://[^"]+)"', cooked_html)) if "malware.news" not in u]
    original_sources = []
    for entry in (first.get("link_counts") or []):
        if not isinstance(entry, dict):
            continue
        url = str(entry.get("url") or "")
        if url.startswith("http") and "malware.news" not in url and url not in original_sources:
            original_sources.append(url)
    related = []
    for entry in (raw.get("suggested_topics") or []):
        if not isinstance(entry, dict):
            continue
        sid = entry.get("id") if isinstance(entry.get("id"), int) else None
        if sid is None:
            continue
        related.append({"topic_id": sid, "title": entry.get("title") or entry.get("fancy_title") or "",
                        "url": _malware_news_topic_url(sid, entry.get("slug") or "")})
    iocs = extract_malware_news_iocs(f"{raw.get('title') or ''}\n{cooked}\n" + "\n".join(hrefs))
    for href in hrefs:
        if href not in iocs["urls"]:
            iocs["urls"].append(href)
    anchor = _malware_news_topic_url(tid, raw.get("slug") or slug)
    relationships = []
    for kind, relation, target_type in (("domains", "mentions", "domain"), ("ips", "mentions", "ip"),
                                        ("urls", "mentions", "url"), ("hashes", "mentions", "hash"),
                                        ("cves", "references", "cve")):
        for value in iocs[kind]:
            if kind == "urls" and "malware.news" in value:
                continue
            relationships.append({"source": anchor, "relation": relation, "target": value, "target_type": target_type})
    result = {
        "source": "Malware.News",
        "topic_id": tid,
        "title": raw.get("title") or raw.get("fancy_title") or "",
        "url": anchor,
        "author": first.get("username") or "",
        "created_at": first.get("created_at") or raw.get("created_at") or "",
        "category": MALWARE_NEWS_CATEGORIES.get(raw.get("category_id"), ""),
        "tags": raw.get("tags") if isinstance(raw.get("tags"), list) else [],
        "reply_count": raw.get("reply_count"),
        "views": raw.get("views"),
        "excerpt": cooked[:4000],
        "original_sources": original_sources[:10],
        "related": related[:10],
        "iocs": iocs,
        "relationships": relationships,
    }
    _malware_news_cache_set(cache_key, result, _MALWARE_NEWS_CACHE_TTL["topic"])
    return result

MALSHARE_API_BASE = "https://malshare.com/api.php"
# Explicit passive action allowlist (verified against malshare.com/doc.php).
# POST is only ever used for hashlookup (existing-hash database search).
MALSHARE_ALLOWED_ACTIONS = {"details", "hashlookup", "search", "type", "gettypes",
                            "getlist", "getlistraw", "getsources", "getsourcesraw",
                            "getfilenames", "getlimit"}
MALSHARE_POST_ACTIONS = {"hashlookup"}
# Actively prohibited: sample upload, URL download/crawling tasks, and raw
# sample download. No zero-result/error path may fall back to these.
MALSHARE_BLOCKED_ACTIONS = {"upload", "download_url", "download_url_check", "getfile"}
_MALSHARE_CACHE: Dict[str, Any] = {}
_MALSHARE_CACHE_TTL = {"hit": 43200, "miss": 7200, "search": 1800, "types": 86400, "feed": 3600}

def _malshare_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _MALSHARE_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _MALSHARE_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _malshare_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_MALSHARE_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _MALSHARE_CACHE.pop(next(iter(_MALSHARE_CACHE)), None)
        try:
            _MALSHARE_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _malshare_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))

def _malshare_saved(key: str) -> Any:
    """An answer from the cache, marked as such, or None."""
    cached = _malshare_cache_get(key) or _load_answer(_MALSHARE_CACHE, key)
    return {**cached, "from_cache": True} if isinstance(cached, dict) else None

def _malshare_keep(key: str, result: Dict[str, Any], kind: str) -> Dict[str, Any]:
    result = {**result, "collected_at": _utc_now()}
    _malshare_cache_set(key, result, _MALSHARE_CACHE_TTL[kind])
    _save_answer(key, result, _MALSHARE_CACHE_TTL[kind])
    return result

_MALSHARE_NONE = {"source": "MalShare", "lookup_status": "no_records", "note": "MalShare has no matching record. This does not show that the file is benign."}

def _malshare_problem(status: int, text: str) -> Dict[str, Any]:
    """MalShare documents no error format. It answers an unknown key with HTTP 400 and plain text. The text is never passed on, because it can repeat the request."""
    lowered = (text or "")[:500].lower()
    if status == 429 or re.search(r"(request|rate|daily|over)[ -]*limit|limit (reached|exceeded)|quota", lowered):
        return {"error": "MalShare request limit reached (HTTP 429)", "http_status": 429}
    if status in {401, 403} or "api_key" in lowered or "api key" in lowered or "not activated" in lowered:
        return {"error": f"MalShare did not accept the API key (HTTP {status})", "http_status": 403 if status == 403 else 401}
    if status == 404 or "not found" in lowered or "no results" in lowered:
        return dict(_MALSHARE_NONE)
    if status in {400, 422}:
        return {"error": f"MalShare rejected the request as invalid (HTTP {status})", "http_status": 400}
    return {"error": f"MalShare provider error (HTTP {status})", "http_status": 502}

def _malshare_call(action: str, api_key: str, params: Dict[str, Any] = None,
                   hashes: List[str] = None, timeout: int = 20) -> Any:
    """Single gateway for MalShare API access. Only allowlisted passive
    actions are reachable; upload/download_url/getfile are denied even if
    requested. The API key travels in request params per official docs and
    is never logged or echoed in errors/results."""
    action = (action or "").strip().lower()
    if action in MALSHARE_BLOCKED_ACTIONS:
        return {"error": f"MalShare action denied (passive-only integration): {action}"}
    if action not in MALSHARE_ALLOWED_ACTIONS:
        return {"error": f"MalShare action not allowlisted (passive-only integration): {action or 'empty'}"}
    if not api_key:
        return {"error": "No MalShare API key"}
    query = {"api_key": api_key, "action": action}
    query.update(params or {})
    # A refused key and quota are remembered for a short time, so that one batch does not repeat the refused request.
    pause = "malshare:limit:" + hashlib.sha256(api_key.encode()).hexdigest()[:16]
    if _malshare_cache_get(pause):
        return _malshare_problem(429, "")
    try:
        if action in MALSHARE_POST_ACTIONS:
            # Documented bulk hash database search (existing hashes only).
            resp = requests.post(MALSHARE_API_BASE, params=query,
                                 data={"hashes": hashes or []}, timeout=timeout)
        else:
            if hashes:
                return {"error": f"MalShare action does not accept a hash list: {action}"}
            resp = requests.get(MALSHARE_API_BASE, params=query, timeout=timeout)
    except requests.exceptions.Timeout:
        return {"error": "MalShare request timeout", "http_status": 504}
    except requests.exceptions.RequestException as exc:
        # The text of the exception contains the address with the API key.
        logger.warning("MalShare request failed: %s", type(exc).__name__)
        return {"error": "MalShare could not be reached (connection failed)", "http_status": 502}
    text = (resp.text or "").strip()
    try:
        body = resp.json()
    except ValueError:
        body = None
    message = next((str(body[k]) for k in ("ERROR", "error") if body.get(k)), "") if isinstance(body, dict) else ""
    if resp.status_code != 200 or message or (body is None and re.match(r"(?i)error\b|(sample )?not found\b|user specified in", text)):
        problem = _malshare_problem(resp.status_code, message or text)
        if problem.get("http_status") == 429:
            _malshare_cache_set(pause, True, 300)
        return problem
    if body is not None:
        return body
    if "json" in str(getattr(resp, "headers", {}).get("Content-Type") or "").lower() or re.match(r"(?i)<!doctype|<html", text):
        return {"error": "MalShare returned an unexpected response", "http_status": 502}
    return {"text": text}

def _malshare_detail_record(data: Any) -> Dict[str, Any]:
    if isinstance(data, list):
        data = data[0] if data else None
    return data if isinstance(data, dict) else {}

def _malshare_values(value: Any) -> List[str]:
    """Text values of a field that can be a list, one value or missing."""
    items = value if isinstance(value, list) else [value]
    return list(dict.fromkeys(str(v).strip() for v in items if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip()))

# Response names in lower case. MalShare documents no field names, so further fields stay in the raw record.
_MALSHARE_FIELDS = {"md5": "md5", "sha1": "sha1", "sha256": "sha256", "ssdeep": "ssdeep", "f_type": "file_type", "file_type": "file_type", "type": "file_type"}

def normalize_malshare_sample(data: Any, query: str = "") -> Dict[str, Any]:
    record = _malshare_detail_record(data)
    low = {str(k).lower(): v for k, v in record.items()}
    sample: Dict[str, Any] = {"md5": "", "sha1": "", "sha256": "", "ssdeep": "", "filename": "", "file_type": "", "sample_source": ""}
    for name, target in _MALSHARE_FIELDS.items():
        if not sample[target] and isinstance(low.get(name), str):
            sample[target] = low[name].strip()
    for algo in ("md5", "sha1", "sha256"):
        sample[algo] = sample[algo].lower() if get_hash_type(sample[algo]) == algo else ""
    sample["filenames"] = list(dict.fromkeys(v for k in ("filename", "file_name", "filenames", "file_names") for v in _malshare_values(low.get(k))))[:100]
    sample["sources"] = list(dict.fromkeys(v for k in ("sources", "source") for v in _malshare_values(low.get(k))))[:100]
    added = low.get("added")
    if isinstance(added, (int, str)) and not isinstance(added, bool) and str(added).strip():
        sample["added"] = str(added).strip()
    sample["filename"] = next(iter(sample["filenames"]), "")
    sample["sample_source"] = next(iter(sample["sources"]), "")
    anchor = sample["md5"] or sample["sha1"] or sample["sha256"] or query
    pairs = [("has_hash", sample[a], "hash") for a in ("md5", "sha1", "sha256")]
    pairs += [("named_as", sample["filename"], "filename"), ("observed_from", sample["sample_source"], "source"), ("classified_as_file_type", sample["file_type"], "file_type")]
    return {"source": "MalShare", "query": query, "sample": sample, "metadata": {"raw": record},
            "relationships": [{"source": anchor, "relation": r, "target": t, "target_type": k} for r, t, k in pairs if anchor and t]}

def query_malshare_hash(hash_val: str, api_key: str) -> Dict[str, Any]:
    """Stored file details of one hash. One request; nothing is downloaded."""
    file_hash = (hash_val or "").strip().lower()
    kind = get_hash_type(file_hash)
    if kind not in {"md5", "sha1", "sha256"}:
        return {"lookup_status": "not_applicable", "note": "MalShare looks up MD5, SHA-1 and SHA-256 hashes."}
    if not (api_key or "").strip():
        return {"error": "No MalShare API key"}
    cache_key = f"malshare:details:{file_hash}:{_key_owner(api_key.strip())}"
    cached = _malshare_saved(cache_key)
    if cached:
        return cached
    raw = _malshare_call("details", api_key.strip(), {"hash": file_hash})
    if _malshare_is_error(raw):
        return raw
    if isinstance(raw, dict) and raw.get("lookup_status") or raw in ([], {}, {"text": ""}):
        return _malshare_keep(cache_key, _MALSHARE_NONE, "miss")
    samples = [normalize_malshare_sample(r, file_hash) for r in (raw if isinstance(raw, list) else [raw]) if isinstance(r, dict)]
    samples = [n for n in samples if n["sample"]["md5"] or n["sample"]["sha1"] or n["sample"]["sha256"]]
    if not samples:
        return {"error": "MalShare returned an unexpected response", "http_status": 502}
    exact = [n for n in samples if n["sample"][kind] == file_hash]
    unstated = [n for n in samples if not n["sample"][kind]]
    if not exact and not unstated:
        return {"error": "MalShare returned an unexpected response: the record belongs to another hash", "http_status": 502}
    normalized = (exact or unstated)[0]
    normalized["match"] = {"algorithm": kind, "exact": bool(exact), "records": len(samples)}
    result = {"source": "MalShare", "data": [{**normalized["sample"], "hash": file_hash, "hash_algorithm": kind}], "normalized": normalized}
    return _malshare_keep(cache_key, result, "hit")


def _malshare_match_reason(line: str, keyword: str) -> str:
    lowered = (line or "").strip().lower()
    if re.match(r"^[a-f0-9]{32}$|^[a-f0-9]{40}$|^[a-f0-9]{64}$|^[a-f0-9]{128}$", lowered):
        return "hash"
    if keyword and keyword.lower() in lowered:
        return "filename" if re.search(r"\.[a-z0-9]{1,5}$", lowered) or "/" in lowered or "\\" in lowered else "source"
    return "source"

def _malshare_records(raw: Any, keyword: str) -> List[Dict[str, Any]]:
    """Records of a search. The format is documented as raw data: JSON records or one value in each line."""
    if isinstance(raw, dict) and "text" in raw:
        raw = [line.strip() for line in raw["text"].split("\n") if line.strip() and line.strip() not in {"[]", "{}"}]
    results = []
    for item in raw if isinstance(raw, list) else [raw]:
        if isinstance(item, dict):
            sample = normalize_malshare_sample(item, keyword)["sample"]
            value = sample["sha256"] or sample["sha1"] or sample["md5"]
            if value:
                texts = [("filename", sample["filenames"]), ("source", sample["sources"]), ("hash", [sample["md5"], sample["sha1"], sample["sha256"]])]
                results.append({"value": value, "match": next((name for name, values in texts if any(keyword.lower() in v.lower() for v in values)), "other"), "sample": sample})
        elif str(item or "").strip():
            results.append({"value": str(item).strip()[:2000], "match": _malshare_match_reason(str(item), keyword)})
    return results

def query_malshare_search(keyword: str, api_key: str) -> Dict[str, Any]:
    keyword = (keyword or "").strip()
    if not keyword:
        return {"error": "Empty MalShare search"}
    cache_key = f"malshare:search:{keyword.lower()}:{_key_owner((api_key or '').strip())}"
    cached = _malshare_saved(cache_key)
    if cached:
        return cached
    raw = _malshare_call("search", api_key, {"query": keyword})
    if _malshare_is_error(raw):
        return raw
    results = [] if isinstance(raw, dict) and raw.get("lookup_status") else _malshare_records(raw, keyword)
    if not results:
        return _malshare_keep(cache_key, _MALSHARE_NONE, "miss")
    return _malshare_keep(cache_key, {"source": "MalShare", "query": keyword, "total": len(results), "results": results[:100]}, "search")

def query_malshare_type(file_type: str, api_key: str) -> Dict[str, Any]:
    """Documented type action: hashes of a file type from the past 24 hours."""
    file_type = (file_type or "").strip()
    if not re.match(r"^[A-Za-z0-9_.\-]{1,40}$", file_type):
        return {"lookup_status": "not_applicable", "note": "This is not a file type name that MalShare accepts."}
    cache_key = f"malshare:type:{file_type.lower()}:{_key_owner((api_key or '').strip())}"
    cached = _malshare_saved(cache_key)
    if cached:
        return cached
    raw = _malshare_call("type", api_key, {"type": file_type})
    if _malshare_is_error(raw):
        return raw
    results = [] if isinstance(raw, dict) and raw.get("lookup_status") else [{**r, "match": "file_type"} for r in _malshare_records(raw, file_type) if "sample" in r or r["match"] == "hash"]
    if not results:
        return _malshare_keep(cache_key, _MALSHARE_NONE, "miss")
    return _malshare_keep(cache_key, {"source": "MalShare", "file_type": file_type, "total": len(results), "results": results[:100]}, "search")


def query_malshare_limit(api_key: str) -> Dict[str, Any]:
    """Documented getlimit action. Never cached. Values that MalShare does not state stay empty."""
    if not api_key:
        return {"error": "No MalShare API key"}
    raw = _malshare_call("getlimit", api_key)
    if _malshare_is_error(raw):
        return raw
    limit = remaining = None
    if isinstance(raw, dict):
        text = str(raw.get("text") or "")
        low = {str(k).lower(): v for k, v in raw.items()}
        def number(name: str) -> Optional[int]:
            found = re.fullmatch(r"\d+", str(low.get(name, "")).strip()) or re.search(rf"(?i)\b{name}\b\D{{0,20}}(\d+)", text)
            return int(found.group(found.lastindex or 0)) if found else None
        limit, remaining = number("limit"), number("remaining")
    if limit is None and remaining is None:
        return {"error": "MalShare returned an unexpected response", "http_status": 502}
    return {"source": "MalShare", "quota": {"limit": limit, "remaining": remaining}, "collected_at": _utc_now()}

def query_malshare_feed(feed: str, api_key: str) -> Dict[str, Any]:
    """Backend-ready recent-24h feeds (getlist/getsources/getfilenames).
    Not called during normal lookups; reserved for a future feed feature."""
    feed = (feed or "").strip().lower()
    actions = {"list": "getlist", "sources": "getsources", "filenames": "getfilenames"}
    if feed not in actions:
        return {"error": f"Unknown MalShare feed: {feed or 'empty'} (list/sources/filenames)"}
    cache_key = f"malshare:feed:{feed}"
    cached = _malshare_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _malshare_call(actions[feed], api_key)
    if _malshare_is_error(raw) or isinstance(raw, dict) and raw.get("lookup_status"):
        return raw
    if isinstance(raw, dict) and "text" in raw:
        items = [line.strip() for line in raw["text"].split("\n") if line.strip()]
        result = {"source": "MalShare", "feed": feed, "total": len(items), "items": items[:500]}
    else:
        items = raw if isinstance(raw, list) else [raw]
        result = {"source": "MalShare", "feed": feed, "total": len(items), "items": items[:500]}
    _malshare_cache_set(cache_key, result, _MALSHARE_CACHE_TTL["feed"])
    return result

def query_vt(indicator: str, i_type: str, api_key: str, compact: bool = False) -> Dict[str, Any]:
    """`compact` is for Infra Search: no comments, because nothing there reads them, and a section that failed is named."""
    if not api_key:
        return {"error": "No API Key provided"}

    vt_indicator = vt_url_id(indicator) if i_type == "url" else indicator
        
    endpoints = {
        'domain': f"https://www.virustotal.com/api/v3/domains/{indicator}",
        'ip': f"https://www.virustotal.com/api/v3/ip_addresses/{indicator}",
        'hash': f"https://www.virustotal.com/api/v3/files/{indicator}",
        'url': f"https://www.virustotal.com/api/v3/urls/{vt_indicator}",
    }
    
    url = endpoints.get(i_type)
    if not url: return {"error": "Invalid indicator type"}

    from enterprise_gti import take_assessment, tool_header
    headers = {'x-apikey': api_key, **tool_header(api_key)}
    try:
        resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            result = take_assessment(resp.json())
            try:
                sub_endpoints = {} if compact else {"comments": f"{url}/comments?limit=10"}
                if i_type in ("ip", "domain"):
                    sub_endpoints["historical_ssl_certificates"] = f"{url}/historical_ssl_certificates?limit=10"
                if i_type == "ip":
                    sub_endpoints["scanning_technologies"] = f"{url}/scanning_technologies?limit=25"

                def _fetch_sub(item):
                    rel_name, rel_url = item
                    try:
                        r = requests.get(rel_url, headers=headers, timeout=8)
                        if r.status_code == 200:
                            body = r.json()
                            return rel_name, body.get('data', []), {"cursor": (body.get("meta") or {}).get("cursor") or ""}
                        return rel_name, [], {"error": _VT_ERROR_TEXT.get(_VT_ERROR_CODES.get(r.status_code), f"Status {r.status_code}"), **(_vt_refusal(r) if compact else {})}
                    except Exception:
                        return rel_name, [], {"error": "VirusTotal did not answer."}

                with ThreadPoolExecutor(max_workers=max(1, len(sub_endpoints))) as pool:
                    for rel_name, rel_data, meta in pool.map(_fetch_sub, list(sub_endpoints.items())):
                        if compact and meta.get("error"):
                            result.setdefault("provider_errors", []).append({"section": rel_name.replace("_", " ").capitalize(), "message": meta["error"], "error_code": meta.get("error_code", "")})
                        if 'data' not in result:
                            continue
                        if rel_data:
                            result['data'][rel_name] = rel_data
                        if rel_name == "comments":  # a failed request must not look like "no comments"
                            result['data']['comments_meta'] = meta
            except Exception:
                pass
            return result
        elif resp.status_code == 404:
            return {"error": "Not Found"}
        else:
            return {"error": f"Status {resp.status_code}", **_vt_refusal(resp)}
    except Exception as e:
        return {"error": _failure(e, "VirusTotal")}

def _vt_refusal(resp: Any) -> Dict[str, Any]:
    """The reason of a refused request, see https://docs.virustotal.com/reference/errors. A used-up quota and too many requests both arrive as HTTP 429."""
    try:
        said = str((resp.json().get("error") or {}).get("code") or "")
    except (ValueError, AttributeError):
        said = ""
    code = {401: "auth", 403: "denied", 429: "credits" if said == "QuotaExceededError" else "rate_limit"}.get(resp.status_code, "provider" if resp.status_code >= 500 else "request")
    return {"error_code": code, "http_status": resp.status_code}


_VT_ERROR_CODES = {400: "unsupported", 401: "key", 403: "restricted", 429: "rate_limited"}
_VT_ERROR_TEXT = {
    "unsupported": "VirusTotal does not offer this relationship for this indicator.",
    "key": "VirusTotal did not accept the API key.",
    "restricted": "The VirusTotal API key does not include this relationship.",
    "rate_limited": "The VirusTotal request limit was reached. Please wait a minute.",
}


_VT_RELATIONS: Dict[str, Any] = {}

def query_vt_relation(indicator: str, i_type: str, relation: str, api_key: str = None, limit: int = 40, cursor: str = "") -> Dict[str, Any]:
    """One page of a relationship. `error_code` tells a restricted relationship from a failed request."""
    collection = {"domain": "domains", "ip": "ip_addresses", "hash": "files", "url": "urls"}.get(i_type)
    if not collection or not re.fullmatch(r"[a-z_]+", relation or ""):
        return {"error": "Invalid indicator type or relation"}
    api_key = _provider_key("vt", api_key or "")
    if not api_key:
        return {"error": "No API Key provided", "error_code": "key"}
    owner = _key_owner(api_key)
    saved = f"{owner}:{i_type}:{indicator}:{relation}:{limit}:{cursor}"
    known = _store_get(_VT_RELATIONS, f"{owner}:limit") or _store_get(_VT_RELATIONS, saved)
    if known:
        return known

    vt_indicator = vt_url_id(indicator) if i_type == "url" else urllib.parse.quote(indicator, safe="")
    url = f"https://www.virustotal.com/api/v3/{collection}/{vt_indicator}/{relation}?limit={limit}"
    if cursor:
        url += f"&cursor={urllib.parse.quote(cursor, safe='')}"
    try:
        resp = requests.get(url, headers={'x-apikey': api_key}, timeout=15)
        if resp.status_code == 200:
            from enterprise_gti import take_assessment
            data = take_assessment(resp.json())
            if isinstance(data, dict) and isinstance(data.get("data"), list):
                data["normalized_relations"] = normalize_vt_relation_items(relation, data["data"])
                _store_set(_VT_RELATIONS, saved, data, 1800)
            return data
        if resp.status_code == 404:
            _store_set(_VT_RELATIONS, saved, {"data": [], "normalized_relations": [], "not_found": True}, 600)
            return {"data": [], "normalized_relations": [], "not_found": True}
        code = _VT_ERROR_CODES.get(resp.status_code, "error")
        problem = {"error": _VT_ERROR_TEXT.get(code, f"VirusTotal answered with status {resp.status_code}."), "error_code": code}
        if code == "rate_limited":
            _store_set(_VT_RELATIONS, f"{owner}:limit", problem, 60)
        return problem
    except requests.Timeout:
        return {"error": "VirusTotal did not answer in time.", "error_code": "error"}
    except (requests.RequestException, ValueError):
        return {"error": "VirusTotal could not be reached or sent an unreadable answer.", "error_code": "error"}

GITHUB_API_BASE = "https://api.github.com"
GITHUB_API_VERSION = "2026-03-10"
GITHUB_PAGE_SIZE = 20
GITHUB_MAX_RESULTS = 1000  # GitHub gives no access beyond this
# Explicit read-only allowlist (verified against official GitHub REST docs).
# Only GET retrieval/search is reachable: the helper below never issues
# POST/PUT/PATCH/DELETE, so create/update/delete, push, fork, star, watch,
# follow, workflow/release dispatch and webhook operations are unreachable.
# There is no generic GitHub proxy: unknown paths are denied.
GITHUB_READ_PREFIXES = (
    "/search/repositories", "/search/code", "/search/issues", "/search/users",
    "/search/commits", "/repos/", "/users/", "/orgs/", "/rate_limit",
)
GITHUB_WRITE_MARKERS = (
    "forks", "star", "watch", "follow", "dispatch", "webhook", "gists",
    "collaborator", "invitation", "secret", "deploy-key", "pages/builds",
)
_GITHUB_CACHE: Dict[str, Any] = {}
_GITHUB_CACHE_TTL = {"search": 1800, "repo": 21600, "commits": 3600,
                      "issues": 3600, "releases": 21600, "user": 21600, "org": 21600}

def _github_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _GITHUB_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _GITHUB_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _github_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_GITHUB_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _GITHUB_CACHE.pop(next(iter(_GITHUB_CACHE)), None)
        try:
            _GITHUB_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _github_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))

def _github_token(api_key: str = "") -> str:
    return _provider_key("github", api_key)

def _github_auth_fingerprint(api_key: str = "") -> str:
    token = _github_token(api_key)
    if not token:
        return "public"
    return hashlib.sha256(token.encode("utf-8", errors="ignore")).hexdigest()

def _github_rate_meta(resp: Any) -> Dict[str, Any]:
    try:
        headers = resp.headers
    except Exception:
        return {}
    meta = {}
    for source, dest in (
        ("X-RateLimit-Limit", "limit"),
        ("X-RateLimit-Remaining", "remaining"),
        ("X-RateLimit-Used", "used"),
        ("X-RateLimit-Reset", "reset"),
        ("X-RateLimit-Resource", "resource"),
        ("Retry-After", "retry_after"),
    ):
        value = headers.get(source)
        if value is not None:
            meta[dest] = value
    return meta

def _github_error_text(resp: Any, token: str = "") -> str:
    """GitHub's explanation. For a refused search, the reason is only in the list of errors."""
    try:
        body = resp.json()
        reasons = [str(e["message"]) for e in body.get("errors") or [] if isinstance(e, dict) and e.get("message")]
        text = " ".join(reasons or [str(body.get("message") or "")])[:300].strip()
        return text.replace(token, "[redacted]") if token else text
    except Exception:
        return ""

def _github_get(path: str, api_key: str, params: Dict[str, Any] = None,
                timeout: int = 20, accept: str = "application/vnd.github+json") -> Any:
    """Single gateway for GitHub REST access. GET-only; only allowlisted
    read paths are reachable. The token travels in the Authorization header
    and is never logged or echoed in errors/results."""
    lowered = (path or "").lower().split("?")[0]
    if not lowered.startswith(GITHUB_READ_PREFIXES):
        return {"error": "GitHub endpoint not allowlisted (passive-only integration)"}
    # Only the function part of the path counts. An owner or repository can be named "starlord" or "watchtower".
    names = {"/repos/": 4, "/users/": 3, "/orgs/": 3}
    function = "/".join(lowered.split("/")[next((n for prefix, n in names.items() if lowered.startswith(prefix)), 0):])
    for marker in GITHUB_WRITE_MARKERS:
        if marker in function:
            return {"error": "GitHub write/mutation denied (passive-only integration)"}
    token = _github_token(api_key)
    headers = {"Accept": accept, "X-GitHub-Api-Version": GITHUB_API_VERSION}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    try:
        resp = requests.get(f"{GITHUB_API_BASE}{path}", headers=headers,
                            params=params or {}, timeout=timeout)
        rate_meta = _github_rate_meta(resp)
        if resp.status_code == 200:
            try:
                data = resp.json()
            except ValueError:
                return {"error": "GitHub returned a malformed response"}
            if isinstance(data, dict):
                data["_rate_limit"] = rate_meta
                data["_rate_limit_remaining"] = rate_meta.get("remaining")
            return data
        detail = _github_error_text(resp, token)
        if resp.status_code == 429 or (resp.status_code == 403 and ("rate limit" in detail.lower() or "abuse" in detail.lower()
                                                                    or rate_meta.get("remaining") == "0" or rate_meta.get("retry_after"))):
            # Secondary limits have no counter. GitHub then asks to wait, or for one minute without a stated time.
            primary = rate_meta.get("remaining") == "0"
            return {"error": f"GitHub rate limit exceeded ({'primary' if primary else 'secondary'} limit)", "rate_limit": rate_meta}
        if resp.status_code == 401:
            return {"error": "GitHub authentication failure (HTTP 401): the saved token is invalid or expired. Update it in Settings."}
        if resp.status_code == 403:
            return {"error": f"GitHub denied access (HTTP 403): {detail or 'the token lacks access'}"}
        if resp.status_code == 404:
            return {"error": "Not Found"}
        if resp.status_code == 422:
            return {"error": f"GitHub did not accept the search: {detail or 'unprocessable query'}", "error_code": "validation", "detail": detail}
        if 500 <= resp.status_code < 600:
            return {"error": f"GitHub provider error (HTTP {resp.status_code})"}
        return {"error": f"GitHub request failed (HTTP {resp.status_code})"}
    except requests.exceptions.Timeout:
        return {"error": "GitHub request timeout"}
    except Exception:
        return {"error": "GitHub connection failed"}

def _github_full_name(value: str) -> str:
    match = re.match(r"^\s*([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)\s*$", value or "")
    if not match or match.group(1).lower() in {"http:", "https:"}:
        return ""
    return f"{match.group(1)}/{match.group(2)}"

def _github_search_query(indicator: str, query_type: str) -> str:
    value = (indicator or "").strip()
    qtype = (query_type or "code").strip().lower()
    if not value:
        return value
    if qtype == "yara":
        return f"{value} extension:yar"
    if qtype == "sigma":
        return f"{value} extension:yml"
    if qtype == "filename":
        return f"filename:{value}"
    if qtype == "cve":
        return value.upper() if re.match(r"^cve-\d{4}-\d{4,7}$", value, re.I) else value
    if qtype in {"domain", "ip", "url", "hash"}:
        return f'"{value}"'
    return value

def _github_page_args(per_page: Any, page: Any) -> Tuple[int, int]:
    try:
        per_page = max(1, min(int(per_page or GITHUB_PAGE_SIZE), 100))
    except (TypeError, ValueError):
        per_page = GITHUB_PAGE_SIZE
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    return per_page, page

def _github_search_refusal(term: str, api_key: str, code: bool, per_page: int, page: int) -> Dict[str, Any]:
    """Searches that GitHub would refuse anyway are answered without a request."""
    if code and not _github_token(api_key):
        return {"error": "GitHub code search requires an API key", "missing_key": True}
    if len(term) > 256:
        return {"lookup_status": "not_applicable", "note": "GitHub accepts at most 256 characters in a search."}
    if (page - 1) * per_page >= GITHUB_MAX_RESULTS:
        return {"error": "GitHub gives access to the first 1,000 results of a search only"}
    return {}

def _github_run_search(path: str, api_key: str, query: str, term: str, query_type: str, per_page: int, page: int) -> Dict[str, Any]:
    code = path == "/search/code"
    # text-match media type preserves match fragments/snippets.
    accept = "application/vnd.github.text-match+json" if code else "application/vnd.github+json"
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:{path}:{query_type}:{query}:{per_page}:{page}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    data = _github_get(path, api_key, params={"q": query, "per_page": per_page, "page": page}, accept=accept)
    result = normalize_github_search(data, "code" if code else "repository", query=term)
    if _github_is_error(result):
        return result
    result.update(query_type=query_type, page=page, per_page=per_page)
    if not result["items"] and page == 1:
        if result["incomplete_results"]:
            result.update(lookup_status="unavailable", note="GitHub ran out of time before it found a match. Its records are unknown.")
        else:
            result["lookup_status"] = "no_records"
    if not result["incomplete_results"]:
        _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["search"])
    return result

def query_github_search(indicator: str, query_type: str, api_key: str,
                        per_page: int = GITHUB_PAGE_SIZE, page: int = 1) -> Dict[str, Any]:
    per_page, page = _github_page_args(per_page, page)
    qtype = (query_type or "code").strip().lower()
    # Repository discovery is kept separate from code mentions. Keyword/IOC
    # strings go through code search so GitHub stays evidence, not reputation.
    path = "/search/repositories" if qtype in {"repository", "repo", "project"} else "/search/code"
    return (_github_search_refusal((indicator or "").strip(), api_key, path == "/search/code", per_page, page)
            or _github_run_search(path, api_key, _github_search_query(indicator, qtype), indicator, qtype, per_page, page))

GITHUB_DEFAULT_REPOS = ["mthcht/ThreatHunting-Keywords", "mthcht/ThreatIntel-Reports", "alexander-hanel/APTnotes-md",
                        "blackorbird/APT_REPORT", "ThreatLabz/ransomware_notes"]
GITHUB_MAX_CURATED = 10

def _github_configured_repos(repos: list = None) -> Tuple[List[str], List[str]]:
    """Valid names and the entries that cannot be read. Addresses such as https://github.com/owner/repo are accepted."""
    names, invalid = {}, []
    for entry in repos or GITHUB_DEFAULT_REPOS:
        line = str(entry or "").strip()
        if not line:
            continue
        address = re.match(r"^(?:https?://)?(?:www\.)?github\.com/([^/\s?#]+/[^/\s?#]+)", line, re.IGNORECASE)
        name = _github_full_name(re.sub(r"\.git$", "", address.group(1) if address else line.rstrip("/"), flags=re.IGNORECASE))
        if name:
            names.setdefault(name.lower(), name)
        else:
            invalid.append(line[:100])
    return list(names.values()), invalid

def _github_unavailable_key(api_key: str) -> str:
    return f"github:{_github_auth_fingerprint(api_key)}:unavailable"

def query_github_specific_repos(keyword: str, api_key: str, repos: list = None,
                                per_page: int = GITHUB_PAGE_SIZE, page: int = 1) -> Dict[str, Any]:
    per_page, page = _github_page_args(per_page, page)
    names, invalid = _github_configured_repos(repos)
    known_bad = _github_cache_get(_github_unavailable_key(api_key)) or {}
    bad = [name for name in names if name.lower() in known_bad]
    usable = [name for name in names if name.lower() not in known_bad]
    searched, over = usable[:GITHUB_MAX_CURATED], usable[GITHUB_MAX_CURATED:]
    notes = []
    for label, entries in (("entries that are not in the form owner/repository", invalid), ("repositories that GitHub does not find with this token", bad),
                           (f"repositories beyond the first {GITHUB_MAX_CURATED}", over)):
        if entries:
            notes.append(f"Not searched, {label}: {', '.join(entries[:10])}{' and more' if len(entries) > 10 else ''}.")
    note = {"note": " ".join(notes)} if notes else {}
    if not searched:
        return {"error": "GitHub could not search: none of the configured repositories is usable. Check the list under Settings, GitHub.", "check_repositories": True, **note}
    refusal = _github_search_refusal((keyword or "").strip(), api_key, True, per_page, page)
    if refusal:
        return refusal
    query = " ".join([keyword, *(f"repo:{name}" for name in searched)])
    result = _github_run_search("/search/code", api_key, query, keyword, "keyword", per_page, page)
    if _github_is_error(result):
        if result.get("error_code") == "validation":
            return {**result, **note, "error": f"GitHub could not search the configured repositories. {result.get('detail', '')}".strip(), "check_repositories": True}
        return {**result, **note}
    if note and result.get("note"):
        note = {"note": f"{result['note']} {note['note']}"}
    return {**result, **note, "repositories": searched}

def check_github_repos(repos: list, api_key: str) -> Dict[str, Any]:
    """Whether the configured repositories exist for this token. One request each, only when the analyst asks.

    Names that cannot be searched are remembered for this token, so that one of them does not fail every search."""
    names, invalid = _github_configured_repos(repos)
    checked, rest = names[:GITHUB_MAX_CURATED * 2], names[GITHUB_MAX_CURATED * 2:]
    with ThreadPoolExecutor(max_workers=4) as executor:
        answers = list(executor.map(lambda name: _github_get(f"/repos/{name}", api_key, {}), checked))
    rows, unavailable, rate = [], {}, {}
    for name, answer in zip(checked, answers):
        answer = answer if isinstance(answer, dict) else {"error": "unreadable answer"}
        rate = answer.get("_rate_limit") or answer.get("rate_limit") or rate
        if answer.get("error") == "Not Found":
            rows.append({"name": name, "state": "unavailable", "note": "It does not exist, or the token has no access."})
        elif answer.get("error"):
            rows.append({"name": name, "state": "unknown", "note": answer["error"]})
            continue
        elif str(answer.get("full_name") or name).lower() != name.lower():
            rows.append({"name": name, "state": "moved", "note": f"Now {answer['full_name']}."})
        else:
            rows.append({"name": name, "state": "available"})
            continue
        unavailable[name.lower()] = rows[-1]["state"]
    rows += [{"name": name, "state": "not_searched", "note": "Too many entries."} for name in rest] + [{"name": name, "state": "invalid"} for name in invalid]
    _github_cache_set(_github_unavailable_key(api_key), unavailable, _GITHUB_CACHE_TTL["repo"])
    return {"repositories": rows, "rate_limit": rate}

def _github_file_context(path: str) -> str:
    name = (path or "").lower()
    if name.endswith((".yar", ".yara")):
        return "Detection Rule"
    if name.endswith((".sigma", ".sigmac", ".yml", ".yaml")) and any(k in name for k in ("sigma", "rule", "detect")):
        return "Detection Rule"
    if name.endswith(".json") and any(k in name for k in ("ioc", "stix", "misp", "threat", "intel", "feed", "indicator")):
        return "IOC List"
    if "stix" in name or "misp" in name:
        return "IOC List"
    if name.endswith((".md", ".rst", ".txt")) and any(k in name for k in ("readme", "report", "research", "apt", "malware", "threat", "analysis")):
        return "Documentation"
    if name.endswith((".md", ".rst", ".txt")):
        return "Research"
    if name.endswith((".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf")):
        return "Configuration"
    if any(k in name for k in ("exploit", "poc", "payload")):
        return "Exploit/PoC"
    if name.endswith((".py", ".ps1", ".sh", ".js", ".go", ".rs", ".c", ".cpp")):
        return "Source Code"
    return ""

def extract_github_iocs(text: str) -> Dict[str, List[str]]:
    """Analyst-triggered pivots only; a mention proves nothing malicious."""
    found: Dict[str, List[str]] = {"domains": [], "ips": [], "urls": [],
                                   "hashes": [], "cves": [], "emails": []}
    if not isinstance(text, str) or not text:
        return found
    for match in re.finditer(r"\b(?:CVE-\d{4}-\d{4,7})\b", text, re.IGNORECASE):
        found["cves"].append(match.group(0).upper())
    for match in re.finditer(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b", text):
        found["hashes"].append(match.group(0).lower())
    for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        candidate = match.group(0)
        try:
            if isinstance(ipaddress.ip_address(candidate), ipaddress.IPv4Address):
                found["ips"].append(candidate)
        except ValueError:
            continue
    for match in re.finditer(r"https?://[^\s)\"'<>`]+", text):
        candidate = match.group(0).rstrip(".,;:!?")
        if candidate not in found["urls"]:
            found["urls"].append(candidate)
            host = re.sub(r"^https?://", "", candidate, flags=re.IGNORECASE).split("/")[0].split(":")[0].strip().lower()
            if host and not re.search(r"(^|\.)(github\.com|raw\.githubusercontent\.com)$", host):
                if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
                    found["ips"].append(host)
                elif "." in host:
                    found["domains"].append(host.lstrip("."))
    for match in re.finditer(r"(?<!@)\b(?:[A-Za-z0-9-]{1,63}\.)+(?:[A-Za-z]{2,63})\b", text):
        candidate = match.group(0).lower().strip(".")
        suffix = candidate.rsplit(".", 1)[-1]
        file_suffixes = {
            "yar", "yara", "sigma", "json", "yaml", "yml", "toml", "ini", "cfg", "conf",
            "txt", "md", "rst", "py", "ps1", "sh", "js", "ts", "go", "rs", "c", "cpp",
            "h", "hpp", "java", "cs", "rb", "php", "pl", "exe", "dll", "sys", "bin",
        }
        if suffix not in file_suffixes and not re.search(r"(^|\.)(github\.com|raw\.githubusercontent\.com)$", candidate):
            found["domains"].append(candidate)
    for match in re.finditer(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", text):
        found["emails"].append(match.group(0).lower())
    for key in found:
        found[key] = list(dict.fromkeys(found[key]))[:25]
    return found

def normalize_github_search(data: Dict[str, Any], result_type: str, query: str = "") -> Dict[str, Any]:
    if not isinstance(data, dict) or data.get("error"):
        return data
    if not isinstance(data.get("items"), list):
        return {"error": "GitHub returned a malformed response"}

    term = str(query or "").strip().strip('"').lower()
    exact = re.compile(rf"(?<!\w){re.escape(term)}(?!\w)") if term else None

    def exact_in(**parts: Any) -> List[str]:
        """Parts that contain the searched text as written. Everything else is a general match of GitHub."""
        return [name for name, value in parts.items() if exact and exact.search(str(value or "").lower())]

    normalized: List[Dict[str, Any]] = []
    known: Dict[tuple, Dict[str, Any]] = {}

    def keep(entry: Dict[str, Any]) -> None:
        """One entry per repository and file, in the order of GitHub."""
        key = (str(entry.get("repository") or entry.get("url") or "").lower(), entry.get("path") or "")
        first = known.get(key)
        if first is None:
            known[key] = entry
            normalized.append(entry)
            return
        for name in ("snippets", "match_terms", "exact_in"):
            first[name] = list(dict.fromkeys((first.get(name) or []) + (entry.get(name) or [])))
        for name, values in (entry.get("iocs") or {}).items():
            first["iocs"][name] = list(dict.fromkeys(first["iocs"].get(name, []) + values))

    for item in data["items"]:
        if not isinstance(item, dict):
            continue

        if result_type == "repository":
            owner = item.get("owner") or {}
            keep({
                "type": "repository",
                "title": item.get("full_name") or item.get("name") or "Repository",
                "repository": item.get("full_name") or item.get("name"),
                "owner": owner.get("login"),
                "url": item.get("html_url"),
                "description": item.get("description") or "",
                "language": item.get("language"),
                "stars": item.get("stargazers_count"),
                "forks": item.get("forks_count"),
                "watchers": item.get("watchers_count"),
                "open_issues": item.get("open_issues_count"),
                "topics": item.get("topics") if isinstance(item.get("topics"), list) else [],
                "created_at": item.get("created_at"),
                "updated_at": item.get("updated_at"),
                "pushed_at": item.get("pushed_at"),
                "archived": bool(item.get("archived")),
                "fork": bool(item.get("fork")),
                "default_branch": item.get("default_branch") or "",
                "private": item.get("private") is True,
                "exact_in": exact_in(name=item.get("full_name"), description=item.get("description"), topics=" ".join(map(str, item.get("topics") or []))),
            })
            continue

        repo = item.get("repository") or {}
        owner = repo.get("owner") or {}
        text_matches, match_terms = [], []
        for match in item.get("text_matches", []) or []:
            if isinstance(match, dict) and match.get("fragment"):
                text_matches.append(str(match["fragment"]))
                match_terms += [str(m["text"]) for m in match.get("matches") or [] if isinstance(m, dict) and m.get("text")]
        text_matches, match_terms = list(dict.fromkeys(text_matches)), list(dict.fromkeys(match_terms))
        path = item.get("path") or ""
        iocs = extract_github_iocs("\n".join(text_matches + [path, item.get("name") or ""]))

        keep({
            "type": "code",
            "title": item.get("path") or item.get("name") or "Code result",
            "name": item.get("name"),
            "path": path,
            "context": _github_file_context(path),
            "sha": item.get("sha"),
            "short_sha": (item.get("sha") or "")[:12],
            "url": item.get("html_url"),
            "api_url": item.get("url"),
            "repository": repo.get("full_name") or repo.get("name"),
            "repository_url": repo.get("html_url"),
            "repository_description": repo.get("description") or "",
            "owner": owner.get("login"),
            "private": repo.get("private") is True,
            "exact_in": exact_in(excerpt="\n".join(text_matches), path=path),
            "match_terms": match_terms[:10],
            "snippets": text_matches,
            "iocs": iocs,
        })

    rels: List[Dict[str, Any]] = []
    seen = set()

    def add_rel(source: str, relation: str, target: str, target_type: str) -> None:
        if not source or not target:
            return
        key = (source, relation, target)
        if key not in seen:
            seen.add(key)
            rels.append({"source": source, "relation": relation, "target": target, "target_type": target_type})

    for entry in normalized:
        repo_name = entry.get("repository") or ""
        owner = entry.get("owner") or ""
        if repo_name and owner:
            add_rel(repo_name, "owned_by", owner, "user")
        if entry.get("type") == "code" and repo_name and entry.get("path"):
            add_rel(repo_name, "contains", entry["path"], "file")
        for domain in (entry.get("iocs") or {}).get("domains", []) or []:
            add_rel(entry.get("path") or repo_name, "references", domain, "domain")
        for ip in (entry.get("iocs") or {}).get("ips", []) or []:
            add_rel(entry.get("path") or repo_name, "references", ip, "ip")
        for url in (entry.get("iocs") or {}).get("urls", []) or []:
            add_rel(entry.get("path") or repo_name, "references", url, "url")
        for file_hash in (entry.get("iocs") or {}).get("hashes", []) or []:
            add_rel(entry.get("path") or repo_name, "references", file_hash, "hash")
        for cve in (entry.get("iocs") or {}).get("cves", []) or []:
            add_rel(entry.get("path") or repo_name, "references", cve, "cve")

    return {
        "type": result_type,
        "query": query,
        "total_count": data.get("total_count", len(normalized)),
        "incomplete_results": data.get("incomplete_results", False),
        "rate_remaining": data.get("_rate_limit_remaining"),
        "rate_limit": data.get("_rate_limit") or {},
        "items": normalized,
        "relationships": rels,
    }

def normalize_github_repo(item: Any) -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    owner = item.get("owner") or {}
    return {
        "name": item.get("name") or "",
        "full_name": item.get("full_name") or "",
        "owner": owner.get("login") or "",
        "description": item.get("description") or "",
        "topics": item.get("topics") if isinstance(item.get("topics"), list) else [],
        "language": item.get("language") or "",
        "stars": item.get("stargazers_count"),
        "forks": item.get("forks_count"),
        "watchers": item.get("watchers_count") or item.get("subscribers_count"),
        "open_issues": item.get("open_issues_count"),
        "created_at": item.get("created_at") or "",
        "updated_at": item.get("updated_at") or "",
        "pushed_at": item.get("pushed_at") or "",
        "archived": bool(item.get("archived")),
        "fork": bool(item.get("fork")),
        "default_branch": item.get("default_branch") or "",
        "url": item.get("html_url") or "",
    }

def query_github_repo(full_name: str, api_key: str) -> Dict[str, Any]:
    """Lazy repository details: metadata + languages + contributors + tags +
    releases. Never fetches trees/contents automatically."""
    name = _github_full_name(full_name)
    if not name:
        return {"error": "Invalid GitHub repository (expected owner/repo)"}
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:repo:{name.lower()}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    with ThreadPoolExecutor(max_workers=4) as executor:
        future_repo = executor.submit(_github_get, f"/repos/{name}", api_key, {})
        future_lang = executor.submit(_github_get, f"/repos/{name}/languages", api_key, {})
        future_contrib = executor.submit(_github_get, f"/repos/{name}/contributors", api_key,
                                         {"per_page": 10})
        future_tags = executor.submit(_github_get, f"/repos/{name}/tags", api_key, {"per_page": 10})
        future_rel = executor.submit(_github_get, f"/repos/{name}/releases", api_key, {"per_page": 5})
        repo, languages, contributors, tags, releases = (
            future_repo.result(), future_lang.result(), future_contrib.result(),
            future_tags.result(), future_rel.result())
    if _github_is_error(repo):
        return repo
    contributors = contributors if isinstance(contributors, list) else []
    tags = tags if isinstance(tags, list) else []
    releases = releases if isinstance(releases, list) else []
    result = {
        "source": "GitHub",
        "repository": normalize_github_repo(repo),
        "languages": {k: v for k, v in languages.items() if not k.startswith("_")} if isinstance(languages, dict) and not _github_is_error(languages) else {},
        "contributors": [{"login": c.get("login") or "", "contributions": c.get("contributions"),
                          "url": c.get("html_url") or ""} for c in contributors[:10] if isinstance(c, dict)],
        "tags": [{"name": t.get("name") or "", "commit": ((t.get("commit") or {}).get("sha") or "")[:12]}
                 for t in tags[:10] if isinstance(t, dict)],
        "releases": [{"name": r.get("name") or r.get("tag_name") or "", "tag": r.get("tag_name") or "",
                      "published_at": r.get("published_at") or "", "prerelease": bool(r.get("prerelease")),
                      "notes": (r.get("body") or "")[:2000],
                      "assets": [{"name": a.get("name") or "", "size": a.get("size"),
                                  "downloads": a.get("download_count")} for a in (r.get("assets") or [])[:10]
                                 if isinstance(a, dict)]} for r in releases[:5] if isinstance(r, dict)],
        "relationships": ([{"source": name, "relation": "owned_by",
                            "target": (repo.get("owner") or {}).get("login") or "",
                            "target_type": "user"}] if isinstance(repo.get("owner"), dict) and repo["owner"].get("login") else []),
        "raw": {"repo": repo},
    }
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["repo"])
    return result

def query_github_commits(full_name: str, api_key: str, path: str = "", author: str = "",
                         since: str = "", until: str = "", page: int = 1) -> Dict[str, Any]:
    name = _github_full_name(full_name)
    if not name:
        return {"error": "Invalid GitHub repository (expected owner/repo)"}
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    params: Dict[str, Any] = {"per_page": 20, "page": page}
    if path and len(path) <= 500 and "\n" not in path and "\r" not in path:
        params["path"] = path
    if author and re.match(r"^[A-Za-z0-9_.-]{1,100}$", author):
        params["author"] = author
    for key, value in (("since", since), ("until", until)):
        if value and re.match(r"^\d{4}-\d{2}-\d{2}", str(value)):
            params[key] = str(value)[:10]
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:commits:{name.lower()}:{sorted((str(k), str(v)) for k, v in params.items())}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/repos/{name}/commits", api_key, params)
    if _github_is_error(raw):
        return raw
    commits = []
    for entry in (raw if isinstance(raw, list) else []):
        if not isinstance(entry, dict):
            continue
        commit = entry.get("commit") or {}
        author_info = commit.get("author") or {}
        committer_info = commit.get("committer") or {}
        verification = commit.get("verification") or {}
        parents = [str(p.get("sha") or "")[:12] for p in (entry.get("parents") or []) if isinstance(p, dict)]
        commits.append({
            "sha": entry.get("sha") or "",
            "short_sha": (entry.get("sha") or "")[:12],
            "message": (commit.get("message") or "")[:1000],
            "author": author_info.get("name") or "",
            "author_email": author_info.get("email") or "",
            "authored_date": author_info.get("date") or "",
            "committer": committer_info.get("name") or "",
            "committed_date": committer_info.get("date") or "",
            "parents": parents,
            "verified": verification.get("verified") if isinstance(verification.get("verified"), bool) else None,
            "verification_reason": verification.get("reason") or "",
            "url": entry.get("html_url") or "",
        })
    result = {"source": "GitHub", "repository": name, "commits": commits,
              "page": page, "relationships": [
                  {"source": name, "relation": "has_commit", "target": c["short_sha"], "target_type": "commit"}
                  for c in commits if c["short_sha"]] + [
                  {"source": c["short_sha"], "relation": "authored_by", "target": c["author"], "target_type": "user"}
                  for c in commits if c["short_sha"] and c["author"]]}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["commits"])
    return result

def query_github_commit_detail(full_name: str, sha: str, api_key: str) -> Dict[str, Any]:
    """Lazy read of one documented commit object. Includes changed-file
    metadata only; it does not fetch file blobs or repository contents."""
    name = _github_full_name(full_name)
    sha = (sha or "").strip()
    if not name or not re.match(r"^[A-Fa-f0-9]{7,40}$", sha):
        return {"error": "Invalid GitHub repository or commit SHA"}
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:commit:{name.lower()}:{sha.lower()}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/repos/{name}/commits/{sha}", api_key, {})
    if _github_is_error(raw):
        return raw
    commit = raw.get("commit") if isinstance(raw, dict) else {}
    commit = commit if isinstance(commit, dict) else {}
    author_info = commit.get("author") or {}
    committer_info = commit.get("committer") or {}
    verification = commit.get("verification") or {}
    files = []
    for entry in (raw.get("files") or []) if isinstance(raw, dict) else []:
        if not isinstance(entry, dict):
            continue
        files.append({
            "filename": entry.get("filename") or "",
            "status": entry.get("status") or "",
            "additions": entry.get("additions"),
            "deletions": entry.get("deletions"),
            "changes": entry.get("changes"),
            "url": entry.get("blob_url") or "",
        })
    parents = [str(p.get("sha") or "")[:12] for p in (raw.get("parents") or []) if isinstance(p, dict)]
    result = {
        "source": "GitHub",
        "repository": name,
        "commit": {
            "sha": raw.get("sha") or sha,
            "short_sha": (raw.get("sha") or sha)[:12],
            "message": commit.get("message") or "",
            "author": author_info.get("name") or "",
            "author_email": author_info.get("email") or "",
            "authored_date": author_info.get("date") or "",
            "committer": committer_info.get("name") or "",
            "committer_email": committer_info.get("email") or "",
            "committed_date": committer_info.get("date") or "",
            "parents": parents,
            "verified": verification.get("verified") if isinstance(verification.get("verified"), bool) else None,
            "verification_reason": verification.get("reason") or "",
            "url": raw.get("html_url") or "",
        },
        "files": files[:100],
        "relationships": [{"source": name, "relation": "has_commit", "target": (raw.get("sha") or sha)[:12],
                           "target_type": "commit"}],
    }
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["commits"])
    return result

def query_github_readme(full_name: str, api_key: str) -> Dict[str, Any]:
    name = _github_full_name(full_name)
    if not name:
        return {"error": "Invalid GitHub repository (expected owner/repo)"}
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:readme:{name.lower()}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/repos/{name}/readme", api_key, {})
    if _github_is_error(raw):
        return raw
    content = ""
    if isinstance(raw, dict):
        try:
            import base64 as _b64
            if raw.get("encoding") == "base64" and isinstance(raw.get("content"), str):
                content = _b64.b64decode(raw["content"]).decode("utf-8", errors="replace")[:20000]
        except Exception:
            content = ""
    result = {"source": "GitHub", "repository": name,
              "path": raw.get("path") or "", "content": content}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["repo"])
    return result

def query_github_issues(full_name: str, api_key: str, state: str = "all",
                        page: int = 1) -> Dict[str, Any]:
    """Passive issue retrieval (user content = unverified, never intel)."""
    name = _github_full_name(full_name)
    if not name:
        return {"error": "Invalid GitHub repository (expected owner/repo)"}
    if state not in {"open", "closed", "all"}:
        state = "all"
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:issues:{name.lower()}:{state}:{page}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/repos/{name}/issues", api_key,
                      {"state": state, "per_page": 20, "page": page})
    if _github_is_error(raw):
        return raw
    issues = []
    for entry in (raw if isinstance(raw, list) else []):
        if not isinstance(entry, dict):
            continue
        user = entry.get("user") or {}
        issues.append({
            "number": entry.get("number"),
            "title": entry.get("title") or "",
            "state": entry.get("state") or "",
            "author": user.get("login") or "",
            "created_at": entry.get("created_at") or "",
            "updated_at": entry.get("updated_at") or "",
            "comments": entry.get("comments"),
            "labels": [label.get("name") for label in (entry.get("labels") or []) if isinstance(label, dict)][:10],
            "body": (entry.get("body") or "")[:3000],
            "url": entry.get("html_url") or "",
            "iocs": extract_github_iocs(entry.get("body") or entry.get("title") or ""),
        })
    result = {"source": "GitHub", "repository": name, "issues": issues, "page": page}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["issues"])
    return result

def query_github_issue_comments(full_name: str, number: int, api_key: str) -> Dict[str, Any]:
    name = _github_full_name(full_name)
    try:
        number = int(number)
    except (TypeError, ValueError):
        number = 0
    if not name or number <= 0:
        return {"error": "Invalid GitHub repository or issue number"}
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:issue_comments:{name.lower()}:{number}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/repos/{name}/issues/{number}/comments", api_key, {"per_page": 50})
    if _github_is_error(raw):
        return raw
    comments = []
    for entry in (raw if isinstance(raw, list) else []):
        if not isinstance(entry, dict):
            continue
        user = entry.get("user") or {}
        comments.append({
            "author": user.get("login") or "",
            "created_at": entry.get("created_at") or "",
            "body": (entry.get("body") or "")[:3000],
            "url": entry.get("html_url") or "",
            "iocs": extract_github_iocs(entry.get("body") or ""),
        })
    result = {"source": "GitHub", "repository": name, "issue": number, "comments": comments}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["issues"])
    return result

def normalize_github_user(user: Any) -> Dict[str, Any]:
    if not isinstance(user, dict):
        return {}
    return {
        "login": user.get("login") or "",
        "name": user.get("name") or "",
        "bio": user.get("bio") or "",
        "company": user.get("company") or "",
        "location": user.get("location") or "",
        "blog": user.get("blog") or "",
        "created_at": user.get("created_at") or "",
        "followers": user.get("followers"),
        "following": user.get("following"),
        "public_repos": user.get("public_repos"),
        "avatar": user.get("avatar_url") or "",
        "url": user.get("html_url") or "",
    }

def query_github_user(username: str, api_key: str) -> Dict[str, Any]:
    login = (username or "").strip().lstrip("@")
    if not re.match(r"^[A-Za-z0-9-]{1,39}$", login):
        return {"error": "Invalid GitHub username"}
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:user:{login.lower()}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/users/{login}", api_key, {})
    if _github_is_error(raw):
        return raw
    result = {"source": "GitHub", "user": normalize_github_user(raw), "raw": raw}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["user"])
    return result

def query_github_user_repos(username: str, api_key: str, page: int = 1) -> Dict[str, Any]:
    login = (username or "").strip().lstrip("@")
    if not re.match(r"^[A-Za-z0-9-]{1,39}$", login):
        return {"error": "Invalid GitHub username"}
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:user_repos:{login.lower()}:{page}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _github_get(f"/users/{login}/repos", api_key,
                      {"per_page": 30, "page": page, "sort": "updated"})
    if _github_is_error(raw):
        return raw
    repos = [normalize_github_repo(x) for x in (raw if isinstance(raw, list) else [])]
    result = {"source": "GitHub", "user": login, "page": page,
              "repositories": [r for r in repos if r.get("full_name")],
              "relationships": [{"source": login, "relation": "owns", "target": r["full_name"], "target_type": "repository"}
                                for r in repos if r.get("full_name")]}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["user"])
    return result

def query_github_org(org: str, api_key: str) -> Dict[str, Any]:
    login = (org or "").strip().lstrip("@")
    if not re.match(r"^[A-Za-z0-9-]{1,39}$", login):
        return {"error": "Invalid GitHub organization"}
    cache_key = f"github:{_github_auth_fingerprint(api_key)}:org:{login.lower()}"
    cached = _github_cache_get(cache_key)
    if cached is not None:
        return cached
    with ThreadPoolExecutor(max_workers=2) as executor:
        future_org = executor.submit(_github_get, f"/orgs/{login}", api_key, {})
        future_repos = executor.submit(_github_get, f"/orgs/{login}/repos", api_key,
                                       {"per_page": 30, "sort": "updated"})
        raw_org, raw_repos = future_org.result(), future_repos.result()
    if _github_is_error(raw_org):
        return raw_org
    repos = [normalize_github_repo(x) for x in (raw_repos if isinstance(raw_repos, list) else [])]
    repos = [r for r in repos if r.get("full_name")]
    result = {"source": "GitHub", "organization": {
        "login": raw_org.get("login") or "", "name": raw_org.get("name") or "",
        "description": raw_org.get("description") or "",
        "public_repos": raw_org.get("public_repos"), "url": raw_org.get("html_url") or ""},
        "repositories": repos,
        "relationships": [{"source": login, "relation": "owns", "target": r["full_name"], "target_type": "repository"}
                          for r in repos]}
    _github_cache_set(cache_key, result, _GITHUB_CACHE_TTL["org"])
    return result

ARCHIVE_AVAILABLE_URL = "https://archive.org/wayback/available"
ARCHIVE_CDX_URL = "https://web.archive.org/cdx/search/cdx"
ARCHIVE_WEB_BASE = "https://web.archive.org/web"
ARCHIVE_USER_AGENT = os.environ.get("MANTIS_ARCHIVE_USER_AGENT", os.environ.get("IOCINTEL_ARCHIVE_USER_AGENT", "MANTIS/1.0 (passive historical web intelligence)"))
ARCHIVE_CDX_FIELDS = "urlkey,timestamp,original,mimetype,statuscode,digest,length"
ARCHIVE_DEADLINE = 25  # seconds for a whole lookup
_ARCHIVE_LIMIT_BYTES = 4_000_000
_ARCHIVE_INTERVAL = 1.0  # both parts of a lookup start within a second, and all analysts of this MANTIS wait for each other
_ARCHIVE_CACHE: Dict[str, Any] = {}


def _archive_is_allowed_get(url: str) -> bool:
    """Only the two metadata services. Everything else is refused: playback and raw snapshots under /web/, Save Page Now, and every service that writes."""
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and (parsed.hostname, parsed.path) in {("archive.org", "/wayback/available"), ("web.archive.org", "/cdx/search/cdx")} and not parsed.username and parsed.port in (None, 443)


def _archive_time(timestamp: Any) -> str:
    """20130919044612 as ISO 8601 in UTC, or nothing when it is not a real date."""
    try:
        return datetime.strptime(str(timestamp), "%Y%m%d%H%M%S").strftime("%Y-%m-%dT%H:%M:%SZ") if re.fullmatch(r"\d{14}", str(timestamp)) else ""
    except ValueError:
        return ""


def _archive_reference(timestamp: str, original: str) -> str:
    """A link for the analyst. It is left out when the address holds something that MANTIS does not keep."""
    return f"{ARCHIVE_WEB_BASE}/{timestamp}/{original}" if _archive_time(timestamp) and re.match(r"https?://", original) and "REDACTED" not in original else ""


def _archive_get(url: str, params: Dict[str, Any], shape: Any, ttl: Any, end: float) -> Dict[str, Any]:
    if not _archive_is_allowed_get(url):
        return {"error": "Internet Archive endpoint is not allowed. MANTIS reads only the availability check and the capture index.", "error_code": "request"}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code == 200:
            return None if isinstance(payload, (dict, list)) else _unreadable("Internet Archive")
        text = "" if re.search(r"<\s*(html|!doctype)", resp.text[:500], re.I) else resp.text[:300]
        return _access_error("Internet Archive", resp.status_code, payload if isinstance(payload, dict) else {"error": text}, "", _retry_after(resp), known=((r"accesscontrol|robots|blocked site|excluded", "denied"),))

    # The archive has no keys. A fixed name keeps the shared code for waiting, caching by analyst and errors.
    return _provider_request("archive", "Internet Archive", "no-key-needed", _ARCHIVE_CACHE, f"{url}?{urllib.parse.urlencode(sorted(params.items()))}", _ARCHIVE_INTERVAL,
                             lambda _: _bounded_get(url, _ARCHIVE_LIMIT_BYTES, max(1.0, end - time.monotonic()), allowed=_archive_is_allowed_get, headers={"User-Agent": ARCHIVE_USER_AGENT, "Accept": "application/json"}, params=params), read, ttl, shape)


def _archive_availability(target_url: str, end: float) -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        found = payload.get("archived_snapshots") if isinstance(payload, dict) else None
        if not isinstance(found, dict):
            return _unexpected("Internet Archive")
        closest = found.get("closest") if isinstance(found.get("closest"), dict) else {}
        timestamp, link = str(closest.get("timestamp") or ""), str(closest.get("url") or "")
        original = _safe_url(re.sub(r"^https?://web\.archive\.org/web/\d{14}/", "", link)) if re.match(r"https?://web\.archive\.org/web/\d{14}/", link) else ""
        return _present({"url": _safe_url(target_url), "available": closest.get("available") is True, "timestamp": timestamp if _archive_time(timestamp) else "", "time": _archive_time(timestamp), "status": str(closest.get("status") or "")[:3], "archived_url": _archive_reference(timestamp, original)})
    return _archive_get(ARCHIVE_AVAILABLE_URL, {"url": target_url}, shape, lambda a: 21600 if a.get("available") else 3600, end)


def _capture(row: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """One line of an archive index, for the Internet Archive and Common Crawl. A dash means that there is no value."""
    value = lambda name: "" if row.get(name) in (None, "-") else str(row[name]).strip()
    when, url = _archive_time(value("timestamp")), _safe_url(value("original"))
    if not when or not url:
        return None
    mime = value("mimetype").lower()[:100]
    return _present({"timestamp": value("timestamp"), "time": when, "year": when[:4], "original_url": url, "status": value("statuscode") if re.fullmatch(r"\d{3}", value("statuscode")) else "", "mime_type": mime,
                     "revisit": mime == "warc/revisit" or None, "digest": value("digest") if re.fullmatch(r"[\w:+/=-]{1,100}", value("digest")) else "", "length": int(value("length")) if re.fullmatch(r"\d{1,15}", value("length")) else None})


def _captures(found: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each capture once. Two captures with the same digest are still two captures."""
    return list({(c["timestamp"], c["original_url"], c.get("digest"), c.get("status")): c for c in found}.values())


def _archive_captures(params: Dict[str, Any], end: float) -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        if not isinstance(payload, list):
            return _unexpected("Internet Archive")
        if not payload:
            return {"captures": [], "resume_key": "", "unread": 0}
        header, lines, resume = payload[0], payload[1:], ""
        if not isinstance(header, list) or not {"timestamp", "original"} <= set(map(str, header)):
            return _unexpected("Internet Archive")
        if len(lines) >= 2 and lines[-2] == [] and isinstance(lines[-1], list) and len(lines[-1]) == 1:
            resume, lines = str(lines[-1][0]), lines[:-2]
        found = [_capture(dict(zip(header, line))) if isinstance(line, list) and len(line) == len(header) else None for line in filter(None, lines)]
        unread = found.count(None)
        found = _captures([{**c, **_present({"archived_url": _archive_reference(c["timestamp"], c["original_url"])})} for c in found if c])
        return _unexpected("Internet Archive") if unread and not found else {"captures": found, "resume_key": resume[:4000], "unread": unread}
    return _archive_get(ARCHIVE_CDX_URL, {**params, "output": "json", "fl": ARCHIVE_CDX_FIELDS, "showResumeKey": "true"}, shape, lambda a: 21600 if a["captures"] else 3600, end)


def _archive_target(indicator: str, query_type: str) -> Tuple[str, str]:
    raw = (indicator or "").strip()
    kind = query_type if query_type in ("url", "domain") else "url" if is_url(raw) else "domain"
    return kind, normalize_url(raw) if kind == "url" else normalize_domain(raw)


def _archive_more(answer: Dict[str, Any], domain: str) -> str:
    """The place to continue holds an archived address, so it stays in the memory of MANTIS. The result gets a name for it."""
    if not answer.get("resume_key"):
        return ""
    name = hashlib.sha256(f"{domain}|{answer['resume_key']}".encode()).hexdigest()[:32]
    _store_set(_ARCHIVE_CACHE, f"more:{LOOKUP_USER.get()}:{domain}:{name}", answer["resume_key"], 21600)
    return name


ARCHIVE_URLS = 50  # archived addresses of a domain in one answer


def query_archive_cdx(indicator: str, query_type: str = "") -> Dict[str, Any]:
    """Two requests at the same time, so one that fails or waits does not cost the answer of the other.

    URL: its first capture of each month. Domain: the first capture of each of the first 50 addresses in the order of the index. Neither is the whole archive."""
    kind, target = _archive_target(indicator, query_type)
    if not target:
        return {"error": "Invalid Internet Archive query", "error_code": "request"}
    end = time.monotonic() + ARCHIVE_DEADLINE
    params = {"url": target, "collapse": "timestamp:6", "limit": 400} if kind == "url" else {"url": target, "matchType": "domain", "collapse": "urlkey", "limit": ARCHIVE_URLS}
    executor = ThreadPoolExecutor(max_workers=2)
    futures = {"availability": executor.submit(_for_caller(_archive_availability), target if kind == "url" else f"http://{target}/", end), "captures": executor.submit(_for_caller(_archive_captures), params, end)}
    parts: Dict[str, Dict[str, Any]] = {}
    for name, future in futures.items():
        try:
            parts[name] = future.result(timeout=max(0.0, end - time.monotonic()))
        except FuturesTimeoutError:
            parts[name] = {"error": f"Internet Archive did not answer within {ARCHIVE_DEADLINE} seconds.", "error_code": "timeout"}
    executor.shutdown(wait=False)

    names = {"availability": "Availability check", "captures": "Capture index"}
    failed = {n: p for n, p in parts.items() if p.get("error")}
    availability, index = ({} if n in failed else {k: v for k, v in parts[n].items() if not k.startswith("_")} for n in ("availability", "captures"))
    captures = index.get("captures", [])
    base = {"source": "Internet Archive", "provider": "Wayback Machine", "kind": kind, "indicator": _safe_url(target)}
    if failed and not captures and not availability.get("available"):
        first = failed.get("captures") or failed["availability"]
        said = "; ".join(f"{names[n]}: {p['error']}" for n, p in failed.items()) if len(failed) > 1 and len({p["error"] for p in failed.values()}) > 1 else f"{'Both parts' if len(failed) > 1 else names[next(iter(failed))]}: {first['error']}"
        rest = "" if len(failed) > 1 else f" The {'availability check' if 'captures' in failed else 'capture index'} answered without a capture."
        return {**base, **first, "error": f"{said}{rest} Whether captures exist is unknown."}
    normalized = _present({"source": "Internet Archive", "query": base["indicator"], "query_type": kind, "captures": captures, "availability": availability, "sample": "" if "captures" in failed else "month" if kind == "url" else "url",
                           "incomplete": bool(index.get("resume_key")) or None, "more": _archive_more(index, target) if kind == "domain" else "", "unread": index.get("unread") or None})
    good = [p for n, p in parts.items() if n not in failed]
    result = {**base, "normalized": normalized, "collected_at": min(p["_collected_at"] for p in good), "cached": all(p.get("_cached") for p in good),
              "provider_errors": [{"section": names[n], "message": p["error"], **_present({k: p.get(k) for k in ("error_code", "detail", "http_status", "retry_after")})} for n, p in failed.items()]}
    if not captures and not availability.get("available"):
        result.update(lookup_status="no_records", message="The Internet Archive answered without a capture. A page can be missing from the archive for many reasons, so this says nothing about its age or safety.")
    return result


def query_archive_historical_urls(domain: str, more: str) -> Dict[str, Any]:
    """The next 50 archived addresses of a domain, when an analyst asks for them."""
    _, target = _archive_target(domain, "domain")
    resume = _store_get(_ARCHIVE_CACHE, f"more:{LOOKUP_USER.get()}:{target}:{more}") if target and re.fullmatch(r"[0-9a-f]{32}", more or "") else None
    if not resume:
        return {"error": "MANTIS does not know where to continue any more. Repeat the lookup to load more addresses.", "error_code": "expired"}
    answer = _archive_captures({"url": target, "matchType": "domain", "collapse": "urlkey", "limit": ARCHIVE_URLS, "resumeKey": resume}, time.monotonic() + ARCHIVE_DEADLINE)
    if answer.get("error"):
        return answer
    return {"source": "Internet Archive", "provider": "Wayback Machine", "kind": "domain", "indicator": target, "normalized": _present({"source": "Internet Archive", "query": target, "query_type": "domain", "captures": answer["captures"], "sample": "url", "incomplete": bool(answer["resume_key"]) or None,
            "more": _archive_more(answer, target), "unread": answer["unread"] or None}), "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached"))}


# TwitterAPI.io. IOC Search does not use it any more, because its homepage states that the service ended on December 19, 2026.
# X Monitor can still be set to it, next to the Official X API. Only posts of one account are read, with GET.
TWITTER_API_BASE = "https://api.twitterapi.io"
TWITTER_READ_PATHS = ("/twitter/user/last_tweets",)
TWITTER_WRITE_MARKERS = (
    "login", "create_tweet", "delete_tweet", "like_tweet", "unlike_tweet",
    "retweet_tweet", "bookmark", "follow_user", "unfollow_user", "send_dm",
    "upload_media", "update_avatar", "update_banner", "update_profile",
    "create_community", "delete_community", "join_community", "leave_community",
    "webhook", "monitor",
)
_TWITTER_CACHE: Dict[str, Any] = {}
_TWITTER_INTERVAL = 0.2
_TWITTER_LIMIT_BYTES = 6 * 1024 * 1024
_TWITTER_CACHE_TTL = {"search": 900, "tweet": 86400, "user": 21600,
                      "tweets": 120, "thread": 21600, "network": 900}

def _twitter_cache_get(key: str) -> Any:
    known = _store_get(_TWITTER_CACHE, key)
    return {**known, "cached": True} if known is not None else None

def _twitter_cache_set(key: str, value: Any, ttl: int) -> None:
    _store_set(_TWITTER_CACHE, key, value, ttl)

def _twitter_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))

def _twitter_tweet_items(raw: Any) -> List[Dict[str, Any]]:
    if not isinstance(raw, dict):
        return []
    if isinstance(raw.get("tweets"), list):
        return [x for x in raw["tweets"] if isinstance(x, dict)]
    data = raw.get("data")
    if isinstance(data, dict) and isinstance(data.get("tweets"), list):
        return [x for x in data["tweets"] if isinstance(x, dict)]
    if isinstance(data, list):
        return [x for x in data if isinstance(x, dict)]
    return []

def _twitter_response_keys(raw: Any) -> List[str]:
    if not isinstance(raw, dict):
        return []
    keys = list(raw.keys())
    data = raw.get("data")
    if isinstance(data, dict):
        keys.extend([f"data.{key}" for key in data.keys()])
    return keys[:24]

def _twitter_next_cursor(raw: Any) -> str:
    if not isinstance(raw, dict):
        return ""
    pagination = raw.get("pagination") if isinstance(raw.get("pagination"), dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    return str(
        raw.get("next_cursor")
        or raw.get("nextCursor")
        or pagination.get("next_cursor")
        or pagination.get("nextCursor")
        or data.get("next_cursor")
        or data.get("nextCursor")
        or ""
    )

def _twitter_has_next_page(raw: Any, cursor: str) -> bool:
    if not isinstance(raw, dict):
        return False
    for obj in (raw, raw.get("data") if isinstance(raw.get("data"), dict) else {}, raw.get("pagination") if isinstance(raw.get("pagination"), dict) else {}):
        for key in ("has_next_page", "hasNextPage", "hasNext"):
            if key in obj:
                return bool(obj.get(key)) and bool(cursor)
    return bool(cursor)

def _twitter_get(path: str, api_key: str, params: Dict[str, Any] = None, timeout: int = 20) -> Any:
    """The only way to TwitterAPI.io: reading from the endpoints in TWITTER_READ_PATHS. Nothing is kept here, see _twitter_key."""
    lowered = (path or "").lower().split("?")[0]
    if lowered not in TWITTER_READ_PATHS or any(marker in lowered for marker in TWITTER_WRITE_MARKERS):
        return {"error": "TwitterAPI.io endpoint not allowlisted (passive-only integration)", "error_code": "request"}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        body = payload if isinstance(payload, dict) else {}
        if resp.status_code == 200 and body.get("status") != "error":
            return None if isinstance(payload, dict) else _unreadable("TwitterAPI.io")
        return _access_error("TwitterAPI.io", resp.status_code, {"message": str(_flat(body.get("message") or body.get("msg") or body.get("detail") or body.get("error"), 300) or "")}, _provider_key("twitter", api_key), _retry_after(resp))
    answer = _provider_request("twitter", "TwitterAPI.io", api_key, _TWITTER_CACHE, lowered, _TWITTER_INTERVAL,
                               lambda key: _bounded_get(f"{TWITTER_API_BASE}{path}", _TWITTER_LIMIT_BYTES, timeout, headers={"X-API-Key": key}, params=params or {}), read)
    if answer.get("error_code") == "timeout":
        answer["error"] = "TwitterAPI.io request timeout. Its records are unknown."  # X Monitor repeats a request once when it reads "timeout"
    if answer.get("error"):
        logger.warning("TwitterAPI.io %s failed: %s", path, answer.get("error_code"))
    return answer


def _twitter_key(api_key: str, name: str) -> str:
    """The name of an answer in the memory. It belongs to the analyst and the key."""
    return f"twitter:{_key_owner(_provider_key('twitter', api_key))}:{name}"

def _twitter_int(value: Any) -> int:
    try:
        number = int(value or 0)
    except (TypeError, ValueError):
        return 0
    return max(0, number)

def _twitter_media_dedup_key(url: Any) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlparse(raw)
    except Exception:
        return raw
    host = parsed.netloc.lower()
    path = parsed.path or ""
    if host == "pbs.twimg.com" and (path.startswith("/media/") or path.startswith("/card_img/")):
        return f"{host}{path}"
    return urllib.parse.urlunparse((
        parsed.scheme.lower(),
        host,
        path.rstrip("/") if path != "/" else path,
        "",
        parsed.query,
        "",
    )) or raw

def normalize_twitter_user(user: Any) -> Dict[str, Any]:
    if not isinstance(user, dict):
        return {}
    return {
        "id": str(user.get("id") or ""),
        "username": user.get("userName") or user.get("username") or user.get("screen_name") or "",
        "name": user.get("name") or "",
        "description": user.get("description") or "",
        "url": user.get("url") or "",
        "profile_picture": user.get("profilePicture") or user.get("profile_picture") or "",
        "location": user.get("location") or "",
        "created_at": user.get("createdAt") or user.get("created_at") or "",
        "followers": _twitter_int(user.get("followers")),
        "following": _twitter_int(user.get("following")),
        "statuses": _twitter_int(user.get("statusesCount") or user.get("statuses_count")),
        "media_count": _twitter_int(user.get("mediaCount")),
        "verified": bool(user.get("isBlueVerified")) or bool(user.get("verifiedType")),
        "verified_type": user.get("verifiedType") or "",
        "automated": bool(user.get("isAutomated")),
        "automated_by": user.get("automatedBy") or "",
        "pinned_tweets": [str(x) for x in (user.get("pinnedTweetIds") or []) if x],
    }

def _twitter_entity_texts(entities: Any, key: str, subkey: str = "text") -> List[str]:
    out: List[str] = []
    if isinstance(entities, dict) and isinstance(entities.get(key), list):
        for entry in entities[key]:
            if isinstance(entry, dict) and isinstance(entry.get(subkey), str) and entry[subkey].strip():
                out.append(entry[subkey].strip())
    return list(dict.fromkeys(out))

def _twitter_media_items(item: Any) -> List[Dict[str, Any]]:
    if not isinstance(item, dict):
        return []
    raw_items = []
    if isinstance((item.get("extendedEntities") or {}).get("media"), list):
        raw_items.extend((item.get("extendedEntities") or {}).get("media") or [])
    if isinstance((item.get("extended_entities") or {}).get("media"), list):
        raw_items.extend((item.get("extended_entities") or {}).get("media") or [])
    if isinstance((item.get("entities") or {}).get("media"), list):
        raw_items.extend((item.get("entities") or {}).get("media") or [])
    if isinstance(item.get("media"), list):
        raw_items.extend(item.get("media") or [])
    out: List[Dict[str, Any]] = []
    seen: Dict[str, int] = {}

    def add_media(media_type: Any, click_url: Any, preview_img: Any, width: Any = 0, height: Any = 0) -> None:
        preview = str(preview_img or "").strip()
        click = str(click_url or preview or "").strip()
        if preview.startswith(("https://t.co/", "http://t.co/")):
            preview = ""
        if click.startswith(("https://t.co/", "http://t.co/")) and preview:
            click = preview
        if not preview and not click:
            return
        key = _twitter_media_dedup_key(preview or click)
        entry = {
            "type": media_type or "photo",
            "url": click,
            "preview": preview,
            "width": _twitter_int(width),
            "height": _twitter_int(height),
        }
        if key in seen:
            existing = out[seen[key]]
            existing_area = int(existing.get("width") or 0) * int(existing.get("height") or 0)
            new_area = entry["width"] * entry["height"]
            if new_area > existing_area:
                out[seen[key]] = entry
            return
        seen[key] = len(out)
        out.append(entry)

    for media in raw_items:
        if not isinstance(media, dict):
            continue
        real_img = media.get("media_url_https") or media.get("mediaUrlHttps") or media.get("media_url") or media.get("preview_image_url") or media.get("previewImageUrl") or ""
        if real_img.startswith("https://t.co/") or real_img.startswith("http://t.co/"):
            real_img = ""

        click_url = media.get("expanded_url") or media.get("url") or real_img
        preview_img = real_img or media.get("preview_image_url") or media.get("previewImageUrl") or ""
        add_media(
            media.get("type") or media.get("mediaType") or "photo",
            click_url,
            preview_img,
            media.get("width"),
            media.get("height"),
        )
    card = item.get("card") if isinstance(item.get("card"), dict) else {}
    for binding in card.get("binding_values") or []:
        value = binding.get("value") if isinstance(binding, dict) else {}
        image = value.get("image_value") if isinstance(value, dict) else {}
        url = image.get("url") if isinstance(image, dict) else ""
        add_media(
            "photo",
            url,
            url,
            image.get("width") if isinstance(image, dict) else 0,
            image.get("height") if isinstance(image, dict) else 0,
        )
    return out[:12]

def normalize_twitter_tweet(item: Any) -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    entities = item.get("entities") if isinstance(item.get("entities"), dict) else {}
    urls = _twitter_entity_texts(entities, "urls", "expanded_url") or _twitter_entity_texts(entities, "urls", "url")
    hashtags = _twitter_entity_texts(entities, "hashtags")
    mentions = []
    if isinstance(entities.get("user_mentions"), list):
        for entry in entities["user_mentions"]:
            if isinstance(entry, dict) and isinstance(entry.get("screen_name"), str) and entry["screen_name"].strip():
                mentions.append({"username": entry["screen_name"].strip(),
                                 "name": entry.get("name") or "", "id": str(entry.get("id_str") or "")})
    author = normalize_twitter_user(item.get("author"))
    quoted = normalize_twitter_tweet(item.get("quoted_tweet")) if isinstance(item.get("quoted_tweet"), dict) else None
    retweeted = normalize_twitter_tweet(item.get("retweeted_tweet")) if isinstance(item.get("retweeted_tweet"), dict) else None
    return {
        "id": str(item.get("id") or item.get("tweet_id") or item.get("tweetId") or ""),
        "url": item.get("url") or "",
        "text": item.get("text") or "",
        "created_at": item.get("createdAt") or item.get("created_at") or "",
        "language": item.get("lang") or item.get("language") or "",
        "author": author,
        "metrics": {
            "replies": _twitter_int(item.get("replyCount")),
            "retweets": _twitter_int(item.get("retweetCount")),
            "quotes": _twitter_int(item.get("quoteCount")),
            "likes": _twitter_int(item.get("likeCount")),
            "views": _twitter_int(item.get("viewCount")),
            "bookmarks": _twitter_int(item.get("bookmarkCount")),
        },
        "entities": {"urls": urls, "hashtags": hashtags, "mentions": mentions},
        "media": _twitter_media_items(item),
        "conversation_id": str(item.get("conversationId") or item.get("conversation_id") or ""),
        "reply_to": str(item.get("inReplyToId") or item.get("in_reply_to") or ""),
        "reply_to_user": item.get("inReplyToUsername") or "",
        "quoted_tweet": quoted,
        "retweeted_tweet": retweeted,
        "raw_provider_data": item,
    }

def extract_twitter_iocs(tweet: Dict[str, Any]) -> Dict[str, List[str]]:
    """Analyst-triggered pivots only; mentioning an IOC proves nothing."""
    found: Dict[str, List[str]] = {"domains": [], "ips": [], "urls": [], "hashes": [],
                                   "cves": [], "hashtags": [], "mentions": []}
    if not isinstance(tweet, dict):
        return found
    entities = tweet.get("entities") if isinstance(tweet.get("entities"), dict) else {}
    for url in entities.get("urls", []) or []:
        if url and isinstance(url, str):
            found["urls"].append(url)
            host = re.sub(r"^https?://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0].strip().lower()
            if host and not host.endswith(("twitter.com", "x.com", "t.co")):
                if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", host):
                    found["ips"].append(host)
                elif "." in host:
                    found["domains"].append(host.lstrip("."))
    for tag in entities.get("hashtags", []) or []:
        if tag and isinstance(tag, str):
            found["hashtags"].append(tag if tag.startswith("#") else f"#{tag}")
    for mention in entities.get("mentions", []) or []:
        username = mention.get("username") if isinstance(mention, dict) else mention
        if username and isinstance(username, str):
            found["mentions"].append(username if username.startswith("@") else f"@{username}")
    text = tweet.get("text") or ""
    for match in re.finditer(r"\b(?:CVE-\d{4}-\d{4,7})\b", text, re.IGNORECASE):
        found["cves"].append(match.group(0).upper())
    for match in re.finditer(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b", text):
        found["hashes"].append(match.group(0).lower())
    for match in re.finditer(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text):
        candidate = match.group(0)
        try:
            if isinstance(ipaddress.ip_address(candidate), ipaddress.IPv4Address):
                found["ips"].append(candidate)
        except ValueError:
            continue
    for match in re.finditer(r"\b(?:[0-9a-fA-F]{0,4}:){2,}[0-9a-fA-F:.]{2,}\b", text):
        candidate = match.group(0).strip(".:")
        try:
            if isinstance(ipaddress.ip_address(candidate), ipaddress.IPv6Address):
                found["ips"].append(ipaddress.ip_address(candidate).compressed)
        except ValueError:
            continue
    for match in re.finditer(r"https?://[^\s)\"'<>]+", text):
        candidate = match.group(0).rstrip(".,;:!?")
        if candidate not in found["urls"]:
            found["urls"].append(candidate)
    for key in found:
        found[key] = list(dict.fromkeys(found[key]))[:25]
    return found

def _twitter_relationships(tweets: List[Dict[str, Any]], users: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    rels: List[Dict[str, Any]] = []
    seen = set()

    def add(source: str, relation: str, target: str, target_type: str) -> None:
        if not source or not target:
            return
        key = (source, relation, target)
        if key not in seen:
            seen.add(key)
            rels.append({"source": source, "relation": relation, "target": target, "target_type": target_type})

    for tweet in tweets:
        tid = tweet.get("id") or ""
        author = (tweet.get("author") or {}).get("username") or ""
        if tid and author:
            add(tid, "authored_by", author, "user")
        for mention in (tweet.get("entities") or {}).get("mentions", []) or []:
            username = mention.get("username") if isinstance(mention, dict) else mention
            if tid and username:
                add(tid, "mentions", username.lstrip("@"), "user")
        iocs = extract_twitter_iocs(tweet)
        for url in iocs["urls"]:
            add(tid, "references", url, "url")
        for domain in iocs["domains"]:
            add(tid, "references", domain, "domain")
        for ip in iocs["ips"]:
            add(tid, "references", ip, "ip")
        for file_hash in iocs["hashes"]:
            add(tid, "references", file_hash, "hash")
        for cve in iocs["cves"]:
            add(tid, "references", cve, "cve")
        if tid and tweet.get("reply_to"):
            add(tid, "replies_to", tweet["reply_to"], "tweet")
        if tid and isinstance(tweet.get("quoted_tweet"), dict) and tweet["quoted_tweet"].get("id"):
            add(tid, "quotes", tweet["quoted_tweet"]["id"], "tweet")
        if tid and tweet.get("conversation_id"):
            add(tid, "part_of", tweet["conversation_id"], "conversation")
    for user in users:
        username = user.get("username") or ""
        for follower_id in user.get("_follower_ids", []) or []:
            add(str(follower_id), "follows", username, "user")
    return rels

def _twitter_screen_name(value: str) -> str:
    value = (value or "").strip().lstrip("@")
    if not value:
        return ""
    if "/" in value:
        value = value.rstrip("/").split("/")[-1]
    value = value.split("?")[0].strip()
    if not re.match(r"^[A-Za-z0-9_]{1,15}$", value):
        return ""
    return value

def query_twitter_user_tweets(username: str, api_key: str, cursor: str = "",
                              include_replies: bool = False,
                              force_refresh: bool = False) -> Dict[str, Any]:
    name = _twitter_screen_name(username)
    if not name:
        return {"error": "Invalid X username (1-15 letters/numbers/underscore)"}
    params: Dict[str, Any] = {"userName": name}
    if cursor:
        params["cursor"] = cursor[:500]
    if include_replies:
        params["includeReplies"] = True
    cache_key = _twitter_key(api_key, f"user_tweets:{name.lower()}:{params.get('cursor', '')}:{bool(include_replies)}")
    cached = None if force_refresh else _twitter_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _twitter_get("/twitter/user/last_tweets", api_key, params)
    if _twitter_is_error(raw):
        return raw
    items = _twitter_tweet_items(raw)
    tweets = [normalize_twitter_tweet(x) for x in items]
    tweets = [t for t in tweets if t.get("id")]
    for tweet in tweets:
        tweet["iocs"] = extract_twitter_iocs(tweet)
    next_cursor = _twitter_next_cursor(raw)
    has_next_page = _twitter_has_next_page(raw, next_cursor)
    if items and not tweets:
        logger.warning(
            "TwitterAPI.io @%s parser extracted zero canonical tweets from %d raw items keys=%s",
            name,
            len(items),
            _twitter_response_keys(raw),
        )
    logger.info(
        "TwitterAPI.io @%s normalized raw_tweets=%d normalized=%d next_page=%s cursor_present=%s",
        name,
        len(items),
        len(tweets),
        has_next_page,
        bool(next_cursor),
    )
    result = {"source": "Twitter/X", "tweets": tweets,
              "pagination": {"has_next_page": has_next_page,
                             "next_cursor": next_cursor},
              "diagnostics": {
                  "response_keys": _twitter_response_keys(raw),
                  "provider_tweets": len(items),
                  "normalized_tweets": len(tweets),
                  "cursor_present": bool(next_cursor),
                  "has_next_page": has_next_page,
              },
              "relationships": _twitter_relationships(tweets, []), "collected_at": raw.get("_collected_at", "")}
    _twitter_cache_set(cache_key, result, _TWITTER_CACHE_TTL["tweets"])
    return result

ABUSEIPDB_API_BASE = "https://api.abuseipdb.com/api/v2"
# Read-only allowlist. Write/report endpoints (report, bulk-report,
# clear-address) are never reachable from MANTIS: passive lookups only.
ABUSEIPDB_READ_ENDPOINTS = ("/check", "/reports", "/check-block")
# Official category names (abuseipdb.com/categories). Unknown IDs preserved.
ABUSEIPDB_CATEGORIES = {
    1: "DNS Compromise", 2: "DNS Poisoning", 3: "Fraud Orders",
    4: "DDoS Attack", 5: "FTP Brute-Force", 6: "Ping of Death",
    7: "Phishing", 8: "Fraud VoIP", 9: "Open Proxy", 10: "Web Spam",
    11: "Email Spam", 12: "Blog Spam", 13: "VPN IP", 14: "Port Scan",
    15: "Hacking", 16: "SQL Injection", 17: "Spoofing", 18: "Brute-Force",
    19: "Bad Web Bot", 20: "Exploited Host", 21: "Web App Attack",
    22: "SSH", 23: "IoT Targeted",
}
_ABUSEIPDB_CACHE: Dict[str, Any] = {}
_ABUSEIPDB_CACHE_TTL = {"hit": 43200, "empty": 21600}

def _abuseipdb_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _ABUSEIPDB_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _ABUSEIPDB_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _abuseipdb_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_ABUSEIPDB_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _ABUSEIPDB_CACHE.pop(next(iter(_ABUSEIPDB_CACHE)), None)
        try:
            _ABUSEIPDB_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _abuseipdb_get(path: str, api_key: str, params: Dict[str, Any] = None, timeout: int = 20) -> Any:
    """Provider-specific GET helper. Only allowlisted read-only endpoints are
    reachable; report/bulk-report/clear-address are explicitly denied."""
    lowered = (path or "").lower().split("?")[0]
    # Segment match so that "/reports" never trips the "/report" marker.
    segments = [seg for seg in lowered.split("/") if seg]
    if "report" in segments or "bulk-report" in segments or "clear-address" in segments:
        return {"error": "AbuseIPDB write/report operation denied (passive-only integration)"}
    if lowered not in ABUSEIPDB_READ_ENDPOINTS:
        return {"error": "AbuseIPDB endpoint not allowlisted (passive-only integration)"}
    if not api_key:
        return {"error": "Missing AbuseIPDB API Key"}
    # Documented header auth (never query-string; never logged).
    headers = {"Accept": "application/json", "Key": api_key}
    try:
        resp = requests.get(f"{ABUSEIPDB_API_BASE}{path}", headers=headers, params=params or {}, timeout=timeout)
        if resp.status_code == 200:
            try:
                body = resp.json()
            except ValueError:
                body = None
            if not isinstance(body, dict) or not isinstance(body.get("data"), (dict, list)):
                return {"error": "AbuseIPDB returned a malformed response"}
            quota = _abuseipdb_quota(resp.headers)
            return {**body, "rate_limit": quota} if quota else body
        if resp.status_code in {401, 403}:
            return {"error": f"AbuseIPDB did not accept the API key: invalid key (HTTP {resp.status_code})", "error_code": "auth"}
        if resp.status_code == 402:
            return {"error": "AbuseIPDB request exceeds plan limits (HTTP 402)"}
        if resp.status_code == 422:
            return {"error": "AbuseIPDB refused the request as invalid (HTTP 422)"}
        if resp.status_code == 429:
            retry = resp.headers.get("Retry-After", "") if hasattr(resp, "headers") else ""
            hours = f", available again in about {max(1, round(int(retry) / 3600))} h" if str(retry).isdigit() else ""
            return {"error": f"AbuseIPDB daily rate limit reached (HTTP 429){hours}", "error_code": "rate_limit"}
        if 500 <= resp.status_code < 600:
            return {"error": f"AbuseIPDB provider error (HTTP {resp.status_code})"}
        return {"error": f"AbuseIPDB request failed (HTTP {resp.status_code})"}
    except requests.exceptions.Timeout:
        return {"error": "AbuseIPDB request timeout"}
    except Exception:
        return {"error": "AbuseIPDB could not be reached"}

def _abuseipdb_number(value: Any) -> Any:
    """A number AbuseIPDB reported, or None. Missing is not zero."""
    try:
        return None if value is None or isinstance(value, bool) else int(value)
    except (TypeError, ValueError):
        return None

def _abuseipdb_quota(headers: Any) -> Dict[str, int]:
    """Daily quota of the endpoint as sent with the answer."""
    found = {name: _abuseipdb_number((headers or {}).get(f"X-RateLimit-{name.title()}")) for name in ("limit", "remaining", "reset")}
    return {name: value for name, value in found.items() if value is not None}

def _abuseipdb_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))

def _abuseipdb_valid_ip(ip: str) -> str:
    normalized = normalize_ip(ip or "")
    if not normalized or not is_ip(normalized):
        return ""
    return normalized

def normalize_abuseipdb_category(category_id: Any) -> Dict[str, Any]:
    try:
        cid = int(category_id)
    except (TypeError, ValueError):
        return {"id": category_id, "name": ""}
    return {"id": cid, "name": ABUSEIPDB_CATEGORIES.get(cid, "")}

def normalize_abuseipdb_report(item: Any, ip: str = "") -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    categories = []
    raw_cats = item.get("categories") if isinstance(item.get("categories"), list) else []
    for cat in raw_cats:
        entry = normalize_abuseipdb_category(cat)
        if isinstance(entry.get("id"), int) or entry.get("name"):
            categories.append(entry)
    return {
        "reportedAt": item.get("reportedAt") or "",
        "comment": item.get("comment") or "",
        "categories": categories,
        "reporterId": item.get("reporterId"),
        "reporterCountryCode": item.get("reporterCountryCode") or "",
        "reporterCountryName": item.get("reporterCountryName") or "",
        "ip": ip,
    }

def _abuseipdb_relationships(ip: str, normalized: Dict[str, Any]) -> List[Dict[str, Any]]:
    rels: List[Dict[str, Any]] = []
    seen = set()

    def add(source: str, relation: str, target: str, target_type: str) -> None:
        if not source or not target:
            return
        key = (source, relation, target)
        if key not in seen:
            seen.add(key)
            rels.append({"source": source, "relation": relation, "target": target, "target_type": target_type})

    network = normalized.get("network", {}) if isinstance(normalized, dict) else {}
    if network.get("isp"):
        add(ip, "belongs_to", network["isp"], "isp")
    if network.get("domain"):
        add(ip, "associated_with", network["domain"], "domain")
    for hostname in (normalized.get("hostnames", []) if isinstance(normalized, dict) else []) or []:
        add(ip, "resolves_as", hostname, "hostname")
    if network.get("country"):
        add(ip, "located_in", network["country"], "country")
    return rels

def normalize_abuseipdb_check(payload: Any, max_age: int = 90) -> Dict[str, Any]:
    """AbuseIPDB confidence stays provider-specific. No malicious/benign,
    safe/unsafe inference is generated here."""
    normalized: Dict[str, Any] = {
        "source": "AbuseIPDB",
        "kind": "check",
        "ip": "",
        "max_age_days": max_age,
        "score": None,
        "whitelist": None,
        "tor": None,
        "is_public": None,
        "total_reports": None,
        "distinct_users": None,
        "last_reported": "",
        "network": {"country_code": "", "country": "", "usage_type": "", "isp": "",
                    "domain": "", "ip_version": None},
        "hostnames": [],
        "recent_reports": [],
        "relationships": [],
    }
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return normalized
    score, total, users, version = (_abuseipdb_number(data.get(key)) for key in ("abuseConfidenceScore", "totalReports", "numDistinctUsers", "ipVersion"))
    ip = data.get("ipAddress") or ""
    normalized.update({
        "ip": ip,
        "score": None if score is None else max(0, min(100, score)),
        "whitelist": data.get("isWhitelisted") if isinstance(data.get("isWhitelisted"), bool) else None,
        "tor": data.get("isTor") if isinstance(data.get("isTor"), bool) else None,
        "is_public": data.get("isPublic") if isinstance(data.get("isPublic"), bool) else None,
        "total_reports": total,
        "distinct_users": users,
        "last_reported": data.get("lastReportedAt") or "",
        "network": {
            "country_code": data.get("countryCode") or "",
            "country": data.get("countryName") or "",
            "usage_type": data.get("usageType") or "",
            "isp": data.get("isp") or "",
            "domain": data.get("domain") or "",
            "ip_version": version,
        },
        "hostnames": [h for h in (data.get("hostnames") or []) if isinstance(h, str) and h.strip()],
    })
    recent = []
    reports = data.get("reports") if isinstance(data.get("reports"), list) else []
    for item in reports[:25]:
        entry = normalize_abuseipdb_report(item, ip)
        if entry:
            recent.append(entry)
    normalized["recent_reports"] = recent
    normalized["relationships"] = _abuseipdb_relationships(ip, normalized)
    return normalized

def query_abuseipdb(ip: str, api_key: str, max_age: int = 90) -> Dict[str, Any]:
    valid_ip = _abuseipdb_valid_ip(ip)
    if not valid_ip:
        return {"error": "AbuseIPDB supports IP addresses only (invalid IP, not a domain/URL/hash)."}
    try:
        max_age = max(1, min(int(max_age or 90), 365))
    except (TypeError, ValueError):
        max_age = 90
    cache_key = f"abuseipdb:check:{valid_ip}:{max_age}:{_key_owner((api_key or '').strip())}"
    cached = _abuseipdb_cache_get(cache_key)
    if cached is not None:
        return cached
    # verbose=1 keeps countryName + recent reports in ONE request.
    raw = _abuseipdb_get("/check", api_key, {"ipAddress": valid_ip, "maxAgeInDays": max_age, "verbose": 1})
    if _abuseipdb_is_error(raw):
        return raw
    result: Dict[str, Any] = {"data": (raw.get("data") if isinstance(raw, dict) else None) or raw,
                              "normalized": normalize_abuseipdb_check(raw, max_age), "collected_at": _utc_now()}
    if raw.get("rate_limit"):
        result["rate_limit"] = raw["rate_limit"]
    _abuseipdb_cache_set(cache_key, result,
                          _ABUSEIPDB_CACHE_TTL["hit"] if result["normalized"]["total_reports"] else _ABUSEIPDB_CACHE_TTL["empty"])
    return result

def query_abuseipdb_reports(ip: str, api_key: str, max_age: int = 90, page: int = 1, per_page: int = 25) -> Dict[str, Any]:
    """Lazy full report history with documented pagination. Never called
    during the initial lookup."""
    valid_ip = _abuseipdb_valid_ip(ip)
    if not valid_ip:
        return {"error": "AbuseIPDB supports IP addresses only (invalid IP, not a domain/URL/hash)."}
    try:
        max_age = max(1, min(int(max_age or 90), 365))
    except (TypeError, ValueError):
        max_age = 90
    try:
        page = max(1, int(page or 1))
    except (TypeError, ValueError):
        page = 1
    try:
        per_page = max(1, min(int(per_page or 25), 100))
    except (TypeError, ValueError):
        per_page = 25
    cache_key = f"abuseipdb:reports:{valid_ip}:{max_age}:{page}:{per_page}:{_key_owner((api_key or '').strip())}"
    cached = _abuseipdb_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _abuseipdb_get("/reports", api_key, {"ipAddress": valid_ip, "maxAgeInDays": max_age, "page": page, "perPage": per_page})
    if _abuseipdb_is_error(raw):
        return raw
    data = raw.get("data") if isinstance(raw, dict) else None
    items = []
    total, last_page = 0, page
    if isinstance(data, dict):
        try:
            total = int(data.get("total", 0) or 0)
        except (TypeError, ValueError):
            total = 0
        try:
            last_page = int(data.get("lastPage", page) or page)
        except (TypeError, ValueError):
            last_page = page
        for item in (data.get("results") if isinstance(data.get("results"), list) else []):
            entry = normalize_abuseipdb_report(item, valid_ip)
            if entry:
                items.append(entry)
    result = {"ip": valid_ip, "reports": items,
              "pagination": {"page": page, "per_page": per_page, "total": total, "last_page": last_page,
                             "next_page": page + 1 if page < last_page else None},
              "relationships": [{"source": valid_ip, "relation": "has_abuse_report",
                                 "target": f"report@{r['reportedAt']}" if r.get("reportedAt") else "report",
                                 "target_type": "report"} for r in items if r.get("reportedAt")]
                             + [{"source": f"report@{r['reportedAt']}", "relation": "categorized_as",
                                 "target": c["name"] or f"category {c['id']}", "target_type": "category"}
                                for r in items if r.get("reportedAt") for c in r.get("categories", [])]}
    _abuseipdb_cache_set(cache_key, result, _ABUSEIPDB_CACHE_TTL["hit"] if items else _ABUSEIPDB_CACHE_TTL["empty"])
    return result

def query_abuseipdb_check_block(cidr: str, api_key: str, max_age: int = 30) -> Dict[str, Any]:
    """Explicit CIDR queries for Infra Search. Per-address rows only; a subnet
    with reports is never labeled malicious as a whole."""
    value = (cidr or "").strip()
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        return {"error": "AbuseIPDB check-block requires valid CIDR notation (e.g. 192.0.2.0/24)."}
    if (network.version == 4 and not 16 <= network.prefixlen <= 32) or \
       (network.version == 6 and not 32 <= network.prefixlen <= 128):
        return {"error": "AbuseIPDB check-block supports IPv4 /16–/32 and IPv6 /32–/128 (tighter plan limits enforced server-side)."}
    try:
        max_age = max(1, min(int(max_age or 30), 365))
    except (TypeError, ValueError):
        max_age = 30
    cache_key = f"abuseipdb:block:{str(network)}:{max_age}:{_key_owner((api_key or '').strip())}"
    cached = _abuseipdb_cache_get(cache_key)
    if cached is not None:
        return cached
    raw = _abuseipdb_get("/check-block", api_key, {"network": str(network), "maxAgeInDays": max_age})
    if _abuseipdb_is_error(raw):
        return raw
    data = raw.get("data") if isinstance(raw, dict) else {}
    if not isinstance(data, dict):
        data = {}
    addresses = []
    for entry in (data.get("reportedAddress") if isinstance(data.get("reportedAddress"), list) else []):
        if not isinstance(entry, dict) or not entry.get("ipAddress"):
            continue
        try:
            score = int(entry.get("abuseConfidenceScore", 0) or 0)
        except (TypeError, ValueError):
            score = 0
        try:
            count = int(entry.get("numReports", 0) or 0)
        except (TypeError, ValueError):
            count = 0
        addresses.append({"ip": entry["ipAddress"], "score": max(0, min(100, score)),
                          "reports": count, "last_reported": entry.get("mostRecentReport") or "",
                          "country": entry.get("countryCode") or ""})
    result = {"source": "AbuseIPDB", "kind": "check_block", "cidr": str(network),
              "network": {"address": data.get("networkAddress") or "", "netmask": data.get("netmask") or "",
                          "min": data.get("minAddress") or "", "max": data.get("maxAddress") or "",
                          "possible_hosts": data.get("numPossibleHosts"),
                          "description": data.get("addressSpaceDesc") or ""},
              "reported_addresses": addresses,
              "relationships": [{"source": str(network), "relation": "contains_reported",
                                 "target": a["ip"], "target_type": "ip"} for a in addresses]}
    _abuseipdb_cache_set(cache_key, result, _ABUSEIPDB_CACHE_TTL["hit"] if addresses else _ABUSEIPDB_CACHE_TTL["empty"])
    return result

# NOTE (deferred): GET /api/v2/blacklist is not integrated. MANTIS has no
# feed/watchlist feature, blacklist params are partly subscriber-gated, and
# standard-plan daily limits (5/day) make on-demand calls wasteful.

THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"
THREATFOX_KEYWORD_LIMIT = 100


def _threatfox_post(payload: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """One read-only ThreatFox query. A refused or failed query is an error, never an empty result."""
    if not (api_key or "").strip():
        return {"error": "ThreatFox: Auth-Key required in Settings"}
    headers = {"Content-Type": "application/json", "Auth-Key": api_key.strip()}
    raw = _json_request("POST", THREATFOX_API, "ThreatFox", headers=headers, json=payload)
    if not isinstance(raw, dict):
        return {"error": "ThreatFox sent an unreadable answer"}
    if raw.get("error"):
        if re.search(r"timed? ?out", str(raw.get("message") or ""), re.IGNORECASE):
            return {"error": "ThreatFox request timed out"}
        return {"error": raw["error"]}
    if raw.get("id") and raw.get("ioc"):  # a record requested by ID is documented without the usual envelope
        return {"query_status": "ok", "data": [raw]}
    status = str(raw.get("query_status") or "").lower()
    if status == "ok":
        return {**raw, "data": [raw["data"]]} if isinstance(raw.get("data"), dict) else raw
    if status.startswith("no_result"):
        return {"query_status": status, "data": []}
    if "auth" in status or "key" in status:
        return {"error": "ThreatFox did not accept the Auth-Key: invalid key (401)"}
    return {"error": f"ThreatFox refused the query: {status[:80] or 'no status'}"}


def threatfox_broader_match(record: Any, indicator: str) -> bool:
    """True if a record of a text search only contains the address and belongs to another indicator."""
    ioc = str((record or {}).get("ioc") or "").strip().lower() if isinstance(record, dict) else ""
    wanted = (indicator or "").strip().lower()
    if not ioc or ioc == wanted:
        return False
    try:
        host = urllib.parse.urlsplit(ioc if "://" in ioc else f"//{ioc}").hostname or ""
    except ValueError:
        host = ""
    return host != wanted


def query_threatfox(indicator: str, api_key: str) -> Dict[str, Any]:
    paused = _paused("threatfox", api_key)
    if paused:
        return paused
    if is_hash(indicator):
        if get_hash_type(indicator) not in {"md5", "sha256"}:
            return {"error": "ThreatFox hash lookup is not supported for this type. Use MD5 or SHA-256."}
        return _threatfox_post({"query": "search_hash", "hash": indicator}, api_key)

    if not is_ip(indicator):
        return _threatfox_post({"query": "search_ioc", "search_term": indicator, "exact_match": True}, api_key)

    # Addresses are stored with a port, so only the text search finds them.
    results = {"exact": _pause("threatfox", api_key, _threatfox_post({"query": "search_ioc", "search_term": indicator, "exact_match": True}, api_key))}
    if not _rate_limited(results["exact"]):
        results["associations"] = _threatfox_post({"query": "search_ioc", "search_term": indicator, "exact_match": False}, api_key)
    merged: Dict[str, Any] = {}
    errors = []
    for key in ("exact", "associations"):
        data = results.get(key)
        if isinstance(data, dict) and data.get("error"):
            errors.append(str(data["error"]))
        for item in (data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), list) else []):
            if isinstance(item, dict):
                merged.setdefault(str(item.get("id") or json.dumps(item, sort_keys=True)), item)
    if not merged:
        return {"error": errors[0]} if errors else {"query_status": "no_result", "data": []}
    records = list(merged.values())
    result = {"query_status": "ok", "data": records}
    broader = [r.get("id") for r in records if threatfox_broader_match(r, indicator)]
    if broader:
        result["broader_ids"] = broader
    if errors:
        result["partial_error"] = errors[0]
    return result


def query_threatfox_ioc(ioc_id: str, api_key: str) -> Dict[str, Any]:
    return _threatfox_post({"query": "ioc", "id": ioc_id}, api_key)

MALWAREBAZAAR_URL = "https://mb-api.abuse.ch/api/v1/"
_MALWAREBAZAAR_TTL = {"hit": 21600, "miss": 3600}

def _malwarebazaar_post(body: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """One request to https://bazaar.abuse.ch/api/. "No record" is a valid answer; provider text is not passed on."""
    if not (api_key or "").strip():
        return {"error": "MalwareBazaar Auth-Key required in API Keys settings"}
    try:
        resp = requests.post(MALWAREBAZAAR_URL, data=body, headers={"Auth-Key": api_key.strip()}, timeout=20)
    except requests.exceptions.Timeout:
        return {"error": "MalwareBazaar timed out"}
    except Exception:
        return {"error": "MalwareBazaar could not be reached"}
    try:
        answer = resp.json()
    except ValueError:
        answer = None
    status = str(answer.get("query_status") or "").lower() if isinstance(answer, dict) else ""
    if resp.status_code == 401 or status in {"no_api_key", "unknown_auth_key", "invalid_api_key"}:
        return {"error": "MalwareBazaar did not accept the Auth-Key: invalid key (HTTP 401)"}
    if resp.status_code == 403 or status == "user_blacklisted":
        return {"error": "MalwareBazaar: access denied for this account (HTTP 403)"}
    if resp.status_code == 429:
        return {"error": "MalwareBazaar rate limit reached (HTTP 429)"}
    if resp.status_code != 200:
        return {"error": f"MalwareBazaar provider error (HTTP {resp.status_code})"}
    if re.fullmatch(r"no_results?|\w+_not_found", status) or status == "ok" and answer.get("data") == []:
        return {"query_status": status, "data": [], "lookup_status": "no_records", "note": "MalwareBazaar has no matching sample.", "collected_at": _utc_now()}
    if status == "ok" and isinstance(answer.get("data"), list):
        return {**answer, "collected_at": _utc_now()}
    if status.startswith(("illegal_", "no_")):
        return {"error": "MalwareBazaar did not accept the search value", "query_status": status}
    return {"error": "MalwareBazaar returned a malformed response"}

def query_malwarebazaar(file_hash: str, api_key: str) -> Dict[str, Any]:
    """Metadata of one sample. Related samples are searched only when the analyst asks for them."""
    value = (file_hash or "").strip().lower()
    if get_hash_type(value) not in {"md5", "sha1", "sha256"}:
        return {"lookup_status": "not_applicable", "note": "MalwareBazaar looks up MD5, SHA-1 and SHA-256 hashes."}
    if not (api_key or "").strip():
        return {"error": "MalwareBazaar Auth-Key required in API Keys settings"}
    cache_key = f"malwarebazaar:get_info:{value}:{_key_owner(api_key.strip())}"
    cached = _b1_get(cache_key) or _load_answer(_BATCH1_CACHE, cache_key)
    if cached is not None:
        return cached
    result = _malwarebazaar_post({"query": "get_info", "hash": value}, api_key)
    if not result.get("error"):
        ttl = _MALWAREBAZAAR_TTL["miss" if result.get("lookup_status") else "hit"]
        _b1_set(cache_key, result, ttl)
        _save_answer(cache_key, result, ttl)
    return result

YARAIFY_URL = "https://yaraify-api.abuse.ch/api/v1/"
_YARAIFY_HASHES = {"md5", "sha1", "sha256", "sha3_384"}
YARAIFY_KEYWORD_LIMIT = 100

def _yaraify_post(body: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """One request to https://yaraify.abuse.ch/api/. "No record" is a valid answer; provider text is not passed on."""
    if not (api_key or "").strip():
        return {"error": "YARAify Auth-Key required in API Keys settings"}
    try:
        resp = requests.post(YARAIFY_URL, json=body, headers={"Auth-Key": api_key.strip()}, timeout=20)
    except requests.exceptions.Timeout:
        return {"error": "YARAify timed out"}
    except Exception:
        return {"error": "YARAify could not be reached"}
    try:
        answer = resp.json()
    except ValueError:
        answer = None
    status = str(answer.get("query_status") or "").lower() if isinstance(answer, dict) else ""
    if resp.status_code == 401 or status in {"no_api_key", "unknown_auth_key", "invalid_api_key"}:
        return {"error": "YARAify did not accept the Auth-Key: invalid key (HTTP 401)"}
    if resp.status_code == 403 or status == "user_blacklisted":
        return {"error": "YARAify: access denied for this account (HTTP 403)"}
    if resp.status_code == 429:
        return {"error": "YARAify rate limit reached (HTTP 429)"}
    # YARAify documents no status for an unknown hash. These are the ones of the abuse.ch services.
    if resp.status_code in {200, 404} and (re.fullmatch(r"no_results?|(\w+_)?not_found", status) or status == "ok" and answer.get("data") in ([], {}, None)):
        return {"query_status": status, "data": [], "lookup_status": "no_records", "note": "YARAify has no matching file.", "collected_at": _utc_now()}
    if resp.status_code != 200:
        return {"error": f"YARAify provider error (HTTP {resp.status_code})"}
    if status == "ok" and isinstance(answer.get("data"), (dict, list)):
        return {**answer, "collected_at": _utc_now()}
    if status.startswith(("illegal_", "invalid_", "no_")):
        return {"error": "YARAify did not accept the search value", "query_status": status}
    return {"error": "YARAify returned a malformed response"}

def _yaraify_objects(value: Any) -> List[Dict[str, Any]]:
    return [v for v in value if isinstance(v, dict)] if isinstance(value, list) else []

def yaraify_summary(value: Any) -> Dict[str, Any]:
    """The file and the rule matches in one YARAify answer. lookup_hash returns one object, searches return a list."""
    data = value.get("data") if isinstance(value, dict) else None
    out: Dict[str, Any] = {"file": {}, "files": _yaraify_objects(data), "tasks": 0, "rules": [], "hidden_rules": 0, "clamav": []}
    if not isinstance(data, dict):
        return out
    tasks = _yaraify_objects(data.get("tasks"))
    out.update(file=data["metadata"] if isinstance(data.get("metadata"), dict) else {}, tasks=len(tasks))
    rules, hidden = {}, set()
    for task in tasks:
        clamav = task.get("clamav_results")
        out["clamav"] += [str(c) for c in clamav if c and str(c) not in out["clamav"]] if isinstance(clamav, list) else []
        found = [("file", r) for r in _yaraify_objects(task.get("static_results"))]
        for part in _yaraify_objects(task.get("unpack_results")):
            found += [("unpacked", r) for r in _yaraify_objects(part.get("unpacked_yara_matches"))]
        for where, rule in found:
            name, uuid = str(rule.get("rule_name") or ""), str(rule.get("yarahub_uuid") or "")
            if name.lower() in {"", "xxx"}:
                hidden.add((where, str(rule.get("tlp") or "")))
                continue
            entry = rules.setdefault((uuid or name, where), {"name": name, "uuid": "" if uuid == "xxx" else uuid, "where": where})
            entry.setdefault("tlp", str(rule.get("tlp") or ""))
    out.update(rules=list(rules.values()), hidden_rules=len(hidden))
    return out

def query_yaraify_hash(file_hash: str, api_key: str) -> Dict[str, Any]:
    """The YARAify scan results of one file, with one request."""
    value = (file_hash or "").strip().lower()
    kind = get_hash_type(value)
    if kind not in _YARAIFY_HASHES:
        return {"lookup_status": "not_applicable", "note": "YARAify looks up MD5, SHA-1, SHA-256 and SHA3-384 hashes."}
    if not (api_key or "").strip():
        return {"error": "YARAify Auth-Key required in API Keys settings"}
    cache_key = f"yaraify:lookup_hash:{value}:{_key_owner(api_key.strip())}"
    cached = _b1_get(cache_key) or _load_answer(_BATCH1_CACHE, cache_key)
    if cached is not None:
        return cached
    result = _yaraify_post({"query": "lookup_hash", "search_term": value}, api_key)
    if isinstance(result.get("data"), dict):
        meta = yaraify_summary(result)["file"]
        returned = str(meta.get(kind if kind == "sha3_384" else f"{kind}_hash") or "").lower()
        if returned and returned != value:
            return {"error": "YARAify returned the record of another file"}
    if not result.get("error"):
        ttl = _MALWAREBAZAAR_TTL["miss" if result.get("lookup_status") else "hit"]
        _b1_set(cache_key, result, ttl)
        _save_answer(cache_key, result, ttl)
    return result

def yaraify_with_local_rules(file_hash: str, api_key: str) -> Dict[str, Any]:
    """The YARAify answer next to local rules for the same file. Local rules are added in every state and never change it."""
    result = query_yaraify_hash(file_hash, api_key)
    summary = yaraify_summary(result)
    hashes = [file_hash.strip().lower()] + [str(summary["file"].get(k) or "").lower() for k in ("md5_hash", "sha1_hash", "sha256_hash", "sha3_384")]
    try:
        import yara_repos
        local = yara_repos.rules_for_file(list(dict.fromkeys(hashes)), summary["rules"])
    except Exception:
        logger.exception("Local YARA rules could not be searched")
        local = {"error": "The local YARA rules could not be searched."}
    return {**result, "local_rules": local}

def query_tf_keyword(keyword: str, query_type: str, api_key: str) -> Dict[str, Any]:
    field = {"taginfo": "tag", "malwareinfo": "malware"}.get(query_type)
    if not field:
        return {"error": "Invalid query_type for ThreatFox"}
    result = _threatfox_post({"query": query_type, field: keyword, "limit": THREATFOX_KEYWORD_LIMIT}, api_key)
    return result if result.get("error") else {**result, "limit": THREATFOX_KEYWORD_LIMIT}

def query_mb_keyword(keyword: str, query_type: str, api_key: str) -> Dict[str, Any]:
    # query_type maps to MalwareBazaar's supported malware/sample pivots.
    payload = {"query": query_type}
    if query_type == "get_taginfo": payload["tag"] = keyword
    elif query_type == "get_siginfo": payload["signature"] = keyword
    elif query_type == "get_yarainfo": payload["yara_rule"] = keyword
    elif query_type == "get_clamavinfo": payload["clamav"] = keyword
    elif query_type == "get_imphash": payload["imphash"] = keyword
    elif query_type == "get_tlsh": payload["tlsh"] = keyword
    elif query_type == "get_telfhash": payload["telfhash"] = keyword
    elif query_type == "get_gimphash": payload["gimphash"] = keyword
    elif query_type == "get_dhash_icon": payload["dhash_icon"] = keyword
    elif query_type == "get_file_type": payload["file_type"] = keyword
    elif query_type == "get_subjectinfo": payload["subject_cn"] = keyword
    elif query_type == "get_issuerinfo": payload["issuer_cn"] = keyword
    elif query_type == "get_certificate": payload["serial_number"] = keyword
    else: return {"error": "Invalid query_type for MalwareBazaar"}
    
    return _malwarebazaar_post(payload, api_key)

def query_yaraify_keyword(keyword: str, query_type: str, api_key: str) -> Dict[str, Any]:
    if query_type not in {"yara", "clamav", "imphash", "tlsh", "telfhash", "gimphash", "icon_dhash"}:
        return {"error": "Invalid query_type for YARAify"}
    query = "get_dhash_icon" if query_type == "icon_dhash" else f"get_{query_type}"
    return _yaraify_post({"query": query, "search_term": (keyword or "").strip(), "result_max": YARAIFY_KEYWORD_LIMIT}, api_key)

OTX_SECTIONS = {
    "file": ["general", "analysis"],
    "domain": ["general", "geo", "malware", "url_list", "passive_dns"],
    "hostname": ["general", "geo", "malware", "url_list", "passive_dns"],
    "IPv4": ["general", "reputation", "geo", "malware", "url_list", "passive_dns"],
    "IPv6": ["general", "reputation", "geo", "malware", "url_list", "passive_dns"],
    "url": ["general", "url_list"],
}

def _otx_str_list(values: Any) -> List[str]:
    out: List[str] = []
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, list):
        return out
    for v in values:
        if isinstance(v, str) and v.strip():
            out.append(v.strip())
        elif isinstance(v, dict):
            for key in ("username", "display_name", "name", "id", "value", "country", "label"):
                val = v.get(key)
                if isinstance(val, str) and val.strip():
                    out.append(val.strip())
                    break
    # de-dupe preserving order
    seen = set()
    uniq = []
    for item in out:
        if item not in seen:
            seen.add(item)
            uniq.append(item)
    return uniq

def _otx_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, dict):
        for key in ("username", "display_name", "name", "author_name", "login", "id", "value", "indicator"):
            text = _otx_text(value.get(key))
            if text:
                return text
        return ""
    if isinstance(value, list):
        return ", ".join([text for text in (_otx_text(v) for v in value) if text])
    return str(value).strip()

def _otx_first_nonempty(mapping: Any) -> str:
    if not isinstance(mapping, dict):
        return ""
    for key in sorted(mapping.keys()):
        val = mapping.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""

def _otx_count(value: Any) -> Any:
    """A count OTX reported, or None. Missing is not zero."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None

def _otx_failure(status: int = 0) -> str:
    """Error text without request details."""
    return {401: "OTX rejected the API key (401)", 403: "OTX denied access (403)", 429: "OTX rate limit reached (429)",
            504: "OTX timed out"}.get(status, f"Status {status}" if status else "OTX could not be reached")

def _otx_get(url: str, api_key: str, params: Any = None) -> tuple:
    """(data, error). ``data`` is None when OTX has no such record."""
    try:
        resp = requests.get(url, headers={"X-OTX-API-KEY": api_key}, params=params, timeout=30)
        if resp.status_code == 200:
            return resp.json(), ""
        return None, "" if resp.status_code == 404 else _otx_failure(resp.status_code)
    except requests.Timeout:
        return None, _otx_failure(504)
    except ValueError:
        return None, "OTX sent an unreadable response"
    except Exception:
        return None, _otx_failure()

def normalize_otx_pulse(p: Any) -> Dict[str, Any]:
    if not isinstance(p, dict):
        return {}
    industries = p.get("industries")
    if isinstance(industries, str):
        industries = [industries] if industries.strip() else []
    embedded = p.get("indicators")
    indicators = [
        {"indicator": row["indicator"], "type": row.get("type", "other")}
        for row in embedded[:200]
        if isinstance(row, dict) and isinstance(row.get("indicator"), str) and row["indicator"].strip()
    ] if isinstance(embedded, list) else []
    return {
        "id": _otx_text(p.get("id")),
        "name": _otx_text(p.get("name")),
        "description": _otx_text(p.get("description")),
        "author": _otx_text(p.get("author_name") or p.get("author")),
        "created": p.get("created") or "",
        "modified": p.get("modified") or "",
        "tags": _otx_str_list(p.get("tags")),
        "references": _otx_str_list(p.get("references")),
        "adversary": _otx_text(p.get("adversary")),
        "malware_families": _otx_str_list(p.get("malware_families")),
        "targeted_countries": _otx_str_list(p.get("targeted_countries") or p.get("targeted_countries_list")),
        "industries": _otx_str_list(industries),
        "attack_ids": _otx_str_list(p.get("attack_ids")),
        "tlp": _otx_text(p.get("tlp") or p.get("TLP")).lower(),
        "public": p.get("public"),
        "revision": p.get("revision"),
        "indicator_count": _otx_count(p.get("indicator_count", p.get("indicator-count", p.get("indicators_count",
            len(embedded) if isinstance(embedded, list) else None)))),
        "indicators": indicators,
    }

def _otx_extract_pulses(general: Any) -> List[Dict[str, Any]]:
    if not isinstance(general, dict):
        return []
    pulse_info = general.get("pulse_info") or {}
    pulses = pulse_info.get("pulses") if isinstance(pulse_info, dict) else None
    if pulses is None:
        pulses = general.get("pulses")
    if not isinstance(pulses, list):
        return []
    seen, out = set(), []
    for p in pulses:  # the same pulse ID once; equal titles stay separate pulses
        if isinstance(p, dict) and not (p.get("id") and str(p["id"]) in seen):
            seen.add(str(p.get("id") or ""))
            out.append(p)
    return out

def _otx_extract_pdns(section: Any) -> List[Dict[str, Any]]:
    if not isinstance(section, dict):
        return []
    raw = section.get("passive_dns")
    if raw is None:
        raw = section.get("passive_dns_records") or section.get("results") or section.get("data")
    if isinstance(raw, dict):
        raw = raw.get("records") or raw.get("passive_dns") or []
    if not isinstance(raw, list):
        return []
    out = []
    for r in raw:
        if not isinstance(r, dict):
            continue
        out.append({
            "record_type": r.get("record_type") or r.get("type") or "",
            "hostname": r.get("hostname") or "",
            "address": r.get("address") or r.get("ip") or "",
            "first": r.get("first") or r.get("first_seen") or "",
            "last": r.get("last") or r.get("last_seen") or "",
            "asn": _otx_text(r.get("asn")),
            "country": _otx_text(r.get("flag_title")),
        })
    return out

def _otx_extract_urls(section: Any) -> List[Dict[str, Any]]:
    if section is None:
        return []
    candidates: Any = None
    if isinstance(section, dict):
        inner = section.get("url_list")
        if isinstance(inner, dict) and isinstance(inner.get("url_list"), list):
            candidates = inner["url_list"]
        elif isinstance(inner, list):
            candidates = inner
        elif isinstance(section.get("url_list"), list):
            candidates = section.get("url_list")
        else:
            candidates = section.get("results") or section.get("data") or section.get("urls") or []
    elif isinstance(section, list):
        candidates = section
    if not isinstance(candidates, list):
        return []
    out = []
    for u in candidates:
        if isinstance(u, str):
            out.append({"url": u, "date": "", "result": {}})
            continue
        if not isinstance(u, dict):
            continue
        url_val = u.get("url") or u.get("result", {}).get("urlworker", {}).get("url") if isinstance(u.get("result"), dict) else u.get("url")
        if not url_val and isinstance(u.get("result"), dict):
            url_val = u["result"].get("url")
        out.append({
            "url": url_val or "",
            "date": u.get("date") or u.get("datetime") or u.get("created") or "",
            "httpcode": u.get("httpcode", u.get("status", "")),
            "hostname": _otx_text(u.get("hostname") or u.get("domain")),
        })
    return [x for x in out if x.get("url")]

def _otx_extract_malware(section: Any) -> List[Dict[str, Any]]:
    if not isinstance(section, dict):
        return []
    raw = section.get("data")
    if raw is None:
        raw = section.get("results") or section.get("malware") or []
    if not isinstance(raw, list):
        return []
    out = []
    for m in raw:
        if not isinstance(m, dict):
            continue
        detections = m.get("detections") if isinstance(m.get("detections"), dict) else {}
        out.append({
            "hash": m.get("hash") or "",
            "detections": detections,
            "detection": _otx_first_nonempty(detections),
            "timestamp": m.get("datetime_int") or m.get("date") or m.get("datetime") or m.get("created") or "",
        })
    return out

def normalize_otx_response(raw: Dict[str, Any], indicator: str, i_type: str) -> Dict[str, Any]:
    general = raw.get("general") if isinstance(raw, dict) else None
    raw_pulses = _otx_extract_pulses(general or {})
    pulses = [normalize_otx_pulse(p) for p in raw_pulses]
    pulse_count = 0
    if isinstance(general, dict):
        pi = general.get("pulse_info") or {}
        if isinstance(pi, dict) and isinstance(pi.get("count"), int):
            pulse_count = pi["count"]
        else:
            pulse_count = len(pulses)
    pdns = _otx_extract_pdns(raw.get("passive_dns") if isinstance(raw, dict) else None)
    urls = _otx_extract_urls(raw.get("url_list") if isinstance(raw, dict) else None)
    malware = _otx_extract_malware(raw.get("malware") if isinstance(raw, dict) else None)
    geo = raw.get("geo") if isinstance(raw, dict) and isinstance(raw.get("geo"), dict) else {}
    reputation = raw.get("reputation") if isinstance(raw, dict) and isinstance(raw.get("reputation"), dict) else {}
    analysis = raw.get("analysis") if isinstance(raw, dict) and isinstance(raw.get("analysis"), dict) else {}

    relationships: List[Dict[str, Any]] = []
    for p in pulses:
        pid = p.get("id") or p.get("name")
        if pid:
            relationships.append({"source": indicator, "relation": "mentioned_in", "target": pid, "target_type": "pulse"})
        if p.get("adversary"):
            relationships.append({"source": pid, "relation": "attributed_to", "target": p["adversary"], "target_type": "adversary"})
        for fam in p.get("malware_families", []) or []:
            relationships.append({"source": pid, "relation": "uses", "target": fam, "target_type": "malware_family"})
        for c in p.get("targeted_countries", []) or []:
            relationships.append({"source": pid, "relation": "targets", "target": c, "target_type": "country"})
        for ind in p.get("industries", []) or []:
            relationships.append({"source": pid, "relation": "targets", "target": ind, "target_type": "industry"})
        for aid in p.get("attack_ids", []) or []:
            relationships.append({"source": pid, "relation": "uses_technique", "target": aid, "target_type": "attack_id"})
        if p.get("indicator_count") is not None:
            relationships.append({"source": pid, "relation": "contains", "target": f"{p['indicator_count']} indicators", "target_type": "indicator_count"})
    for r in pdns:
        if i_type in ("domain", "hostname") and r.get("address"):
            relationships.append({"source": indicator, "relation": "resolves_to", "target": r["address"], "target_type": "ip"})
        elif i_type in ("IPv4", "IPv6") and r.get("hostname"):
            relationships.append({"source": indicator, "relation": "resolved_domain", "target": r["hostname"], "target_type": "domain"})
    for u in urls:
        if u.get("url"):
            relationships.append({"source": indicator, "relation": "associated_url", "target": u["url"], "target_type": "url"})
    for m in malware:
        if m.get("hash"):
            relationships.append({"source": indicator, "relation": "associated_malware", "target": m["hash"], "target_type": "hash"})

    return {
        "source": "AlienVault OTX",
        "overview": {"pulse_count": pulse_count, "pulses_loaded": len(pulses), "indicator": indicator, "indicator_type": i_type},
        "section_errors": raw.get("section_errors") or {} if isinstance(raw, dict) else {},
        "pulses": pulses,
        "infrastructure": {"passive_dns": pdns, "urls": urls, "geo": geo or {}},
        "malware": malware,
        "reputation": reputation or {},
        "analysis": analysis or {},
        "relationships": relationships,
    }

def query_otx(indicator: str, i_type: str, api_key: str) -> Dict[str, Any]:
    if not api_key:
        return {"error": "No API Key provided"}
    
    path_indicator = urllib.parse.quote(indicator, safe='') if i_type == "url" else indicator
    base_url = f"https://otx.alienvault.com/api/v1/indicators/{i_type}/{path_indicator}"
    
    res: Dict[str, Any] = {}
    sections = OTX_SECTIONS.get(i_type, ["general"])
    paused = _paused("otx", api_key)
    if paused:
        return paused
    # Nothing can be shown without the general section, so the others follow only after it was answered.
    answers = {"general": _otx_get(f"{base_url}/general", api_key)}
    _pause("otx", api_key, {"error": answers["general"][1]})
    others = [s for s in sections if s != "general"]
    if answers["general"][0] and others:
        with ThreadPoolExecutor(max_workers=len(others)) as executor:
            futures = {s: executor.submit(_otx_get, f"{base_url}/{s}", api_key) for s in others}
            answers.update({s: f.result() for s, f in futures.items()})
    res = {s: data for s, (data, _) in answers.items()}
    # An optional section that failed is named, and never stored as if it were its data.
    failed = {s: error for s, (_, error) in answers.items() if error}
    if not res.get("general"):
        return {"error": failed.get("general") or "Not Found"}
    if failed:
        res["section_errors"] = failed

    try:
        res["normalized"] = normalize_otx_response(res, indicator, i_type)
    except Exception as e:
        logging.getLogger("mantis.otx").warning("OTX response could not be normalized: %s", type(e).__name__)
        res["normalized"] = {"error": "The OTX response has an unexpected format", "source": "AlienVault OTX"}

    return res

def query_otx_pulse(keyword: str, api_key: str) -> Dict[str, Any]:
    if not api_key: return {"error": "No API Key provided"}
    url = "https://otx.alienvault.com/api/v1/search/pulses"
    data, error = _otx_get(url, api_key, {"q": keyword})
    if data is None:
        return {"error": error or "Not Found"}
    if isinstance(data, dict) and isinstance(data.get("results"), list):
        data["normalized_pulses"] = [normalize_otx_pulse(p) for p in data["results"] if isinstance(p, dict)]
    return data

def _otx_indicator_items(data: Any) -> List[Dict[str, Any]]:
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    if not isinstance(data, dict):
        return []
    for key in ("results", "indicators", "data", "items"):
        value = data.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
        if isinstance(value, dict):
            nested = _otx_indicator_items(value)
            if nested:
                return nested
    if data.get("indicator") or data.get("value"):
        return [data]
    return []

def query_otx_pulse_indicators(pulse_id: str, api_key: str, limit: int = 100) -> Dict[str, Any]:
    api_key = api_key.strip()
    if not api_key:
        return {"error": "Add an AlienVault OTX API key in API Keys settings.", "status": 401}
    pid = (pulse_id or "").strip()
    if not pid:
        return {"error": "Missing Pulse ID"}
    try:
        limit = max(1, min(int(limit or 100), 1000))
    except (TypeError, ValueError):
        limit = 100
    headers = {"X-OTX-API-KEY": api_key}
    indicators: List[Dict[str, Any]] = []
    encoded_pid = urllib.parse.quote(pid, safe='')
    pulse_url = f"https://otx.alienvault.com/api/v1/pulses/{encoded_pid}"
    indicator_url = f"{pulse_url}/indicators"
    url = indicator_url
    params = {"limit": min(limit, 100), "include_inactive": 0}
    status = 200
    incomplete = False
    has_more = False
    visited = set()
    try:
        while len(indicators) < limit:
            request_page = (url, tuple(params.items()))
            if len(visited) >= 10 or request_page in visited:
                incomplete = True
                break
            visited.add(request_page)
            resp = requests.get(url, headers=headers, params=params, timeout=30, allow_redirects=False)
            if resp.status_code != 200:
                status = resp.status_code
                incomplete = True
                break
            data = resp.json()
            batch = _otx_indicator_items(data)
            indicators.extend(batch)
            nxt = data.get("next") if isinstance(data, dict) else None
            has_more = bool(nxt) or len(indicators) > limit
            if not batch or not nxt or len(indicators) >= limit:
                break
            if isinstance(nxt, str):
                next_url = urllib.parse.urljoin(url, nxt)
                if next_url.split("?", 1)[0] != indicator_url:
                    incomplete = True
                    break
                url = next_url
                params = {}
            else:
                params["page"] = params.get("page", len(visited)) + 1
        if not indicators and status in (200, 403, 404):
            detail_resp = requests.get(pulse_url, headers=headers, timeout=30, allow_redirects=False)
            if detail_resp.status_code == 200:
                detail = detail_resp.json()
                embedded = detail.get("indicators") if isinstance(detail, dict) else None
                if isinstance(embedded, list):
                    indicators = _otx_indicator_items(embedded)
                    declared_count = detail.get("indicator_count", detail.get("indicator-count"))
                    has_more = len(indicators) > limit or (
                        isinstance(declared_count, int) and declared_count > len(indicators)
                    )
                    if indicators or declared_count == 0 or (status == 200 and not has_more):
                        status = 200
                        incomplete = False
            elif status == 200 or detail_resp.status_code == 401:
                status = detail_resp.status_code
        if not indicators and status != 200:
            message = {
                401: "OTX rejected the API key. Check it in API Keys settings.",
                403: "OTX returned HTTP 403 for this pulse. Open it on OTX to check access.",
                404: "This pulse is unavailable on OTX. It may have been removed or made private.",
                429: "OTX rate limit reached. Wait a moment and try again.",
            }.get(status, f"OTX could not load the pulse indicators (HTTP {status}).")
            if status == 403:
                try:
                    account = requests.get("https://otx.alienvault.com/api/v1/users/me",
                                           headers=headers, timeout=6, allow_redirects=False)
                    if account.status_code == 200:
                        message = "OTX accepted your API key but denied access to this pulse’s indicators. Open the pulse on OTX."
                    elif account.status_code == 401:
                        message = "OTX rejected the API key. Check it in API Keys settings."
                except requests.RequestException:
                    pass
            return {"error": message, "status": status}
        indicators = indicators[:limit]
        grouped: Dict[str, List[str]] = {}
        for item in indicators:
            itype = str(item.get("type") or "other").strip() or "other"
            val = _otx_text(item.get("indicator") or item.get("value") or item.get("hostname") or item.get("domain") or item.get("url") or item.get("hash"))
            if val:
                grouped.setdefault(itype, []).append(val)
        return {"pulse_id": pid, "count": len(indicators), "grouped": grouped, "indicators": indicators,
                "has_more": has_more, "incomplete": incomplete}
    except requests.Timeout:
        return {"error": "OTX timed out. Try loading the indicators again.", "status": 504}
    except (requests.RequestException, ValueError):
        return {"error": "Could not read the OTX response. Try loading the indicators again.", "status": 502}



THREATBOOK_API_BASE = "https://api.threatbook.io"
# Quota-aware cache (seconds): successful results 24h, neutral/empty 12h,
# provider errors short/no cache. Keyed by normalized IP (IPv6 normalized).
_THREATBOOK_CACHE: Dict[str, Any] = {}
_THREATBOOK_CACHE_TTL = {"hit": 86400, "empty": 43200}

# ThreatBook and Pulsedive answers also survive a restart, because their free quotas are small. Only successful answers
# are saved, with their request, time and expiry. API keys are not part of the request text.
_SAVED_ANSWERS = "provider_answers"

def _load_answer(cache: Dict[str, Any], key: str) -> Any:
    saved = (persistent_snapshot.load(_SAVED_ANSWERS, key) or {}).get("data")
    try:
        if saved["request"] != key or not 0 <= time.time() - saved["stored_at"] <= saved["ttl"]:
            return None
        with _PROVIDER_CACHE_LOCK:
            if len(cache) >= _PROVIDER_CACHE_MAX_ENTRIES:
                cache.pop(next(iter(cache)), None)
            cache[key] = (saved["value"], saved["stored_at"], saved["ttl"])
        return saved["value"]
    except (KeyError, TypeError):
        return None

def _save_answer(key: str, value: Any, ttl: int) -> None:
    try:
        persistent_snapshot.save(_SAVED_ANSWERS, key, {"provider": key.split(":", 1)[0], "request": key, "stored_at": time.time(), "ttl": ttl, "value": value}, daily=False)
        persistent_snapshot.prune_latest(_SAVED_ANSWERS, 86400)
    except (OSError, TypeError, ValueError):
        logger.warning("A provider answer could not be saved for the next start")

def _client_name() -> str:
    """User-Agent for providers that ask for contact details. The contact is sent only when the administrator sets it."""
    contact = re.sub(r"[^\x20-\x7e]|[()]", "", os.environ.get("MANTIS_CONTACT", "")).strip()[:120]
    return "MANTIS-CTI" + (f" (contact: {contact})" if contact else "")

def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

def _threatbook_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _THREATBOOK_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _THREATBOOK_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _threatbook_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_THREATBOOK_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _THREATBOOK_CACHE.pop(next(iter(_THREATBOOK_CACHE)), None)
        try:
            _THREATBOOK_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _threatbook_error(status: int, msg: str) -> Dict[str, Any]:
    """Documented error answers: https://docs.threatbook.io/api-reference/enrichment/ip-report-v1. Provider text is matched, not passed on."""
    text = str(msg or "").lower()
    if status == 429:
        if "quota" in text:
            period = next((p for p in ("daily", "monthly", "total") if f"{p} quota" in text), "")
            return {"error": f"ThreatBook {period + ' ' if period else ''}quota exceeded (HTTP 429)", "error_code": "quota"}
        return {"error": "ThreatBook rate limit reached (HTTP 429)", "error_code": "rate_limit"}
    if status == 401:
        if "access ip" in text:
            return {"error": "ThreatBook authentication failed: the public IP address of this MANTIS server is not bound to the API key. Bind it in the ThreatBook account.", "error_code": "access_ip"}
        if "no access" in text:
            return {"error": "ThreatBook authentication failed: the account has no access to the Community IP Report", "error_code": "entitlement"}
        if "expired" in text:
            return {"error": "ThreatBook authentication failed: the API key has expired", "error_code": "auth"}
        if "account status" in text or "key status" in text:
            return {"error": "ThreatBook authentication failed: the account or API key is not active", "error_code": "auth"}
        return {"error": "ThreatBook authentication failed: invalid API key", "error_code": "auth"}
    if status in (400, 405):
        return {"error": f"ThreatBook refused the request (HTTP {status})", "error_code": "request"}
    return {"error": f"ThreatBook provider error (HTTP {status})", "error_code": "provider"}

def threatbook_judgments(value: Any) -> List[str]:
    """Judgments of a response. The Community API spells the field "judgements", which earlier versions did not read."""
    value = value if isinstance(value, dict) else {}
    found: List[str] = []
    for part in ("data", "normalized"):
        block = value.get(part)
        summary = block.get("summary") if isinstance(block, dict) else None
        for key in ("judgements", "judgments"):
            rows = summary.get(key) if isinstance(summary, dict) else None
            found += [j for j in (rows if isinstance(rows, list) else []) if isinstance(j, str) and j.strip()]
    return list(dict.fromkeys(found))

def normalize_threatbook_ip(payload: Any, ip: str) -> Dict[str, Any]:
    """Community IP Report normalization. Preserves provider semantics:
    whitelist=false is not malicious, empty judgments are not benign,
    timestamps are discovery dates, geo is not attribution."""
    normalized: Dict[str, Any] = {
        "source": "ThreatBook Community",
        "ip": ip,
        "summary": {"judgments": [], "whitelist": None, "first_seen": "", "last_seen": ""},
        "network": {"carrier": "", "country": "", "country_code": "", "province": "",
                    "city": "", "longitude": "", "latitude": ""},
        "asn": {"number": None, "name": "", "rank": None, "metadata": {}},
        "services": [],
        "certificates": [],
        "relationships": [],
        "raw": payload if isinstance(payload, dict) else {},
    }
    data = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(data, dict):
        return normalized
    rels: List[Dict[str, Any]] = []

    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    judgments = threatbook_judgments({"data": data})
    normalized["summary"] = {
        "judgments": judgments,
        "whitelist": summary.get("whitelist") if isinstance(summary.get("whitelist"), bool) else None,
        "first_seen": summary.get("first_seen") or "",
        "last_seen": summary.get("last_seen") or "",
    }

    basic = data.get("basic") if isinstance(data.get("basic"), dict) else {}
    location = basic.get("location") if isinstance(basic.get("location"), dict) else {}
    normalized["network"] = {
        "carrier": basic.get("carrier") or "",
        "country": location.get("country") or "",
        "country_code": location.get("country_code") or "",
        "province": location.get("province") or "",
        "city": location.get("city") or "",
        "longitude": str(location.get("lng") or ""),
        "latitude": str(location.get("lat") or ""),
    }
    if normalized["network"]["country"]:
        rels.append({"source": ip, "relation": "located_in", "target": normalized["network"]["country"], "target_type": "country"})

    asn = data.get("asn") if isinstance(data.get("asn"), dict) else {}
    try:
        asn_number = int(asn.get("number")) if asn.get("number") is not None else None
    except (TypeError, ValueError):
        asn_number = None
    try:
        asn_rank = int(asn.get("rank")) if asn.get("rank") is not None else None
    except (TypeError, ValueError):
        asn_rank = None
    normalized["asn"] = {
        "number": asn_number,
        "name": asn.get("info") or "",
        "rank": asn_rank,
        "metadata": {k: v for k, v in asn.items() if k not in {"number", "info", "rank"}},
    }
    if asn_number is not None:
        rels.append({"source": ip, "relation": "belongs_to", "target": f"AS{asn_number}", "target_type": "asn"})

    services = []
    for entry in (data.get("ports") if isinstance(data.get("ports"), list) else []):
        if not isinstance(entry, dict):
            continue
        try:
            port = int(entry.get("port")) if entry.get("port") is not None else None
        except (TypeError, ValueError):
            port = None
        services.append({
            "port": port,
            "protocol": entry.get("protocol") or entry.get("module") or "",
            "module": entry.get("module") or "",
            "product": entry.get("product") or "",
            "version": entry.get("version") or "",
            "detail": entry.get("detail") or "",
        })
        if port is not None:
            rels.append({"source": ip, "relation": "exposes", "target": f"{ip}:{port}", "target_type": "service"})
    normalized["services"] = services

    certificates = []
    for entry in (data.get("cas") if isinstance(data.get("cas"), list) else []):
        if not isinstance(entry, dict):
            continue
        detail = entry.get("digital_certificate") if isinstance(entry.get("digital_certificate"), dict) else {}
        try:
            cert_port = int(entry.get("port")) if entry.get("port") is not None else None
        except (TypeError, ValueError):
            cert_port = None
        try:
            revoked = detail.get("revoked") if isinstance(detail.get("revoked"), bool) else None
        except Exception:
            revoked = None
        certificates.append({
            "protocol": entry.get("protocol") or "",
            "port": cert_port,
            "subject": detail.get("subject") or "",
            "issuer": detail.get("issuer") or "",
            "serial_number": detail.get("serial_number") or "",
            "fingerprints": {k: v for k, v in detail.items()
                             if k in {"fingerprint", "sha256", "sha1", "md5"} and isinstance(v, str) and v.strip()},
            "signature_algorithm": detail.get("verify") or "",
            "fingerprint": detail.get("fingerprint") or "",
            "valid_from": detail.get("begin") or detail.get("start") or "",
            "valid_to": detail.get("end") or "",
            "status": detail.get("status") if detail.get("status") is not None else "",
            "status_desc": detail.get("status_desc") or "",
            "revoked": revoked,
            "revoke_time": detail.get("revoke_time") or detail.get("revoked_time") or "",
            "purpose": detail.get("purpose") or "",
        })
        subject = detail.get("subject") or ""
        issuer = detail.get("issuer") or ""
        if subject:
            rels.append({"source": ip, "relation": "presents", "target": subject, "target_type": "certificate"})
            rels.append({"source": subject, "relation": "has_subject", "target": subject, "target_type": "subject"})
        if issuer:
            rels.append({"source": subject or ip, "relation": "issued_by", "target": issuer, "target_type": "issuer"})
        for domain in _threatbook_cert_domains(subject):
            rels.append({"source": subject or ip, "relation": "references", "target": domain, "target_type": "domain"})
    normalized["certificates"] = certificates

    seen = set()
    deduped = []
    for rel in rels:
        key = (rel["source"], rel["relation"], rel["target"])
        if key not in seen:
            seen.add(key)
            deduped.append(rel)
    normalized["relationships"] = deduped
    return normalized

def _threatbook_cert_domains(subject: str) -> List[str]:
    """Extract DNS-like references (CN= / SAN entries) from a certificate
    subject string without asserting anything about them."""
    domains: List[str] = []
    if not isinstance(subject, str) or not subject:
        return domains
    for match in re.finditer(r"CN\s*=\s*([A-Za-z0-9*._-]+)", subject):
        candidate = match.group(1).strip().lstrip("*.")
        if "." in candidate and " " not in candidate:
            domains.append(candidate)
    for token in re.split(r"[,/;]", subject):
        token = token.strip().lstrip("*.")
        if token.startswith("DNS:"):
            token = token[4:].strip()
        if "." in token and " " not in token and "=" not in token and "@" not in token:
            if re.match(r"^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$", token):
                domains.append(token)
    return list(dict.fromkeys(domains))

def query_threatbook_ip(ip: str, api_key: str) -> Dict[str, Any]:
    # Community scope: IP Lookup only. Validate locally before spending quota.
    normalized_ip = normalize_ip(ip or "")
    if not normalized_ip or not is_ip(normalized_ip):
        return {"error": "ThreatBook Community supports IP addresses only (invalid IP, not a domain/URL/hash)."}
    if not api_key:
        return {"error": "No API Key provided"}

    cache_key = f"threatbook:{normalized_ip}:{_key_owner(api_key.strip())}"
    cached = _threatbook_cache_get(cache_key) or _load_answer(_THREATBOOK_CACHE, cache_key)
    if cached is not None:
        return cached

    # Documented Community auth: apikey + resource as query parameters.
    # The full URL (with key) is never logged. Omitting `include` returns
    # all Community sections in ONE request.
    url = f"{THREATBOOK_API_BASE}/v1/community/ip"
    try:
        resp = requests.post(url, params={"apikey": api_key, "resource": normalized_ip}, timeout=20)
        if resp.status_code == 200:
            try:
                payload = resp.json()
            except ValueError:
                return {"error": "ThreatBook returned a malformed response"}
            if not isinstance(payload, dict):
                return {"error": "ThreatBook returned a malformed response"}
            code = payload.get("response_code")
            if code not in (None, 200):
                return _threatbook_error(code if isinstance(code, int) else 0, payload.get("msg"))
            if not isinstance(payload.get("data"), dict):
                return {"error": "ThreatBook returned an unexpected response"}
            result: Dict[str, Any] = {"data": payload["data"],
                                      "normalized": normalize_threatbook_ip(payload, normalized_ip), "collected_at": _utc_now()}
            # Neutral/empty results get a shorter TTL; real errors are not cached.
            has_content = bool(result["normalized"]["summary"]["judgments"]
                               or result["normalized"]["summary"]["whitelist"] is not None
                               or result["normalized"]["services"]
                               or result["normalized"]["certificates"]
                               or result["normalized"]["network"]["country"]
                               or result["normalized"]["asn"]["number"] is not None)
            ttl = _THREATBOOK_CACHE_TTL["hit" if has_content else "empty"]
            _threatbook_cache_set(cache_key, result, ttl)
            _save_answer(cache_key, result, ttl)
            return result
        try:
            detail = resp.json().get("msg")
        except Exception:
            detail = None
        return _threatbook_error(resp.status_code, detail)
    except requests.exceptions.Timeout:
        return {"error": "ThreatBook request timeout"}
    except Exception:
        # The exception text holds the request address, which contains the key.
        return {"error": "ThreatBook could not be reached"}

SILENT_PUSH_API_BASE = "https://api.silentpush.com"
SILENT_PUSH_PASSIVE_PATHS = (
    ("GET", re.compile(r"^/api/v1/merge-api/explore/enrich/(domain|ipv4|ipv6)/[^/]+$", re.I)),
    ("POST", re.compile(r"^/api/v1/merge-api/explore/bulk/summary/domain$", re.I)),
    ("POST", re.compile(r"^/api/v1/merge-api/explore/bulk/ip2asn/(ipv4|ipv6)$", re.I)),
    ("GET", re.compile(r"^/api/v1/merge-api/explore/domain/domaininfo/[^/]+$", re.I)),
    ("GET", re.compile(r"^/api/v1/merge-api/explore/domain/search$", re.I)),
    ("GET", re.compile(r"^/api/v1/merge-api/explore/padns/lookup/query/(a|aaaa|cname|mx|ns|ptr4|ptr6|any|soa|txt)/[^/]+$", re.I)),
    ("GET", re.compile(r"^/api/v1/merge-api/explore/padns/lookup/answer/(a|aaaa|cname|mx|ns|ptr4|ptr6|any|soa|txt|mxhash|nshash|soahash|txthash)/[^/]+$", re.I)),
    ("POST", re.compile(r"^/api/v1/merge-api/explore/scandata/search/raw$", re.I)),
    ("GET", re.compile(r"^/api/v2/iocs/threat-ranking/?$", re.I)),
)
SILENT_PUSH_ACTIVE_MARKERS = (
    "live-scan", "scan-on-demand", "screenshot-on-demand", "scanondemand",
    "screenshotondemand", "/tools/scan", "/tools/screenshot", "/feeds/",
    "/indicators", "/tags", "/monitor", "/monitors", "/submit", "/rescan",
)
SILENT_PUSH_CACHE: Dict[str, Any] = {}
SILENT_PUSH_CACHE_TTL = {"hit": 1800, "empty": 600}
SILENT_PUSH_PADNS_FORWARD_RECORDS = {"A", "AAAA", "CNAME", "MX", "NS", "PTR4", "PTR6", "ANY", "SOA", "TXT"}
SILENT_PUSH_PADNS_REVERSE_RECORDS = SILENT_PUSH_PADNS_FORWARD_RECORDS | {"MXHASH", "NSHASH", "SOAHASH", "TXTHASH"}
SILENT_PUSH_SPQL_SOURCES = "[webscan, torscan, webresources, opendirectory, services, whois]"

_SILENT_PUSH_INTERVAL = 0.2  # no limit per second is documented

def _access_error(label: str, status: int, body: Any, api_key: str, retry_after: Any = "", known: Any = ()) -> Dict[str, Any]:
    """An error for the analyst. What the provider wrote is kept apart as `detail`.

    HTTP 403 alone never counts as a missing subscription, the text has to say so. `known` holds (pattern, code) of messages the provider explains."""
    body = body if isinstance(body, dict) else {}
    said = next((str(_flat(body[k], 300)) for k in ("message", "detail", "error", "errors") if _flat(body.get(k), 300) and str(_flat(body[k])).lower() not in {"none", "null"}), "")
    low = said.lower()
    kind = next((code for pattern, code in known if re.search(pattern, low)), "")
    if not kind and status not in (401, 402) and status < 500:
        if re.search(r"quota|(daily|monthly).{0,30}(limit|allowance)|(limit|allowance).{0,30}(daily|monthly|today|this month)", low):
            kind = "credits"
        elif status == 429 or re.search(r"too many|rate.?limit|throttl", low):
            kind = "rate_limit"
        elif re.search(r"upgrade|\bplans?\b|subscription|subscribe|enterprise|licen[cs]e|entitle", low):
            kind = "plan"
        elif re.search(r"(invalid|unknown|expired|missing).{0,20}(api.?key|token|credentials)|(api.?key|token|credentials).{0,20}(invalid|unknown|expired|missing)|unauthori[sz]ed", low):
            kind = "auth"
        elif status == 403 or re.search(r"permission|forbidden|not allowed|access.?denied", low):
            kind = "denied"
    problem = _provider_error(label, status, "" if kind else said, api_key, retry_after, kind=kind)
    said = _shodan_sanitize_error(said, api_key)
    problem["error"] = problem["error"].replace(f" {label} answered: {said}", "")
    if kind == "denied" and said:
        problem["error"] = f"{label} denied access. The account may not perform this action{f' (HTTP {status})' if status != 200 else ''}."
    return {**problem, "detail": said} if said else problem

_NO_RECORD_RE = re.compile(r"(not found|no (data|results?|records?|matches)( (found|available))?)\.?", re.I)

def _silent_push_allowed_path(method: str, path: str) -> bool:
    clean = urllib.parse.urlsplit(path).path
    return any(method.upper() == allowed and pattern.match(clean) for allowed, pattern in SILENT_PUSH_PASSIVE_PATHS)

def _query_silent_push(path: str, api_key: str = "", method: str = "GET", params: Dict[str, Any] = None,
                       body: Dict[str, Any] = None, shape: Any = None) -> Dict[str, Any]:
    """One request to an allowed address. `shape(response)` maps the content before anything is stored.

    Answers have the form {"status_code", "error", "response"}. An error inside an answer with HTTP 200 is an error."""
    if not _silent_push_allowed_path(method, path):
        return {"error": "Silent Push was not queried, because this address is not one of its passive searches.", "error_code": "request"}
    params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    key = _provider_key("silentpush", api_key)

    def said(payload):
        found = [_flat(payload.get(k), 300) for k in ("error", "errors")] if isinstance(payload, dict) else []
        return next((str(v) for v in found if v and str(v).lower() not in {"none", "null", "false"}), "")

    def read(resp, payload):
        inner = _count(payload.get("status_code")) if isinstance(payload, dict) else None
        status = inner if resp.status_code == 200 and inner and inner >= 400 else resp.status_code
        problem = said(payload)
        if _NO_RECORD_RE.fullmatch(problem) and status in (200, 404):
            return None
        if status == 404:
            return {"error": "Silent Push answered with HTTP 404. It did not say whether this means that there is no record.", "error_code": "unclear", "http_status": 404}
        if status != 200 or problem:
            return _access_error("Silent Push", status, payload, key, _retry_after(resp))
        if not isinstance(payload, dict) or "response" not in payload:
            return _unreadable("Silent Push")

    def reduce(payload):
        response = {} if said(payload) else payload.get("response")
        if isinstance(response, dict) and response.get("job_status") and not _sp_records(response):
            return {"error": "Silent Push did not finish this search in time. Its records are unknown.", "error_code": "timeout"}
        return shape(response if response is not None else {})

    headers = {"Content-Type": "application/json", "meta-data": "1"} if method == "POST" else {}
    return _provider_request("silentpush", "Silent Push", api_key, SILENT_PUSH_CACHE, json.dumps([method, path, sorted(params.items()), body]), _SILENT_PUSH_INTERVAL,
                             lambda key: requests.request(method, f"{SILENT_PUSH_API_BASE}{path}", headers={"X-API-KEY": key, **headers}, params=params, json=body if method == "POST" else None, timeout=25),
                             read, lambda payload: SILENT_PUSH_CACHE_TTL["empty" if payload.get("empty") else "hit"], reduce)

def _sp_records(response: Any) -> List[Any]:
    if isinstance(response, dict):
        response = next((response[k] for k in ("records", "scandata_raw", "results", "data") if isinstance(response.get(k), list)), [])
    return response if isinstance(response, list) else []

def _sp_rows(name: str, convert: Any) -> Any:
    """Turns the records of an answer into rows. An answer whose records cannot be read is an error and not an empty result."""
    def shape(response):
        received = _sp_records(response)
        rows = [row for row in (convert(item) for item in received if isinstance(item, dict)) if row]
        if received and not rows or response and not received and not (isinstance(response, dict) and any(isinstance(response.get(k), list) for k in ("records", "scandata_raw", "results", "data"))):
            return _unexpected("Silent Push")
        return {name: rows, "unread": len(received) - len(rows), "empty": not rows}
    return shape

def _sp_number(value: Any) -> Any:
    """A number, also when it is sent as text. Zero is a value, a missing number stays None."""
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,12}(\.\d{1,6})?", value.strip()):
        value = float(value)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        return None
    return int(value) if value == int(value) else round(value, 4)

def _sp_time(value: Any) -> str:
    """Days are sent as 20260131 or as text."""
    text = str(value).strip() if isinstance(value, (str, int)) and not isinstance(value, bool) else ""
    day = re.fullmatch(r"((?:19|20)\d\d)(\d\d)(\d\d)", text)
    return "-".join(day.groups()) if day else text[:25] if re.match(r"\d{4}-\d\d-\d\d", text) and not text.startswith("0001") else ""

def _sp_facts(value: Any) -> Dict[str, Any]:
    """The numbers and words of an explanation, with the names that Silent Push uses."""
    if isinstance(value, str):
        return {"explanation": value.strip()[:300]} if value.strip() else {}
    return {str(k)[:60]: v if isinstance(v, bool) else _flat(v, 300) for k, v in list(value.items())[:20] if isinstance(v, bool) or _flat(v, 300) != ""} if isinstance(value, dict) else {}

def _sp_scores(record: Dict[str, Any], names: Any) -> List[Dict[str, Any]]:
    out = []
    for label, field, explain in names:
        value = _sp_number(record.get(field))
        if value is not None:
            out.append(_present({"name": label, "field": field, "value": value, "explanation": _sp_facts(record.get(explain))}))
    return out

def _sp_flags(record: Dict[str, Any], names: Any) -> Dict[str, bool]:
    """Only what is stated. A missing flag is not "no"."""
    return {name: bool(record[field]) for name, field in names if isinstance(record.get(field), bool) or record.get(field) in (0, 1) and record.get(field) is not None}

def _sp_scan(scan: Any) -> Dict[str, List[Dict[str, Any]]]:
    """Certificates and pages that come with an enrichment."""
    scan, out = scan if isinstance(scan, dict) else {}, {}
    text = lambda item, *names: next((str(_flat(item[n], 300)) for n in names if _flat(item.get(n), 300) != ""), "")
    readers = {
        "certificates": lambda i: {"subject": text(i, "domain", "subject_common_name"), "issuer": ", ".join(dict.fromkeys(v for v in (text(i, "issuer_common_name"), text(i, "issuer_organization")) if v)), "sha1": text(i, "fingerprint_sha1"),
                                   "valid_from": _sp_time(i.get("not_before")), "valid_to": _sp_time(i.get("not_after")), "names": [str(n)[:253] for n in (i.get("domains") or [])[:50] if isinstance(n, str)] if isinstance(i.get("domains"), list) else []},
        "headers": lambda i: {"status": _count(i.get("response")), "server": text(i.get("headers") if isinstance(i.get("headers"), dict) else {}, "server", "Server")},
        "html": lambda i: {"title": text(i, "html_title"), "body_murmur3": text(i, "html_body_murmur3")},
        "favicon": lambda i: {"md5": text(i, "favicon_md5"), "mmh3": text(i, "favicon_mmh3", "favicon_murmur3")},
        "jarm": lambda i: {"jarm": text(i, "jarm_hash")},
    }
    for name, read in readers.items():
        items = scan.get(name) if isinstance(scan.get(name), list) else [scan[name]] if isinstance(scan.get(name), dict) else []
        rows = [_present({**row, "host": text(i, "hostname"), "ip": text(i, "ip"), "observed_at": _sp_time(i.get("scan_date"))}) for i in items[:50] if isinstance(i, dict) for row in (_present(read(i)),) if row]
        if rows:
            out[name] = rows
    return out

_SP_IP_SCORES = (
    ("IP address reputation", "ip_reputation_score", "ip_reputation_explain"), ("Subnet reputation", "subnet_reputation_score", "subnet_reputation_explain"), ("ASN reputation", "asn_reputation_score", "asn_reputation_explain"),
    ("ASN takedown reputation", "asn_takedown_reputation_score", "asn_takedown_reputation_explain"), ("ASN rank", "asn_rank_score", "asn_rank_explain"), ("Listings", "listing_score", "listing_score_explain"),
    ("Dynamic address", "ip_is_dsl_dynamic_score", ""), ("Malscore", "malscore", ""))
_SP_DOMAIN_SCORES = (
    ("Domain age", "age_score", ""), ("New domain", "is_new_score", ""), ("Name server reputation", "ns_reputation_score", ""), ("Name server entropy", "ns_entropy_score", "ns_entropy_explain"), ("Listings", "listing_score", "listing_score_explain"),
    ("Generated name probability", "dga_probability_score", ""), ("Dynamic domain", "dynamic_domain_score", ""), ("URL shortener", "url_shortner_score", ""))
_SP_IP_FLAGS = (("Proxy", "is_proxy"), ("VPN", "is_vpn"), ("Sinkhole", "is_sinkhole"), ("Known sinkhole", "known_sinkhole_ip"), ("Known benign", "known_benign"), ("Tor exit node", "ip_is_tor_exit_node"),
                ("Dynamic DSL address", "ip_is_dsl_dynamic"), ("IPFS node", "ip_is_ipfs_node"), ("Open directory", "ip_has_open_directory"), ("Expired certificate", "ip_has_expired_certificate"))
_SP_DOMAIN_FLAGS = (("New domain", "is_new"), ("Expired", "is_expired"), ("Parked", "is_parked"), ("Sinkholed", "is_sinkholed"), ("Dynamic domain", "is_dynamic_domain"), ("URL shortener", "is_url_shortener"))

def _sp_ip(response: Any) -> Dict[str, Any]:
    known = response.get("ip2asn") if isinstance(response, dict) else response
    if known in (None, [], {}):
        return {"empty": True, "enrichment": {}} if not response or isinstance(response, dict) and "ip2asn" in response else _unexpected("Silent Push")
    record = known[0] if isinstance(known, list) else known
    if not isinstance(record, dict):
        return _unexpected("Silent Push")
    part = lambda name: record.get(name) if isinstance(record.get(name), dict) else {}
    get = lambda name: _flat(record.get(name), 300)
    place, benign, sinkhole, explain = part("ip_location"), part("benign_info"), part("sinkhole_info"), part("sp_risk_score_explain")
    tags = [str(t)[:100] for source in (benign.get("tags"), sinkhole.get("tags"), record.get("tags")) if isinstance(source, list) for t in source[:30] if isinstance(t, (str, int))]
    asn = _as_number(record.get("asn"))
    out = _present({
        "risk_score": _sp_number(record.get("sp_risk_score")), "risk_decider": _flat(explain.get("sp_risk_score_decider")), "scores": _sp_scores(record, _SP_IP_SCORES),
        "asn": asn, "asname": get("asname"), "asn_rank": _sp_number(record.get("asn_rank")), "asn_allocated": _sp_time(record.get("asn_allocation_date")), "asn_age_days": _sp_number(record.get("asn_allocation_age")),
        "subnet": get("subnet"), "subnet_allocated": _sp_time(record.get("subnet_allocation_date")), "subnet_age_days": _sp_number(record.get("subnet_allocation_age")), "density": _sp_number(record.get("density")), "ptr": get("ip_ptr"),
        "country_code": _flat(place.get("country_code"), 10), "country_name": _flat(place.get("country_name"), 100), "continent": _flat(place.get("continent_name"), 60),
        "flags": _sp_flags({**record, **sinkhole, **benign, **part("ip_flags")}, _SP_IP_FLAGS), "tags": list(dict.fromkeys(tags)), "benign_actor": _flat(benign.get("actor"), 100),
        "data_date": _sp_time(record.get("date")), "scan": _sp_scan(record.get("scan_data") or (response.get("scan_data") if isinstance(response, dict) else None)),
    })
    return {"enrichment": out, "empty": False} if out else _unexpected("Silent Push")

def _sp_domain(response: Any) -> Dict[str, Any]:
    if not response:
        return {"empty": True, "enrichment": {}}
    if not isinstance(response, dict):
        return _unexpected("Silent Push")
    part = lambda name, source=response: source.get(name) if isinstance(source.get(name), dict) else (source[name][0] if isinstance(source.get(name), list) and source[name] and isinstance(source[name][0], dict) else {})
    info, names, words, spread = part("domaininfo"), part("ns_reputation"), part("domain_string_frequency_probability"), part("ip_diversity")
    urls, explain = part("results_summary", part("domain_urls")), part("sp_risk_score_explain")
    servers = names.get("ns_srv_reputation") if isinstance(names.get("ns_srv_reputation"), list) else []
    alexa = _sp_number(urls.get("alexa_rank"))
    out = _present({
        "risk_score": _sp_number(response.get("sp_risk_score")), "risk_decider": _flat(explain.get("sp_risk_score_decider")), "scores": _sp_scores({**info, **urls, **words, **names, **response}, _SP_DOMAIN_SCORES),
        "registrar": _flat(info.get("registrar"), 200), "zone": _flat(info.get("zone"), 60), "registered": _sp_time(info.get("whois_created_date")), "registration_age_days": _sp_number(info.get("whois_age")), "age_days": _sp_number(info.get("age")),
        "first_seen": _sp_time(info.get("first_seen")), "last_seen": _sp_time(info.get("last_seen")),
        "nameservers": [row for row in (_present({"host": _flat(s.get("ns_server"), 253), "reputation": _sp_number(s.get("ns_server_reputation")), "domains": _sp_number(s.get("ns_server_domain_density")), "listed": _sp_number(s.get("ns_server_domains_listed"))}) for s in servers[:50] if isinstance(s, dict)) if row.get("host")],
        "ip_diversity": _sp_number(spread.get("ip_diversity_all")), "asn_diversity": _sp_number(spread.get("asn_diversity")), "popularity_rank": alexa if alexa else None,
        "flags": _sp_flags({**info, **names, **urls}, _SP_DOMAIN_FLAGS), "tags": [str(t)[:100] for t in response["tags"][:30] if isinstance(t, (str, int))] if isinstance(response.get("tags"), list) else [], "scan": _sp_scan(response.get("scan_data")),
    })
    missing = str(_flat(info.get("error"), 200) or "")
    issue = [{"endpoint": "Registration data", "error_code": "partial", "message": "Silent Push sent no registration data for this domain.", "detail": _shodan_sanitize_error(missing)}] if missing and missing.lower() not in {"none", "null"} else []
    if not out:
        return {"empty": True, "enrichment": {}, "issues": issue} if issue or set(response) & {"domaininfo", "ns_reputation", "domain_urls", "ip_diversity", "scan_data"} else _unexpected("Silent Push")
    return {"enrichment": out, "issues": issue, "empty": False}

def _sp_padns(direction: str, indicator: str, record: str) -> Any:
    def convert(item):
        query, value = _flat(item.get("query"), 300), _flat(item.get("answer") if item.get("answer") not in (None, "") else item.get("value"), 500)
        if not query and not value:
            return None
        return _present({"direction": direction, "record": str(_flat(item.get("type")) or record).upper()[:20], "query": query or (indicator if direction == "forward" else ""), "value": value or (indicator if direction == "reverse" else ""),
                         "first_seen": _sp_time(item.get("first_seen")), "last_seen": _sp_time(item.get("last_seen")), "count": _sp_number(item.get("count")), "asn": _as_number(item.get("asn")), "asname": _flat(item.get("asname"), 200)})
    return _sp_rows("padns", convert)

def _sp_domain_row(item: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    domain = _flat(item.get("domain") or item.get("host"), 253)
    return _present({"domain": domain, "asn": _as_number(item.get("asn")), "asname": _flat(item.get("asname"), 200), "registrar": _flat(item.get("registrar"), 200), "first_seen": _sp_time(item.get("first_seen")), "last_seen": _sp_time(item.get("last_seen")),
                     "ip_diversity": _sp_number(item.get("ip_diversity_all")), "asn_diversity": _sp_number(item.get("asn_diversity"))}) if domain else None

def _sp_scan_row(item: Dict[str, Any]) -> Dict[str, Any]:
    part = lambda name: item.get(name) if isinstance(item.get(name), dict) else {}
    header, body, ssl = part("header"), part("body_analysis"), part("ssl")
    name = lambda value: _flat(value.get("common_name") or value.get("organization"), 300) if isinstance(value, dict) else _flat(value, 300)
    names = ssl.get("sans") if isinstance(ssl.get("sans"), list) else []
    return _present({
        **{k: _flat(item.get(k), 500) for k in ("datasource", "url", "domain", "subdomain", "ip", "scheme", "scan_date", "datahash", "jarm")}, "port": _count(item.get("port")), "response": _count(item.get("response")),
        "title": _flat(item.get("htmltitle") or item.get("title"), 300), "server": _flat(header.get("server") or item.get("server"), 200), "favicon_murmur3": _flat(item.get("favicon_murmur3") or item.get("favicon2_murmur3")),
        "favicon_md5": _flat(item.get("favicon_md5") or item.get("favicon2_md5")), "body_sha256": _flat(body.get("body_sha256") or item.get("body_sha256")),
        "ssl_subject": name(ssl.get("subject")), "ssl_issuer": name(ssl.get("issuer")), "ssl_sans": [str(n)[:253] for n in names[:20]],
    })

def build_silent_push_spql(value: str, query_type: str = "auto") -> str:
    raw = (value or "").strip()
    if not raw or len(raw) > 1000:
        return ""
    lowered = raw.lower()
    if any(marker in lowered for marker in SILENT_PUSH_ACTIVE_MARKERS):
        return ""
    if query_type in {"spql", "silent_push_query"} or (("datasource" in lowered) and re.search(r"\s(=|!=|~=|!~=|>=|<=|>|<)\s", raw)):
        return raw
    escaped = raw.replace("\\", "\\\\").replace('"', '\\"')
    if query_type == "ip" or is_ip(raw):
        return f'ip = "{escaped}" AND datasource = {SILENT_PUSH_SPQL_SOURCES}'
    if query_type == "domain" or is_domain(normalize_domain(raw)):
        domain = normalize_domain(raw)
        return f'domain = "{domain}" AND datasource = {SILENT_PUSH_SPQL_SOURCES}'
    return f'domain = "*{escaped}*" AND datasource = {SILENT_PUSH_SPQL_SOURCES}'

def _sp_relationships(indicator: str, normalized: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows, info = {}, normalized.get("enrichment") or {}

    def add(source, relation, target, kind, evidence=None):
        if source and target:
            rows.setdefault((source, relation, target), _present({"source": source, "relation": relation, "target": target, "target_type": kind, "evidence": _present(evidence or {})}))
    add(indicator, "belongs_to", info.get("asn"), "asn")
    for server in info.get("nameservers") or []:
        add(indicator, "uses_nameserver", server["host"], "domain")
    for row in normalized.get("scan_data") or []:
        host, seen = row.get("domain") or row.get("url"), {"scan_date": row.get("scan_date"), "datasource": row.get("datasource")}
        add(host, "resolves_to", row.get("ip"), "ip", seen)
        add(host, "observed_with", row.get("server"), "http_server", seen)
        add(host, "observed_with", row.get("favicon_murmur3"), "favicon", seen)
        add(host, "presents", row.get("ssl_subject"), "certificate_subject", seen)
    return list(rows.values())

def _sp_result(value: str, kind: str, parts: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Successful parts stay visible when another part failed. When all failed, the lookup is an error."""
    failed = {name: part for name, part in parts.items() if part.get("error")}
    if len(failed) == len(parts):
        return {"source": "Silent Push", "indicator": value, "query_type": kind, **next(iter(failed.values()))}
    good = [part for part in parts.values() if not part.get("error")]
    normalized: Dict[str, Any] = {"kind": kind, "indicator": value}
    for part in good:
        normalized.update({k: v for k, v in part.items() if k in {"enrichment", "padns", "domain_search", "scan_data"}})
    normalized["relationships"] = _sp_relationships(value, normalized)
    issues = [{"endpoint": name.replace("_", " ").capitalize(), "message": part["error"], **_present({k: part.get(k) for k in ("error_code", "detail", "http_status", "retry_after")})} for name, part in failed.items()]
    result = {"source": "Silent Push", "indicator": value, "query_type": kind, "normalized": normalized, "provider_errors": issues + [i for part in good for i in part.get("issues") or []],
              "collected_at": min(part["_collected_at"] for part in good), "cached": all(part.get("_cached") for part in good), "unread": sum(part.get("unread") or 0 for part in good)}
    if all(part.get("empty") for part in good) and not failed:
        result["lookup_status"] = "no_records"
    return result

def _sp_limit(value: Any, default: int, most: int) -> int:
    try:
        return max(1, min(int(value or default), most))
    except (TypeError, ValueError):
        return default

def query_silent_push_padns(indicator: str, api_key: str = "", direction: str = "forward",
                            record: str = "ANY", limit: int = 100) -> Dict[str, Any]:
    direction = "forward" if (direction or "forward").strip().lower() == "forward" else "reverse"
    record = (record or "ANY").strip().upper()
    value = normalize_domain((indicator or "").strip()) if direction == "forward" else normalize_ip((indicator or "").strip())
    valid = is_domain(value) and record in SILENT_PUSH_PADNS_FORWARD_RECORDS if direction == "forward" else is_ip(value) and record in SILENT_PUSH_PADNS_REVERSE_RECORDS
    if not valid:
        return {"error": f"Silent Push was not queried, because {'a domain' if direction == 'forward' else 'an IP address'} and a supported record type are needed.", "error_code": "request"}
    path = f"/api/v1/merge-api/explore/padns/lookup/{'query' if direction == 'forward' else 'answer'}/{record.lower()}/{urllib.parse.quote(value, safe='')}"
    return _sp_result(value, "padns", {"padns": _query_silent_push(path, api_key, params={"limit": _sp_limit(limit, 100, 1000)}, shape=_sp_padns(direction, value, record))})

def _sp_domain_search(pattern: str, api_key: str, limit: int) -> Dict[str, Any]:
    return _query_silent_push("/api/v1/merge-api/explore/domain/search", api_key, params={"domain": pattern, "limit": limit, "timeline": 1, "prefer": "result", "max_wait": 25}, shape=_sp_rows("domain_search", _sp_domain_row))

def _sp_scan_search(spql: str, api_key: str, limit: int) -> Dict[str, Any]:
    return _query_silent_push("/api/v1/merge-api/explore/scandata/search/raw", api_key, "POST", {"limit": limit, "with_metadata": 1}, {"query": spql}, _sp_rows("scan_data", _sp_scan_row))

def query_silent_push_domain_search(pattern: str, api_key: str = "", limit: int = 50) -> Dict[str, Any]:
    value = (pattern or "").strip()
    if not value or "\n" in value or "\r" in value or len(value) > 253:
        return {"error": "Silent Push was not queried, because this is not a valid domain pattern.", "error_code": "request"}
    return _sp_result(value, "domain_search", {"domain_search": _sp_domain_search(value, api_key, _sp_limit(limit, 50, 250))})

def query_silent_push_scan_data(query: str, api_key: str = "", limit: int = 50, query_type: str = "spql") -> Dict[str, Any]:
    spql = build_silent_push_spql(query, query_type)
    if not spql:
        return {"error": "Silent Push was not queried, because this is not a valid search of existing scan data.", "error_code": "request"}
    return _sp_result(spql, "scan_data", {"scan_data": _sp_scan_search(spql, api_key, _sp_limit(limit, 50, 250))})

def query_silent_push(indicator: str, query_type: str, api_key: str) -> Dict[str, Any]:
    """An address or domain is one enrichment request. A text search in Infrastructure Search is two requests."""
    query_type = (query_type or "").strip().lower()
    value = (indicator or "").strip()
    if query_type in {"domain", "ip"}:
        value = normalize_domain(value) if query_type == "domain" else normalize_ip(value)
        if not (is_domain(value) if query_type == "domain" else is_ip(value)):
            return {"error": f"Silent Push was not queried, because this is not a valid {'domain' if query_type == 'domain' else 'IP address'}.", "error_code": "request"}
        kind = "domain" if query_type == "domain" else "ipv6" if get_ip_version(value) == 6 else "ipv4"
        return _sp_result(value, query_type, {"enrichment": _query_silent_push(f"/api/v1/merge-api/explore/enrich/{kind}/{urllib.parse.quote(value, safe='')}", api_key, params={"explain": 1}, shape=_sp_domain if kind == "domain" else _sp_ip)})
    if query_type not in {"keyword", "infra", "spql", "silent_push_query"} or not value or "\n" in value or "\r" in value:
        return {"error": "Silent Push was not queried, because this is not a valid search.", "error_code": "request"}
    spql = build_silent_push_spql(value, "spql" if query_type in {"spql", "silent_push_query"} else "keyword")
    if not spql:
        return {"error": "Silent Push was not queried, because this is not a valid search.", "error_code": "request"}
    if not _provider_key("silentpush", api_key):
        return _sp_result(value, query_type, {"scan_data": _sp_scan_search(spql, api_key, 25)})  # says that the key is missing
    pattern = value if "*" in value else f"*{value}*"
    return _sp_result(value, query_type, _collect_callables({
        "domain_search": _for_caller(lambda: _sp_domain_search(pattern[:253], api_key, 25)), "scan_data": _for_caller(lambda: _sp_scan_search(spql, api_key, 25))}, max_workers=2))

# ---------------------------------------------------------------------------
# Validin: passive DNS & infrastructure intelligence.
#
# Every endpoint below was verified against the official OpenAPI reference
# (https://docs.validin.com, Apr-Jun 2026): base https://app.validin.com,
# Bearer auth, GET paths under /api/axon/{domain,ip,string,hash}/... and
# /api/threat/{names,group/...}. Standard params: limit (1-20000),
# annotate={tags,popularity,intel}, time_format={unix,iso}, exclude_nx,
# wildcard, lookback, first_seen/last_seen.
#
# PASSIVE-ONLY: only documented read/search/pivot endpoints over already
# collected data are reachable. Live Scan, domain submissions, projects,
# alerts, YARA, live WHOIS/RDAP and any other active/mutating endpoint are
# intentionally absent. Unknown indicators simply return no data; nothing
# here can trigger collection against a target.
# ---------------------------------------------------------------------------
VALIDIN_BASE = "https://app.validin.com"

# Explicit semantic allowlist: (GET-only) full path patterns MANTIS may call.
# Anything not matching is rejected before any HTTP is issued, so no generic
# proxying is possible even if a caller passes a crafted value.
VALIDIN_ALLOWED_PATHS = [
    r"^/api/axon/domain/reputation/quick/[^/]+$",
    r"^/api/axon/domain/osint/history/[^/]+$",
    r"^/api/axon/domain/dns/history/[^/]+$",
    r"^/api/axon/domain/dns/extra/[^/]+$",
    r"^/api/axon/domain/subdomains/[^/]+$",
    r"^/api/axon/domain/certificates/[^/]+$",
    r"^/api/axon/domain/crawl/history/[^/]+$",
    r"^/api/axon/domain/pivots/[^/]+$",
    r"^/api/axon/domain/pivots/[^/]+/[A-Z_]+$",
    r"^/api/axon/domain/registration/history/[^/]+$",
    r"^/api/axon/ip/reputation/quick/[^/]+$",
    r"^/api/axon/ip/osint/history/[^/]+$",
    r"^/api/axon/ip/dns/history/[^/]+$",
    r"^/api/axon/ip/dns/history/[^/]+/\d{1,3}$",
    r"^/api/axon/ip/dns/hostname/[^/]+$",
    r"^/api/axon/ip/dns/extra/[^/]+$",
    r"^/api/axon/ip/pivots/[^/]+$",
    r"^/api/axon/ip/pivots/[^/]+/[A-Z_0-9]+$",
    r"^/api/axon/ip/pivots/[^/]+/\d{1,3}$",
    r"^/api/axon/ip/crawl/history/[^/]+$",
    r"^/api/axon/hash/pivots/[^/]+$",
    r"^/api/axon/hash/pivots/[^/]+/[A-Z_0-9]+$",
    r"^/api/axon/hash/crawl/history/[^/]+$",
    r"^/api/axon/string/pivots2/[A-Z_]+$",
    r"^/api/axon/advanced/query$",
    r"^/api/profile/usage$",
    r"^/api/threat/names$",
    r"^/api/threat/group/[^/]+/summary$",
    r"^/api/threat/group/[^/]+/indicators$",
]
_VALIDIN_ALLOWED_RE = [re.compile(p) for p in VALIDIN_ALLOWED_PATHS]

# Pivot categories verified in the API reference (category path segments are
# validated against these; unknown categories are rejected).
VALIDIN_DOMAIN_PIVOT_CATEGORIES = {
    "ANCHORS_LINKS", "CERT_DOMAIN", "IFRAMES_LINKS", "JS_LINKS",
    "LINKS_LINKS", "LOCATION_DOMAIN", "META_LINKS",
}
VALIDIN_IP_PIVOT_CATEGORIES = {"LOCATION_IP4"}
VALIDIN_HASH_PIVOT_CATEGORIES = {
    "BANNER_0_HASH", "BODY_SHA1", "CERT_FINGERPRINT", "CERT_FINGERPRINT_SHA256",
    "CLASS_0_HASH", "CLASS_1_HASH", "FAVICON_HASH", "HEADER_HASH",
}
VALIDIN_STRING_PIVOT_CATEGORIES = {
    "BANNER", "CERT_CN", "CERT_DC", "CERT_DNQUALIFIER", "CERT_EMAILADDRESS",
    "CERT_INITIALS", "CERT_ISSUER", "CERT_L", "CERT_NAME", "CERT_NOT_AFTER",
    "CERT_NOT_BEFORE", "CERT_O", "CERT_ORGANIZATIONIDENTIFIER", "CERT_OU",
    "CERT_POSTALCODE", "CERT_SERIALNUMBER", "CERT_SN", "CERT_ST",
    "CERT_STREET", "CERT_SUBJECTALTNAME", "ETAG", "GTAG_ID", "HTTP_DATE",
    "JARM", "LAST_MODIFIED", "LOCATION", "META", "ONION_LOCATION", "PATH",
    "SERVER", "TITLE", "WAYWARD_CERT_DOMAIN",
}
# Infra-search fingerprint kinds (NOT malware file hashes).
VALIDIN_FINGERPRINT_KINDS = {"fingerprint", "cert_hash", "jarm", "header_hash"}
_VALIDIN_HEX_RE = re.compile(r"^[A-Fa-f0-9]+$")

VALIDIN_LAZY_LIMITS = {"default": 1000, "max": 5000}

VALIDIN_CACHE: Dict[str, Any] = {}
VALIDIN_CACHE_TTL = {"hit": 21600, "reputation": 3600, "empty": 600}
_VALIDIN_INTERVAL = 0.2  # the public SDK of Validin sends at most five requests per second
# Messages of HTTP 403 that the public SDK and the API reference explain. They are not about permissions.
_VALIDIN_KNOWN = ((r"^(unauthorized user|the token |a token must be passed)", "auth"), (r"^(invalid (domain|ip|cidr|hash|string)\b|invalid key: must provide a valid|cannot enumerate etld|threat key not found)", "request"))


def _validin_path_allowed(path: str) -> bool:
    candidate = (path or "").split("?", 1)[0]
    return any(rx.match(candidate) for rx in _VALIDIN_ALLOWED_RE)


def _validin_get(path: str, api_key: str, params: Dict[str, Any], shape: Any, ttl: str = "hit") -> Dict[str, Any]:
    """One request to an allowed address. `shape(payload)` maps the answer before anything is stored."""
    if not _validin_path_allowed(path):
        return {"error": "Validin was not queried, because this address is not one of its passive searches.", "error_code": "request"}
    key = _provider_key("validin", api_key)

    def read(resp, payload):
        if resp.status_code != 200 or isinstance(payload, dict) and payload.get("error"):
            if resp.status_code == 404:
                return {"error": "Validin answered with HTTP 404. It did not say whether this means that there is no record.", "error_code": "unclear", "http_status": 404}
            return _access_error("Validin", resp.status_code, payload, key, _retry_after(resp), _VALIDIN_KNOWN)
        if not isinstance(payload, dict):
            return _unreadable("Validin")
        if str(payload.get("status") or "finished").lower() != "finished" and not payload.get("records"):
            return {"error": "Validin did not finish this search. Its records are unknown.", "error_code": "timeout"}

    return _provider_request("validin", "Validin", api_key, VALIDIN_CACHE, json.dumps([path, sorted(params.items())]), _VALIDIN_INTERVAL,
                             lambda key: requests.get(f"{VALIDIN_BASE}{path}", headers={"Authorization": f"Bearer {key}", "Accept": "application/json"}, params=params, timeout=20),
                             read, ttl and (lambda payload: VALIDIN_CACHE_TTL["empty" if payload.get("empty") else ttl]), shape)


def _validin_account(api_key: str) -> Dict[str, Any]:
    """The remaining queries of GET /api/profile/usage. The answer names no plan and no limit."""
    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        left = payload.get("remaining")
        if not isinstance(left, dict):
            return _unexpected("Validin")
        return {**{k: _count(left.get(k)) for k in ("daily", "monthly")}, "daily_reset": _validin_time(left.get("next_daily_reset")), "monthly_reset": _validin_time(left.get("next_monthly_reset"))}
    answer = _validin_get("/api/profile/usage", api_key, {}, shape, ttl="")
    return answer if answer.get("error") else {k: answer[k] for k in ("daily", "monthly", "daily_reset", "monthly_reset")}


def _validin_time(value: Any) -> str:
    """Unix seconds or text, as text with the zone UTC. Validin documents both forms."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if value > 0 else ""
        except (ValueError, OverflowError, OSError):
            return ""
    m = re.match(r"(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?))?", value) if isinstance(value, str) else None
    if not m or value.startswith("0001"):
        return ""
    return f"{m[1]}T{m[2] if len(m[2]) == 8 else m[2] + ':00'}Z" if m[2] else m[1]


_VALIDIN_RELATIONSHIP = {
    "A": "resolves_to", "AAAA": "resolves_to",
    "CNAME": "aliases_to", "CNAME_FOR": "aliased_by",
    "NS": "uses_nameserver", "NS_FOR": "nameserver_for",
    "MX": "mail_server", "MX_FOR": "mail_server_for",
    "SOA_MNAME": "soa_nameserver", "SOA_MNAME_FOR": "soa_nameserver_for",
    "SOA_RNAME": "soa_contact", "SOA_RNAME_FOR": "soa_contact_for",
    "SRV": "service_target", "SRV_TARGET_FOR": "service_target_for",
    "HTTPS": "https_record", "TXT": "text_record",
    "CAA": "caa_record", "PTR": "reverse_dns",
}
_VALIDIN_DNS_TYPES = {*_VALIDIN_RELATIONSHIP, "NX", "WAYWARD_NS", "CAA_ISSUER_FOR", "CAA_ISSUERWILD_FOR", "WAYWARD_SOA_MNAME", "WAYWARD_SOA_RNAME", "WAYWARD_MX", "WAYWARD_TXT", "WAYWARD_HTTPS", "HTTPS_FOR", "PTR_FOR"}
_VALIDIN_CONTEXT_FIELDS = {"asn": ("asn", "as_number", "asnum"), "organization": ("as_name", "asn_name", "as_org", "organization", "org"), "cidr": ("cidr", "prefix", "bgp_prefix", "subnet"), "country": ("country", "country_name", "country_code")}
_VALIDIN_LISTS = ("dns", "certificates", "http_observations", "osint", "registrations", "subdomains", "pivots", "context")


def _validin_text(value: Any, limit: int = 300) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(_flat(value, limit))).strip()


def _validin_annotations(items: Any) -> List[Dict[str, Any]]:
    """What Validin or a named source states about an indicator, with the source."""
    out = []
    for item in items[:100] if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        custom = item.get("custom") if isinstance(item.get("custom"), dict) else {}
        profile = re.search(r"/threats/detailed/([\w.\-]{1,128})(?:[/?#]|$)", item["url"]) if isinstance(item.get("url"), str) else None  # Validin's page about a named threat
        times = custom.get("reference_times") if isinstance(custom.get("reference_times"), list) else []
        out.append(_present({**{k: _validin_text(item.get(k)) for k in ("title", "description", "category", "risk_cat", "key")}, "value": _validin_text(item.get("value") if item.get("value") is not None else item.get("values")),
                             "score": _sp_number(item.get("score")), "weight": _sp_number(item.get("weight")), "source": _validin_text(custom.get("source"), 100),
                             "threat_profile": profile[1] if profile else "", "reported": sorted({t for t in map(_validin_time, times[:50]) if t}),
                             "references": [str(u)[:500] for u in ([custom.get("ext_url")] + (custom["references"] if isinstance(custom.get("references"), list) else []))[:10] if isinstance(u, str) and re.match(r"https?://", u)]}))
    return [a for a in out if a.get("title") or a.get("description") or a.get("value")]


def _validin_context(indicator: str, block: Any) -> Dict[str, Any]:
    """Network and organization of the blocks `informational`, `key_intel` and `value_intel`. Their content is not documented, so known names are read and everything else is listed with its name."""
    if not isinstance(block, dict):
        return {}
    info = block.get("informational") if isinstance(block.get("informational"), dict) else {}
    known, facts = {}, []

    def visit(value, path):
        if len(facts) >= 40 or len(path) > 4:
            return
        if isinstance(value, dict):
            for name, child in list(value.items())[:40]:
                visit(child, path + [str(name)[:40]])
        elif isinstance(value, bool) or _validin_text(value):
            text = ("yes" if value else "no") if isinstance(value, bool) else _validin_text(value)
            field = next((field for field, names in _VALIDIN_CONTEXT_FIELDS.items() if path[-1].lower() in names), "")
            if field and field not in known:
                known[field] = _as_number(text) if field == "asn" else text
            elif not field:
                facts.append({"name": " ".join(path).replace("_", " "), "value": text})
    visit(info, [])
    found = _present({**known, "facts": facts, "annotations": _validin_annotations(block.get("annotations"))})
    return {"indicator": indicator, **found} if found else {}


def _validin_page(value: Dict[str, Any], row: Dict[str, Any]) -> Dict[str, Any]:
    banner = value.get("banner_full") if isinstance(value.get("banner_full"), list) else str(value.get("banner") or "").splitlines()
    server = next((str(line).split(":", 1)[1].strip()[:200] for line in banner[:100] if str(line).lower().startswith("server:")), "")
    status = re.match(r"HTTP/\S+ (\d{3})", str(value.get("start_line") or value.get("response_line") or value.get("banner") or ""))
    port = _count(value.get("port"))
    return {**row, "host": _validin_text(value.get("host"), 253) or row.get("key", ""), "ip": _validin_text(value.get("ip"), 60), "port": port if port and 0 < port <= 65535 else None, "status": int(status[1]) if status else None,
            "title": _validin_text(value.get("title")), "server": server or _validin_text(value.get("server"), 200), "observed_at": _validin_time(value.get("time")), "body_hash": _validin_text(value.get("body_hash"), 128), "header_hash": _validin_text(value.get("header_hash"), 128)}


def _validin_certificate(value: Dict[str, Any], row: Dict[str, Any]) -> Dict[str, Any]:
    details, issuer = (value.get(k) if isinstance(value.get(k), dict) else {} for k in ("details", "issuer"))
    names = details.get("domains") if isinstance(details.get("domains"), list) else []
    return {**row, "subject": _validin_text(value.get("common_name")), "issuer": ", ".join(_validin_text(issuer.get(k)) for k in ("O", "CN") if issuer.get(k)) or _validin_text(value.get("cert_issuer")), "sha256": _validin_text(details.get("fingerprint_sha256"), 64), "sha1": _validin_text(details.get("fingerprint"), 40),
            "valid_from": _validin_time(value.get("not_before")), "valid_to": _validin_time(value.get("not_after")), "logged_at": _validin_time(value.get("timestamp")), "names": [str(n)[:253] for n in names[:100] if isinstance(n, str)]}


def _validin_registration(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Dates, registrar and name servers. Contact persons are not read."""
    dates = lambda name: [t for t in (_validin_time(v) for v in (entry.get(name) if isinstance(entry.get(name), list) else [entry.get(name)])) if t]
    texts = lambda name: [_validin_text(v, 253) for v in (entry.get(name) if isinstance(entry.get(name), list) else [entry.get(name)])[:50] if _validin_text(v, 253)]
    return _present({"domain": _validin_text(entry.get("domain") or entry.get("key"), 253), "observed_at": _validin_time(entry.get("date")), "registrar": ", ".join(texts("registrar")), "registered": dates("registered"), "updated": dates("updated"),
                     "changed": dates("changed"), "expires": dates("expires"), "nameservers": texts("nameservers"), "status": texts("status"), "source": _validin_text(entry.get("source") or entry.get("src"), 100)})


def _validin_records(payload: Dict[str, Any], section: str = "") -> Dict[str, Any]:
    """Sorts the records of an answer by what they are. `section` is "pivots" for answers whose records are values shared between hosts."""
    records = payload.get("records")
    if records is None and payload.get("records_returned") in (None, 0):
        records = {}
    groups = list(records.items()) if isinstance(records, dict) else [("", records)] if isinstance(records, list) else None
    if groups is None or "records" not in payload and "status" not in payload and "records_returned" not in payload:
        return _unexpected("Validin")
    out: Dict[str, List[Dict[str, Any]]] = {name: [] for name in _VALIDIN_LISTS}
    received, unread, context = 0, 0, {}
    for kind, entries in groups:
        for entry in entries if isinstance(entries, list) else [entries]:
            received += 1
            entry = {"value": entry} if isinstance(entry, str) else entry if isinstance(entry, dict) else {}
            value, rtype = entry.get("value"), str(kind or entry.get("type") or "").upper()[:60]
            row = _present({"type": rtype, "key": _validin_text(entry.get("key"), 500), "value_type": _validin_text(entry.get("value_type"), 20), "first_seen": _validin_time(entry.get("first_seen")), "last_seen": _validin_time(entry.get("last_seen"))})
            text = _validin_text(value, 1000)
            if rtype == "REGISTRATION":
                target, row = "registrations", _validin_registration(entry) if entry.get("found") is not False else {}
            elif rtype == "CRAWLR" and isinstance(value, dict):
                target, row = "http_observations", _present(_validin_page(value, row))
            elif rtype == "CTSTREAM" and isinstance(value, dict):
                target, row = "certificates", _present(_validin_certificate(value, row))
            elif rtype == "OSINT":
                target, tags = "osint", entry.get("tags") if isinstance(entry.get("tags"), list) else []
                row = _present({**row, "source": text, "url": entry.get("url") if isinstance(entry.get("url"), str) and re.match(r"https?://", entry["url"]) else "", "tags": [_validin_text(t, 80) for t in tags[:20]]}) if text else {}
            elif rtype == "SUBDOMAINS":
                target, row = "subdomains", {**row, "value": text.lower().rstrip(".")} if text else {}
            elif section == "pivots" or rtype not in _VALIDIN_DNS_TYPES and "-" in rtype:
                target, row = "pivots", {**row, "value": text} if text else {}
            elif rtype == "NX":
                target = "dns"
            else:
                target, row = "dns", {**row, "value": text} if text else {}
            if row:
                out[target].append(row)
            else:
                unread += 1
            for name, block in ((entry.get("key"), entry.get("key_intel")), (value, entry.get("value_intel"))):
                name = _validin_text(name, 253) if isinstance(name, str) else ""
                if name and name not in context and len(context) < 200:
                    context[name] = _validin_context(name, block)
    out["context"] = [c for c in context.values() if c]
    if received and unread == received and not any(out.values()):
        if all(isinstance(e, dict) and e.get("found") is False for _, entries in groups for e in (entries if isinstance(entries, list) else [entries])):
            unread = 0  # Validin says that it has no registration
        else:
            return _unexpected("Validin")
    return {**out, "limited": payload.get("limited") is True, "unread": unread, "empty": not any(out[k] for k in _VALIDIN_LISTS if k != "context")}


def _validin_reputation(payload: Dict[str, Any]) -> Dict[str, Any]:
    if not {"verdict", "score", "annotations", "informational"} & set(payload):
        return _unexpected("Validin")
    annotations = _validin_annotations(payload.get("annotations"))
    verdict = _validin_text(payload.get("verdict"), 30).lower()
    reputation = _present({"verdict": verdict, "score": _sp_number(payload.get("score")), "annotations": annotations})
    return {"reputation": reputation, "context_of_indicator": _validin_context("", {"informational": payload.get("informational")}), "empty": not annotations and verdict in {"", "unknown"}}


def _validin_dns(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The same record is one row with the first and last time it was seen. Its separate periods are kept."""
    merged: Dict[Any, Dict[str, Any]] = {}
    for row in rows:
        key = (row.get("type"), row.get("key"), row.get("value"))
        merged.setdefault(key, {**row, "periods": []})["periods"].append([row.get("first_seen", ""), row.get("last_seen", "")])
    for row in merged.values():
        periods = sorted({tuple(p) for p in row.pop("periods") if any(p)})
        first, last = [p[0] for p in periods if p[0]], [p[1] for p in periods if p[1]]
        row.update(_present({"first_seen": min(first, default=""), "last_seen": max(last, default=""), "periods": [list(p) for p in periods[:50]] if len(periods) > 1 else []}))
    return list(merged.values())


def _validin_has_error(result: Any) -> bool:
    return isinstance(result, dict) and bool(result.get("error"))


def _validin_result(indicator: str, kind: str, parts: Dict[str, Dict[str, Any]], extra: Dict[str, Any] = None) -> Dict[str, Any]:
    """Joins the parts of a lookup. A failed part never hides the others. When all failed, the lookup is an error."""
    base = {"source": "Validin", "provider": "Validin", "indicator": indicator, "kind": kind}
    failed = {name: part for name, part in parts.items() if _validin_has_error(part)}
    if len(failed) == len(parts):
        return {**base, **next(iter(failed.values()))}
    good = {name: part for name, part in parts.items() if name not in failed}
    normalized: Dict[str, Any] = {name: [row for part in good.values() for row in part.get(name) or []] for name in _VALIDIN_LISTS}
    normalized["dns"] = _validin_dns(normalized["dns"])
    names, seen = {"ips": set(), "domains": set()}, []
    for row in normalized["dns"] + normalized["pivots"]:
        for text, vtype in ((row.get("key"), ""), (row.get("value"), row.get("value_type"))):
            if text and is_ip(text):
                names["ips"].add(text)
            elif text and vtype in ("", "dom") and is_domain(text.lower().rstrip(".")):
                names["domains"].add(text.lower().rstrip("."))
    for row in normalized["dns"] + normalized["certificates"] + normalized["http_observations"] + normalized["osint"]:
        seen += [t for t in (row.get("first_seen"), row.get("last_seen")) if t]
    dns_types = sorted({row["type"] for row in normalized["dns"] if row.get("type")})
    normalized["summary"] = {"record_types": dns_types, "dns_records": len(normalized["dns"]), "ips": sorted(names["ips"] - {indicator}), "domains": sorted(names["domains"] - {indicator}), "hostnames": sorted({row["value"] for row in normalized["subdomains"]}),
                             "certificates": len(normalized["certificates"]), "http_observations": len(normalized["http_observations"]), "first_seen": min(seen, default=""), "last_seen": max(seen, default="")}
    normalized["relationships"] = [_present({"source": row.get("key") or indicator, "relation": _VALIDIN_RELATIONSHIP.get(row.get("type", ""), "associated_with"), "target": row["value"], "target_type": row.get("value_type"), "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen")})
                                   for row in normalized["dns"] + normalized["pivots"] if row.get("value")]
    for part in good.values():
        if part.get("reputation"):
            normalized["reputation"] = part["reputation"]
        own = part.get("context_of_indicator")
        if own:
            normalized["context"].insert(0, {**own, "indicator": indicator})
        normalized.update({k: part[k] for k in ("threat_names", "threat_detail") if k in part})
    normalized.update(extra or {})
    result = {**base, "normalized": normalized,
              "provider_errors": [{"section": name, "message": part["error"], **_present({k: part.get(k) for k in ("error_code", "detail", "http_status", "retry_after")})} for name, part in failed.items()],
              "limited": any(part.get("limited") for part in good.values()), "limited_sections": [name for name, part in good.items() if part.get("limited")], "unread": sum(part.get("unread") or 0 for part in good.values()),
              "collected_at": min(part["_collected_at"] for part in good.values()), "cached": all(part.get("_cached") for part in good.values())}
    if not failed and all(part.get("empty") for part in good.values()):
        result["lookup_status"] = "no_records"
    return result


def _validin_limit(value: Any, default: int = VALIDIN_LAZY_LIMITS["default"], most: int = VALIDIN_LAZY_LIMITS["max"]) -> int:
    try:
        return max(1, min(int(value or default), most))
    except (TypeError, ValueError):
        return default


def _validin_std_params(limit: int, annotate: bool = True) -> Dict[str, Any]:
    return {"limit": _validin_limit(limit), "time_format": "iso", **({"annotate": "intel"} if annotate else {})}


def _validin_collect(calls: Dict[str, Any]) -> Dict[str, Any]:
    return _collect_callables({name: _for_caller(call) for name, call in calls.items()}, max_workers=len(calls))


# The records an analyst can load after the lookup. Every kind is one request.
_VALIDIN_LAZY = {
    "domain": {"dns-history": "dns/history", "dns-extra": "dns/extra", "subdomains": "subdomains", "certificates": "certificates", "pivots": "pivots", "crawl-history": "crawl/history", "osint-history": "osint/history", "registration-history": "registration/history"},
    "ip": {"dns-history": "dns/history", "dns-extra": "dns/extra", "ptr": "dns/hostname", "pivots": "pivots", "crawl-history": "crawl/history", "osint-history": "osint/history"},
    "cidr": {"dns-history": "dns/history", "pivots": "pivots"},
}


def _validin_part(scope: str, kind: str, value: str, api_key: str, limit: int) -> Dict[str, Any]:
    """One kind of records of a domain, address or network."""
    params = _validin_std_params(limit, kind not in {"certificates", "crawl-history", "osint-history"})  # these do not document `annotate`
    if scope == "domain" and kind == "dns-history":
        params["exclude_nx"] = "true"
    address = "/".join(urllib.parse.quote(part, safe="") for part in value.split("/"))
    return _validin_get(f"/api/axon/{'domain' if scope == 'domain' else 'ip'}/{_VALIDIN_LAZY[scope][kind]}/{address}", api_key, params, lambda payload: _validin_records(payload, "pivots" if kind == "pivots" else ""))


def _validin_lookup(scope: str, value: str, api_key: str) -> Dict[str, Any]:
    """Two requests: the reputation and the DNS history. Everything else is loaded by the analyst."""
    calls = {"reputation": lambda: _validin_get(f"/api/axon/{scope}/reputation/quick/{urllib.parse.quote(value, safe='')}", api_key, {}, _validin_reputation, "reputation"), "dns-history": lambda: _validin_part(scope, "dns-history", value, api_key, 100)}
    if not _provider_key("validin", api_key):
        return _validin_result(value, scope, {"reputation": calls["reputation"]()})  # says that the key is missing
    result = _validin_result(value, scope, _validin_collect(calls))
    return result if result.get("error") else {**result, "lazy_available": [kind for kind in _VALIDIN_LAZY[scope] if kind != "dns-history" or result["limited"]]}


def query_validin_domain(domain: str, api_key: str) -> Dict[str, Any]:
    domain = normalize_domain(domain or "")
    return _validin_lookup("domain", domain, api_key) if is_domain(domain) else {"error": "Validin was not queried, because this is not a valid domain.", "error_code": "request"}


def query_validin_ip(ip: str, api_key: str) -> Dict[str, Any]:
    ip = normalize_ip(ip or "")
    return _validin_lookup("ip", ip, api_key) if is_ip(ip) else {"error": "Validin was not queried, because this is not a valid IP address.", "error_code": "request"}


def _parse_validin_cidr(value: str):
    """Split explicit CIDR notation into (ip, prefix). Rejects bare IPs."""
    raw = (value or "").strip()
    if "/" not in raw:
        return None, "Validin CIDR lookup requires explicit CIDR notation (e.g. 192.0.2.0/24)"
    try:
        net = ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None, "Invalid CIDR for Validin lookup"
    prefix = net.prefixlen
    if not 8 <= prefix <= 128:
        return None, "Validin CIDR prefix must be between 8 and 128"
    return str(net.network_address), prefix


def query_validin_cidr(cidr: str, api_key: str, limit: int = 100) -> Dict[str, Any]:
    """The DNS history and the values shared between hosts of a network."""
    ip, prefix = _parse_validin_cidr(cidr)
    if ip is None:
        return {"error": prefix, "error_code": "request"}
    value, limit = f"{ip}/{prefix}", _validin_limit(limit, 100)
    if not _provider_key("validin", api_key):
        return _validin_result(value, "cidr", {"dns-history": _validin_part("cidr", "dns-history", value, api_key, limit)})
    return _validin_result(value, "cidr", _validin_collect({"dns-history": lambda: _validin_part("cidr", "dns-history", value, api_key, limit), "pivots": lambda: _validin_part("cidr", "pivots", value, api_key, min(limit, 500))}), {"cidr": value})


def _validate_fingerprint(value: str, kind: str):
    """Validate infrastructure fingerprint/hash values (never file hashes)."""
    raw = (value or "").strip().lower()
    lengths, wanted = {"jarm": ((62,), "JARM fingerprint (expected 62 hex characters)"), "cert_hash": ((40, 64), "certificate hash (expected SHA-1/40 or SHA-256/64 hex)"),
                       "header_hash": ((20, 32, 40, 64), "header hash (expected 20/32/40/64 hex characters)")}.get(kind, ((32, 40, 62, 64), "infrastructure fingerprint (expected 32/40/62/64 hex characters)"))
    return (raw, "") if _VALIDIN_HEX_RE.match(raw) and len(raw) in lengths else ("", f"Invalid {wanted}")


def query_validin_fingerprint(value: str, kind: str, api_key: str,
                              limit: int = 100) -> Dict[str, Any]:
    """Infrastructure fingerprint pivots. NEVER used for malware file hashes."""
    kind = (kind or "fingerprint").strip().lower()
    if kind not in VALIDIN_FINGERPRINT_KINDS:
        return {"error": f"Unknown Validin fingerprint kind: {kind}", "error_code": "request"}
    clean, problem = _validate_fingerprint(value, kind)
    if problem:
        return {"error": problem, "error_code": "request"}
    params = _validin_std_params(_validin_limit(limit, 100, 1000))
    base = f"/api/axon/hash/pivots/{urllib.parse.quote(clean, safe='')}"
    if kind == "jarm":
        path, params = "/api/axon/string/pivots2/JARM", {**params, "string": clean}
    elif kind == "cert_hash":
        path = f"{base}/{'CERT_FINGERPRINT_SHA256' if len(clean) == 64 else 'CERT_FINGERPRINT'}"
    else:
        path = f"{base}/HEADER_HASH" if kind == "header_hash" else base
    part = _validin_get(path, api_key, params, lambda payload: _validin_records(payload, "pivots"))
    return _validin_result(clean, f"fingerprint:{kind}", {"pivots": part}, {"fingerprint": clean, "kind": kind, "infrastructure_note": "Shared values are correlation evidence, not proof of common ownership, and never a malware verdict."})


def query_validin_threat(kind: str, value: str, api_key: str) -> Dict[str, Any]:
    """Threat profile lookups (verified /api/threat/* paths only)."""
    kind = (kind or "").strip().lower()
    if kind == "names":
        def names(payload):
            found = payload.get("names", payload.get("threats"))
            return {"threat_names": found[:500], "empty": not found} if isinstance(found, list) else {"threat_detail": payload}
        return _validin_result("", "threat:names", {"names": _validin_get("/api/threat/names", api_key, {}, names)})
    if kind not in ("group", "indicators"):
        return {"error": f"Unknown Validin threat lookup: {kind}", "error_code": "request"}
    threat_key = (value or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,128}", threat_key):
        return {"error": "Invalid Validin threat key", "error_code": "request"}
    path = f"/api/threat/group/{urllib.parse.quote(threat_key, safe='')}/{'summary' if kind == 'group' else 'indicators'}"
    return _validin_result(threat_key, f"threat:{kind}", {kind: _validin_get(path, api_key, {} if kind == "group" else {"limit": 500}, lambda payload: {"threat_detail": payload, "empty": not payload})})


def _detect_validin_fingerprint_kind(value: str) -> str:
    """Infer an infrastructure fingerprint kind from analyst-typed hex.

    Only used for Infra Search input (never malware Hash Lookup): 62-hex is
    JARM-shaped, 40/64-hex may be certificate hashes. Returns "" otherwise.
    """
    raw = (value or "").strip().lower()
    if re.fullmatch(r"[0-9a-f]{62}", raw or ""):
        return "jarm"
    if _VALIDIN_HEX_RE.match(raw or "") and len(raw) in (32, 40, 64):
        return "fingerprint"
    return ""


def query_validin_infra(value: str, query_type: str, api_key: str) -> Dict[str, Any]:
    """Typed Infra Search dispatcher (explicit types only, no generic proxy)."""
    qtype = (query_type or "").strip().lower().removeprefix("validin_")
    raw = (value or "").strip()
    if qtype == "ip":
        return query_validin_ip(raw, api_key)
    if qtype == "domain":
        return query_validin_domain(raw, api_key)
    if qtype == "cidr":
        return query_validin_cidr(raw, api_key)
    if qtype == "wildcard":
        domain = normalize_domain(raw.lstrip("*."))
        if not is_domain(domain):
            return {"error": "Invalid wildcard domain for Validin Infra Search", "error_code": "request"}
        encoded = urllib.parse.quote(domain, safe="")
        if not _provider_key("validin", api_key):
            return _validin_result(domain, "wildcard", {"subdomains": _validin_part("domain", "subdomains", domain, api_key, 200)})
        return _validin_result(domain, "wildcard", _validin_collect({
            "dns-history": lambda: _validin_get(f"/api/axon/domain/dns/history/{encoded}", api_key, {**_validin_std_params(200), "wildcard": "true", "exclude_nx": "true"}, _validin_records),
            "certificates": lambda: _validin_get(f"/api/axon/domain/certificates/{encoded}", api_key, {**_validin_std_params(100, False), "wildcard": "true"}, _validin_records),
            "subdomains": lambda: _validin_part("domain", "subdomains", domain, api_key, 200)}))
    if qtype in VALIDIN_FINGERPRINT_KINDS:
        return query_validin_fingerprint(raw, qtype, api_key)
    return {"error": f"Unknown Validin Infra Search type: {query_type}", "error_code": "request"}


def query_validin_lazy(kind: str, indicator: str, api_key: str, value: str = "",
                       limit: int = 1000, query_type: str = "") -> Dict[str, Any]:
    """One kind of records that an analyst asked for. One request."""
    kind = (kind or "").strip().lower()
    if kind == "advanced":
        if not (value or "").strip():
            return {"error": "Advanced query text is required", "error_code": "request"}
        return _validin_result(value, "advanced", {"advanced": _validin_get("/api/axon/advanced/query", api_key, {"query_string": value.strip()[:500], "limit": _validin_limit(limit, 100, 100)}, _validin_records)})
    domain, ip = normalize_domain(indicator or ""), normalize_ip(indicator or "")
    network, prefix = _parse_validin_cidr(indicator) if "/" in (indicator or "") else (None, None)
    scope, target = ("cidr", f"{network}/{prefix}") if network else ("ip", ip) if is_ip(ip) else ("domain", domain) if is_domain(domain) else ("", "")
    if not scope:
        return {"error": "Validin was not queried, because a domain, IP address or network is needed.", "error_code": "request"}
    if kind not in _VALIDIN_LAZY[scope]:
        return {"error": f"Validin was not queried, because it has no {kind or 'such'} records for this type of indicator.", "error_code": "request"}
    return _validin_result(target, kind, {kind: _validin_part(scope, kind, target, api_key, limit)})


# ---- FOFA, ZoomEye, Netlas, LeakIX, Silent Push, Validin, Censys, DNSDumpster, Driftnet and Etugen share one request path: key, cache, waiting time and errors ----

def _store_get(store: Dict[str, Any], key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = store.get(key)
        if entry and time.time() - entry[1] > entry[2]:
            store.pop(key, None)
            entry = None
        return entry[0] if entry else None

def _store_set(store: Dict[str, Any], key: str, value: Any, ttl: float) -> None:
    with _PROVIDER_CACHE_LOCK:
        store.pop(key, None)
        while len(store) >= _PROVIDER_CACHE_MAX_ENTRIES:
            store.pop(next(iter(store)))
        store[key] = (value, time.time(), ttl)

def _provider_key(provider: str, api_key: str = "") -> str:
    """The key of the analyst always comes first. A key that fails is never replaced by the key of the server."""
    return (api_key or "").strip() or provider_server_key(provider)

def _key_owner(key: str) -> str:
    """Part of every cache name, so an answer never reaches another analyst or outlives a changed key."""
    return f"{hashlib.sha256(key.encode()).hexdigest()}:{hashlib.sha256(LOOKUP_USER.get().encode()).hexdigest()[:16]}"

_BALANCE = r"(?:points?|coins?|balance|quota|credits?)"

def _wait_seconds(value: Any) -> float:
    """Retry-After in seconds, or a duration such as 344.24ms or 1m2s as LeakIX sends it in x-limited-for."""
    text = str(value or "").strip()
    if re.fullmatch(r"\d{1,6}(\.\d+)?", text):
        return float(text)
    parts = re.findall(r"(\d{1,6}(?:\.\d+)?)(ms|h|m|s)", text)
    return sum(float(n) * {"ms": 0.001, "s": 1, "m": 60, "h": 3600}[unit] for n, unit in parts)

def _provider_error(label: str, status: int, message: Any, api_key: str = "", retry_after: Any = "", number: str = "", kind: str = "") -> Dict[str, Any]:
    """These providers document few or no error codes, so the text decides, then the HTTP status.

    A code that is not explained in the documentation is shown and never interpreted. `kind` is set when it is explained."""
    said = _shodan_sanitize_error(message, api_key)
    low = said.lower()
    if kind:
        code = kind
    elif status == 429 or re.search(r"too (many|fast|frequent)|rate.?limit|throttl|请求(速度)?过快|频繁", low):
        code = "rate_limit"
    elif status == 402 or re.search(rf"\b(insufficient|not enough|no|used up|exceed\w*)\b.{{0,30}}\b{_BALANCE}\b|\b{_BALANCE}\b.{{0,30}}\b(insufficient|not enough|used up|exhausted|exceeded)\b|(f点|f币|积分|余额|配额|次数).{{0,12}}(不足|用完|上限|耗尽)", low):
        code = "credits"
    elif re.search(r"(field|字段|column).{0,40}(not exist|not support|unsupported|unknown|invalid|不存在|不支持|错误)|(unsupported|unknown|invalid|not support).{0,20}field|不支持.{0,10}字段", low):
        code = "field"
    elif status == 401 or re.search(r"account invalid|(api.?)?(key|token|credentials).{0,20}(invalid|incorrect|wrong|error|expired)|(invalid|incorrect|wrong|expired).{0,16}(key|token|credentials)|unauthori[sz]ed|账号无效|密钥|key.{0,6}(错误|无效)", low):
        code = "auth"
    elif re.search(r"permission|privilege|upgrade|\bplans?\b|subscription|member(ship)?\b|restricted|权限|升级|会员", low):
        code = "plan"
    elif status == 403:
        code = "denied"
    elif status in (408, 504):
        code = "timeout"
    elif status >= 500:
        code = "provider"
    else:
        code = "request"
    text = {"rate_limit": f"{label} rate limit exceeded", "credits": f"{label} has no balance left for this request, quota exceeded",
            "field": f"{label} does not know or support a requested field", "auth": f"{label} did not accept the API key",
            "plan": f"{label} denied access. The API key or its plan does not cover this request",
            "denied": f"{label} denied access. {'It did not state the reason' if not said else 'The account may not perform this action'}", "timeout": f"{label} request timed out",
            "provider": f"{label} had a server error", "request": f"{label} did not accept the request"}[code]
    result = {"error": f"{text}{f' (HTTP {status})' if status != 200 else ''}." + (f" {label} answered: {said}" if said else ""), "error_code": code, "http_status": status}
    if number:
        result["provider_code"] = number
        if number not in said:
            result["error"] += f" Code {number}."
    wait = _wait_seconds(retry_after)
    if code in {"rate_limit", "credits"} and wait > 0:
        result["retry_after"] = min(math.ceil(wait), 86400)
    return result

class _TooLarge(Exception):
    pass


class _Body:
    """An answer whose size was checked while it was read."""
    cut = False  # the end of the answer is missing

    def __init__(self, resp: Any, data: bytes):
        self.status_code, self.headers, self._data = resp.status_code, resp.headers, data

    @property
    def text(self) -> str:
        return self._data.decode("utf-8", "replace")

    def json(self) -> Any:
        return json.loads(self._data)


def _bounded_get(url: str, limit: int, seconds: float, allowed: Any = None, body: Any = _Body, method: str = "get", **kw: Any) -> _Body:
    """A request whose answer stops at `limit` bytes and after `seconds`, also when a server sends a little from time to time.

    Redirects are followed only when `allowed(address)` can check where they lead. An answer that is read line by line keeps the lines that arrived."""
    end, by_line = time.monotonic() + seconds, body is not _Body
    with contextlib.closing(getattr(requests, method)(url, stream=True, timeout=(min(8, seconds), seconds), allow_redirects=allowed is not None, **kw)) as resp:
        if allowed and not allowed(resp.url.split("?")[0]):
            raise requests.exceptions.InvalidURL("the answer came from another service")
        data, problem = b"", None
        try:
            for chunk in resp.iter_content(65536):
                data += chunk
                if len(data) > limit:
                    raise _TooLarge()
                if time.monotonic() > end:
                    raise requests.exceptions.Timeout()
        except (_TooLarge, requests.exceptions.RequestException) as exc:
            problem = exc
        if problem and not (by_line and resp.status_code == 200 and b"\n" in data):
            raise problem
        answer = body(resp, data[:limit].rpartition(b"\n")[0] if problem else data)
        answer.cut = bool(problem)
        return answer


_SECRET_NAME = re.compile(r"token|secret|passw|pwd|passwd|auth|session|sess(id)?$|^sid$|jwt|signature|^sig$|api.?key|^key$|access.?key|credential|^code$|otp|^pin$|e?mail|phone|^user(name|id)?$|login|^uid$|^state$|nonce|invite|reset|verif|ticket", re.I)
_SECRET_VALUE = re.compile(r"[^@\s/]+@[^@\s/]+\.[a-z]{2,}|eyJ[\w-]{8,}|(?=[\w+/=.~-]*\d)(?=[\w+/=.~-]*[A-Za-z])[\w+/=.~-]{24,}", re.I)
_SECRET_PATH = re.compile(r"eyJ[\w-]{8,}\.[\w-]+(\.[\w-]+)?|(?<=[/=])[^@/=\s]+@[^@/\s]+\.[a-z]{2,}|(?<=bot)\d{5,}:[\w-]{20,}|(?<=;jsessionid=)[^/?;]+", re.I)


def _safe_url(value: Any) -> str:
    """An address from a provider without logins, fragments, and values that look like tokens, sessions or personal data. The names of the parameters stay."""
    text = value.strip()[:4000] if isinstance(value, str) else ""
    try:
        parts = urllib.parse.urlsplit(text)
        host = parts.netloc.rpartition("@")[2]
    except ValueError:
        return ""
    if parts.scheme.lower() not in ("http", "https", "ws", "wss", "ftp"):
        return f"{parts.scheme.lower()}: address" if parts.scheme and "." not in parts.scheme else re.sub(r"[?#].*", "", text)[:500]
    def pair(piece: str) -> str:
        name, sign, content = piece.partition("=")
        decoded = urllib.parse.unquote_plus(content)
        return f"{name}=REDACTED" if content and (_SECRET_NAME.search(urllib.parse.unquote_plus(name)) or _SECRET_VALUE.search(decoded)) else "REDACTED" if not sign and _SECRET_VALUE.search(urllib.parse.unquote_plus(name)) else piece
    query = "&".join(pair(piece) for piece in parts.query.split("&")) if parts.query else ""
    path = _SECRET_PATH.sub("REDACTED", urllib.parse.unquote(parts.path)) if _SECRET_PATH.search(urllib.parse.unquote(parts.path)) else parts.path
    return f"{parts.scheme.lower()}://{host}{path}{'?' + query if query else ''}"[:2000]


def _provider_request(provider: str, label: str, api_key: str, store: Dict[str, Any], request_id: str, interval: float,
                      send: Any, read: Any, ttl: Any = None, shape: Any = None) -> Dict[str, Any]:
    """One request, never repeated. Only valid answers are kept, errors are not.

    `send(key)` returns the response, `read(response, payload)` returns an error or nothing, `ttl(payload)` how long to keep it.
    `shape(payload)` reduces an answer before anything else sees or stores it, or returns an error. The waiting time counts for everybody who uses the key."""
    key = _provider_key(provider, api_key)
    if not key:
        unshared = not _server_key_shared(provider) and any((os.environ.get(n) or "").strip() for n in SERVER_KEY_ENVS[provider])
        return {"error": f"{label} was not queried, because no API key is set." + (" The key of the server is not shared with analysts." if unshared else ""),
                "error_code": "missing_key", "missing_key": True}
    owner = _key_owner(key)
    cache_key, pause_key = f"{provider}:{owner}:{hashlib.sha256(request_id.encode()).hexdigest()}", f"{provider}:{owner.split(':')[0]}:pause"
    known = _store_get(store, cache_key) if ttl else None
    if known is not None:
        return {**known, "_cached": True}
    until = _store_get(store, pause_key)
    if until and until > time.time():
        return {"error": f"{label} rate limit exceeded. No request was sent, because {label} asked to wait.", "error_code": "rate_limit", "retry_after": int(until - time.time()) + 1}
    _shodan_wait(f"{provider}:{owner.split(':')[0]}", interval)
    try:
        resp = send(key)
        try:
            payload = resp.json()
        except ValueError:
            payload = None
        problem = read(resp, payload)
        if problem:
            if problem.get("retry_after"):
                _store_set(store, pause_key, time.time() + problem["retry_after"], problem["retry_after"])
            return problem
        payload = shape(payload) if shape else payload
        if payload.get("error_code"):
            return payload
    except requests.exceptions.Timeout:
        return {"error": f"{label} request timed out. Its records are unknown.", "error_code": "timeout"}
    except _TooLarge:
        return {"error": f"{label} sent an answer that is larger than MANTIS reads. Its records are unknown.", "error_code": "too_large"}
    except requests.exceptions.ConnectionError:
        return {"error": f"{label} could not be reached.", "error_code": "network"}
    except Exception as exc:
        logger.warning("%s request failed: %s", label, type(exc).__name__)  # the message can quote the key
        return {"error": f"{label} request failed.", "error_code": "network"}
    payload = {**payload, "_collected_at": _utc_now()}
    if ttl:
        _store_set(store, cache_key, payload, ttl(payload))
    return dict(payload)

def _unreadable(label: str) -> Dict[str, Any]:
    return {"error": f"{label} sent an unreadable answer.", "error_code": "provider"}

def _unexpected(label: str) -> Dict[str, Any]:
    return {"error": f"{label} sent records in an unexpected form. They were not read.", "error_code": "provider"}

def _retry_after(resp: Any) -> Any:
    return (getattr(resp, "headers", None) or {}).get("Retry-After")

# The last successful account check of each key and analyst. Only in memory, and without names or addresses.
_ACCESS_STATES: Dict[str, Any] = {}

def saved_provider_access(provider: str, api_key: str = "") -> Dict[str, Any]:
    """The last successful check of this key. Sends no request."""
    key = _provider_key(provider, api_key)
    return dict(_store_get(_ACCESS_STATES, f"{provider}:{_key_owner(key)}") or {}) if key else {}

def check_provider_access(provider: str, api_key: str = "") -> Dict[str, Any]:
    """Plan and remaining quota as the provider states them. Started only by the analyst."""
    state = {"fofa": _fofa_account, "zoomeye": _zoomeye_account, "netlas": _netlas_account, "censys": _censys_account, "driftnet": _driftnet_account, "urlscan": _urlscan_account, "validin": _validin_account, "threatcluster": _threatcluster_account}[provider](api_key)
    if state.get("error"):
        return {**saved_provider_access(provider, api_key), **{k: state[k] for k in ("error", "error_code", "missing_key", "retry_after") if k in state}}
    state["checked_at"] = _utc_now()
    _store_set(_ACCESS_STATES, f"{provider}:{_key_owner(_provider_key(provider, api_key))}", state, 30 * 86400)
    return dict(state)

def _count(value: Any) -> Optional[int]:
    """A whole number, also when the provider sends it as text. Everything else is unknown."""
    if isinstance(value, str) and re.fullmatch(r"-?\d{1,18}", value.strip()):
        return int(value)
    return value if isinstance(value, int) and not isinstance(value, bool) else None

def _day(value: Any) -> str:
    return value[:10] if isinstance(value, str) and re.match(r"\d{4}-\d\d-\d\d", value) else ""

def _present(values: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in values.items() if value not in (None, "", [], {})}

def _dig(record: Any, path: str) -> Any:
    """A field that a provider sends as "geo.country", as nested objects, or as a mix of both."""
    if not isinstance(record, dict):
        return None
    if record.get(path) not in (None, "", [], {}):
        return record[path]
    head, dot, rest = path.partition(".")
    while dot:
        if isinstance(record.get(head), dict):
            found = _dig(record[head], rest)
            if found not in (None, "", [], {}):
                return found
        more, dot, rest = rest.partition(".")
        head = f"{head}.{more}"
    return None

def _flat(value: Any, limit: int = 1000) -> Any:
    """Text or number of a field. Lists are joined, and objects such as {"name": "Germany"} give their name."""
    if isinstance(value, dict):
        return _flat(value.get("name") or value.get("en") or value.get("value"), limit)
    if isinstance(value, list):
        return ", ".join(dict.fromkeys(str(v) for v in (_flat(v, limit) for v in value) if v != ""))[:limit]
    if isinstance(value, str):
        return value.strip()[:limit]
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else ""

def _as_number(value: Any) -> str:
    """AS64500 from 64500, "64500", "AS64500", "AS64500 EXAMPLE", {"asn": 64500} or the first entry of a list. Empty when there is none."""
    value = value[0] if isinstance(value, list) and value else value
    match = re.match(r"(?:ASN?\s*)?0*(\d{1,10})(?![\w.])", str(value.get("asn") if isinstance(value, dict) else value).strip(), re.I)
    return f"AS{match.group(1)}" if match and 0 < int(match.group(1)) < 2 ** 32 else ""

FOFA_API_BASE = "https://fofa.info/api/v1"
FOFA_ALLOWED_PATHS = {"/search/all", "/info/my"}
FOFA_CACHE: Dict[str, Any] = {}
FOFA_CACHE_TTL = {"hit": 1800, "empty": 600, "fields": 86400}
# Field names of https://en.fofa.info/api. Its field table states no permission for the first group and a membership for
# the second. MANTIS does not guess which key may read which field: it asks for both and reads the answer.
FOFA_BASE_FIELDS = (
    "host", "ip", "port", "protocol", "base_protocol", "domain", "link", "title", "server", "os", "status_code",
    "country", "country_name", "region", "city", "asn", "org", "jarm", "tls.ja3s", "tls.version",
    "cert.subject.cn", "cert.subject.org", "cert.issuer.cn", "cert.issuer.org", "cert.sn", "cert.not_before", "cert.not_after", "cert.domain",
)
FOFA_EXTRA_FIELDS = (
    "product", "product_category", "product.version", "lastupdatetime", "cname", "icon_hash", "header_hash", "banner_hash",
)
FOFA_STRUCTURED_FIELDS = {
    "ip": "ip",
    "cidr": "ip",
    "domain": "domain",
    "host": "host",
    "hostname": "host",
    "asn": "asn",
    "org": "org",
    "organization": "org",
    "port": "port",
    "protocol": "protocol",
    "product": "product",
    "version": "product.version",
    "os": "os",
    "title": "title",
    "http_title": "title",
    "server": "server",
    "http_server": "server",
    "status": "status_code",
    "http_status": "status_code",
    "status_code": "status_code",
    "cert": "cert",
    "certificate": "cert",
    "cert_subject": "cert.subject",
    "certificate_subject": "cert.subject",
    "cert_issuer": "cert.issuer",
    "certificate_issuer": "cert.issuer",
    "cert_serial": "cert.sn",
    "certificate_serial": "cert.sn",
    "cert_domain": "cert.domain",
    "certificate_domain": "cert.domain",
    "jarm": "jarm",
    "ja3s": "tls.ja3s",
    "icon_hash": "icon_hash",
    "favicon_hash": "icon_hash",
    "header_hash": "header_hash",
    "banner_hash": "banner_hash",
}

_FOFA_INTERVAL = 0.6  # https://en.fofa.info/api/limit: "limit the request rate lower than 2/s"

def fofa_error(status: int, message: Any, api_key: str = "", retry_after: Any = "") -> Dict[str, Any]:
    """FOFA often answers HTTP 200 with an error text. Its API pages list no codes, so 820001 stays unexplained.

    Only 820031 is read by number: the FOFA website uses it for a used-up F point balance."""
    number = re.search(r"-?\d{3,6}(?=\])|(?<=\[)-?\d{3,6}", str(message or ""))
    number = number.group(0) if number else ""
    return _provider_error("FOFA", status, message, api_key, retry_after, number, "credits" if number == "820031" else "")

def _query_fofa(path: str, api_key: str = "", params: Dict[str, Any] = None, cached: bool = True) -> Dict[str, Any]:
    if path not in FOFA_ALLOWED_PATHS:
        return {"error": "FOFA endpoint not allowlisted (passive-only integration)", "error_code": "blocked"}
    params = {k: v for k, v in (params or {}).items() if k != "key"}
    key = _provider_key("fofa", api_key)

    def read(resp, payload):
        body = payload if isinstance(payload, dict) else {}
        if resp.status_code != 200 or body.get("error"):
            said = body.get("errmsg") or body.get("message") or (body.get("error") if isinstance(body.get("error"), str) else "")
            return fofa_error(resp.status_code, said, key, _retry_after(resp))
        if not isinstance(payload, dict) or path == "/search/all" and not isinstance(payload.get("results"), list):
            return _unreadable("FOFA")

    return _provider_request("fofa", "FOFA", api_key, FOFA_CACHE, f"{path}?{urllib.parse.urlencode(sorted((str(k), str(v)) for k, v in params.items()))}", _FOFA_INTERVAL,
                             lambda key: requests.get(f"{FOFA_API_BASE}{path}", params={**params, "key": key}, timeout=20), read,
                             (lambda payload: FOFA_CACHE_TTL["hit" if payload.get("results") else "empty"]) if cached else None,
                             lambda payload: payload if not payload.get("results") or normalize_fofa_response(payload, "", params["fields"].split(","), 1, 1, False)["records"] else _unexpected("FOFA"))

def _fofa_escape_value(value: str, max_len: int = 512) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", str(value or "")).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)[:max_len]
    return cleaned.replace("\\", "\\\\").replace('"', '\\"')

def _fofa_clause(field: str, value: str) -> str:
    return f'{field}="{_fofa_escape_value(value)}"'

def _fofa_is_expert_query(value: str) -> bool:
    raw = str(value or "").strip()
    return bool(re.search(r'\b[a-zA-Z_][\w.]*\s*(=|==|!=|~=|=~)\s*"?[^"]', raw) or "&&" in raw or "||" in raw)

def _fofa_expert_query(value: str) -> str:
    raw = str(value or "").strip()
    if not raw or len(raw) > 4096 or re.search(r"[\r\n;]", raw):
        return ""
    if re.search(r"https?://|/api/|api/v\d|key=", raw, re.I):
        return ""
    return raw

def build_fofa_query(value: str, query_type: str = "auto") -> str:
    raw = str(value or "").strip()
    qtype = (query_type or "auto").strip().lower().replace("-", "_")
    if not raw:
        return ""

    if qtype in {"fofa_query", "expert", "expert_fofa"} or (qtype == "auto" and _fofa_is_expert_query(raw)):
        return _fofa_expert_query(raw)

    prefix_match = re.match(r"^([a-zA-Z_][\w.-]{1,40})\s*[:=]\s*(.+)$", raw)
    if qtype == "auto" and prefix_match:
        possible_type = prefix_match.group(1).strip().lower().replace("-", "_")
        if possible_type in FOFA_STRUCTURED_FIELDS:
            qtype = possible_type
            raw = prefix_match.group(2).strip()

    if qtype == "auto":
        try:
            if "/" in raw:
                return _fofa_clause("ip", str(ipaddress.ip_network(raw, strict=False)))
        except ValueError:
            pass
        ip_value = normalize_ip(raw)
        if is_ip(ip_value):
            return _fofa_clause("ip", ip_value)
        domain_value = normalize_domain(raw)
        if is_domain(domain_value):
            return f'{_fofa_clause("domain", domain_value)} || {_fofa_clause("host", domain_value)}'
        asn_match = re.match(r"^(?:AS)?(\d{1,10})$", raw, re.I)
        if asn_match and not (raw.isdigit() and 0 < int(raw) <= 65535):
            return _fofa_clause("asn", asn_match.group(1))
        if raw.isdigit() and 0 < int(raw) <= 65535:
            return _fofa_clause("port", raw)
        safe = _fofa_escape_value(raw)
        return " || ".join([
            f'title="{safe}"',
            f'server="{safe}"',
            f'product="{safe}"',
            f'org="{safe}"',
            f'host="{safe}"',
        ])

    field = FOFA_STRUCTURED_FIELDS.get(qtype)
    if not field:
        return ""
    if qtype == "asn":
        asn = re.sub(r"^AS", "", raw, flags=re.I)
        if not re.fullmatch(r"\d{1,10}", asn):
            return ""
        raw = asn
    if qtype == "port" and (not raw.isdigit() or not (0 < int(raw) <= 65535)):
        return ""
    if qtype == "cidr":
        try:
            raw = str(ipaddress.ip_network(raw, strict=False))
        except ValueError:
            return ""
    return _fofa_clause(field, raw)

def _fofa_normalize_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """One observation. The names are shared with Infrastructure Hunting, Exposure Monitor and lookups saved earlier."""
    def get(*names):
        for name in names:
            value = record.get(name)
            if isinstance(value, str) and value.strip():
                return value.strip()[:2000]
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                return value
        return ""
    asn = str(get("asn", "as_number"))
    names = record.get("cert.domain")
    names = names if isinstance(names, list) else re.split(r"[,;\s]+", names) if isinstance(names, str) else []
    return _present({
        "host": get("host"), "ip": get("ip"), "port": get("port"), "link": get("link"),
        "protocol": get("protocol", "base_protocol"), "base_protocol": get("base_protocol"), "domain": get("domain"),
        "asn": f"AS{asn}" if asn.isdigit() and asn != "0" else asn if asn != "0" else "",
        "organization": get("org", "as_organization"),
        "country": get("country"), "country_name": get("country_name"), "region": get("region"), "city": get("city"),
        "os": get("os"), "server": get("server"), "title": get("title"), "http_status": get("status_code"), "cname": get("cname"),
        "product": get("product"), "product_category": get("product_category"), "product_version": get("product.version", "product_version", "version"),
        "jarm": get("jarm"), "ja3s": get("tls.ja3s", "ja3s"), "tls_version": get("tls.version"),
        "icon_hash": get("icon_hash"), "header_hash": get("header_hash"), "banner_hash": get("banner_hash"),
        # These names stay outside of the certificate signals of Infrastructure Hunting, which would start further searches.
        "certificate": _present({
            "subject_name": get("cert.subject.cn"), "subject_org_name": get("cert.subject.org"), "issuer_name": get("cert.issuer.cn"), "issuer_org_name": get("cert.issuer.org"),
            "serial": str(get("cert.sn")), "valid_from": get("cert.not_before"), "valid_to": get("cert.not_after"),
            "names": list(dict.fromkeys(str(n).strip() for n in names if isinstance(n, str) and n.strip()))[:100],
        }),
        "observed": get("lastupdatetime"),
    })

def normalize_fofa_response(data: Dict[str, Any], query: str, fields: List[str], page: int, size: int, full: bool) -> Dict[str, Any]:
    records, malformed = [], 0
    for row in data.get("results") or []:
        # A row holds the values in the order of the requested fields. With another length the values cannot be assigned.
        if isinstance(row, list) and len(row) == len(fields):
            row = dict(zip(fields, row))
        record = _fofa_normalize_record(row) if isinstance(row, dict) else {}
        if record.get("ip") or record.get("host"):
            records.append(record)
        else:
            malformed += 1
    total = data.get("size")
    total = total if isinstance(total, int) and not isinstance(total, bool) and total >= 0 else None
    return {
        "provider": "fofa", "query": query, "passive_only": True, "records": records, "count": len(records),
        "total": total if total is not None else len(records), "total_reported": total is not None, "malformed": malformed,
        "page": page, "page_size": size, "has_more": page * size < total if total is not None else len(records) >= size,
        "full_history": bool(full), "fields": list(fields),
        "unavailable_fields": [f for f in FOFA_EXTRA_FIELDS if f not in fields],
    }

def _fofa_fields_refused(answer: Dict[str, Any], query: str) -> bool:
    """True when FOFA refused optional fields of the answer. A refused search term cannot be solved with fewer fields."""
    if answer.get("error_code") not in {"plan", "field"}:
        return False
    said = answer["error"].partition("FOFA answered:")[2]
    inside = lambda text: {f for f in FOFA_EXTRA_FIELDS if re.search(rf"(?<![\w.]){re.escape(f)}(?![\w.])", text)}
    terms = inside(re.sub(r'"(?:\\.|[^"\\])*"', '""', query))
    named = inside(said)
    return bool(named - terms) if named else not terms and bool(re.search(r"\bfields?\b|字段", said, re.I))

def query_fofa(query_string: str, api_key: str, size: int = 50, page: int = 1, query_type: str = "auto", full: bool = False) -> Dict[str, Any]:
    """One request. A second one follows only when FOFA refuses optional fields, and this is remembered for the key."""
    query = build_fofa_query(query_string, query_type)
    if not query:
        return {"error": "Invalid FOFA query", "error_code": "request"}
    page, size = max(1, int(page or 1)), max(1, min(int(size or 50), 100))
    ask = lambda fields: _query_fofa("/search/all", api_key, {
        "qbase64": base64.b64encode(query.encode("utf-8")).decode("ascii"), "fields": ",".join(fields),
        "page": page, "size": size, "full": "true" if full else "false"})
    memory = f"fofa:{_key_owner(_provider_key('fofa', api_key))}:fields"
    fields = FOFA_BASE_FIELDS if _store_get(FOFA_CACHE, memory) else FOFA_BASE_FIELDS + FOFA_EXTRA_FIELDS
    data = ask(fields)
    if len(fields) > len(FOFA_BASE_FIELDS) and data.get("error") and _fofa_fields_refused(data, query):
        fields = FOFA_BASE_FIELDS
        data = ask(fields)
        if not data.get("error"):
            _store_set(FOFA_CACHE, memory, True, FOFA_CACHE_TTL["fields"])
    if data.get("error"):
        return data
    normalized = normalize_fofa_response(data, query, list(fields), page, size, full)
    # The normalized records hold every field MANTIS uses. The original rows are not kept.
    result = {"source": "FOFA", "kind": "search", "normalized": normalized, "query": query, "passive_only": True, "endpoint": "/api/v1/search/all",
              "collected_at": data.get("_collected_at", ""), "cached": bool(data.get("_cached"))}
    if not normalized["records"]:
        result["lookup_status"] = "no_records"
    if normalized["unavailable_fields"]:
        result.update(fields_limited=True, field_note="FOFA refused optional fields for this API key, so they were left out.")
    return result

def _fofa_account(api_key: str) -> Dict[str, Any]:
    answer = _query_fofa("/info/my", api_key, cached=False)
    if answer.get("error"):
        return answer
    with _PROVIDER_CACHE_LOCK:  # the membership may have changed, so ask for all fields again
        FOFA_CACHE.pop(f"fofa:{_key_owner(_provider_key('fofa', api_key))}:fields", None)
    return {"member": answer["isvip"] if isinstance(answer.get("isvip"), bool) else None, "expires": _day(answer.get("expiration")),
            **{name: _count(answer.get(name)) for name in ("vip_level", "remain_api_query", "remain_api_data", "remain_free_point", "fofa_point", "fcoin")}}

def query_fofa_domain(domain: str, api_key: str) -> Dict[str, Any]:
    return query_fofa(domain, api_key, query_type="domain")

def query_fofa_ip(ip: str, api_key: str) -> Dict[str, Any]:
    return query_fofa(ip, api_key, query_type="ip")



ZOOMEYE_API = "https://api.zoomeye.ai/v2"
ZOOMEYE_CACHE: Dict[str, Any] = {}
ZOOMEYE_CACHE_TTL = {"hit": 1800, "empty": 600}
_ZOOMEYE_INTERVAL = 2.0  # https://www.zoomeye.ai/pricing: free accounts have 0.5 requests per second, paid plans at least 1
# https://www.zoomeye.ai/doc marks all of these as available to "All users".
ZOOMEYE_FIELDS = (
    "url", "ip", "port", "domain", "hostname", "rdns", "service", "protocol", "product", "version", "device", "os", "title",
    "header", "header.server.name", "banner", "country.name", "province.name", "city.name", "isp.name", "organization.name", "asn",
    "ssl", "ssl.jarm", "ssl.ja3s", "idc", "honeypot", "update_time",
)

def zoomeye_error(status: int, payload: Any, api_key: str = "", retry_after: Any = "") -> Dict[str, Any]:
    """The documentation explains only the code 60000 for success. Other codes are shown, not interpreted."""
    body = payload if isinstance(payload, dict) else {}
    code = body.get("code")
    said = body.get("message") or body.get("error") or body.get("detail") or ""
    return _provider_error("ZoomEye", status, said if isinstance(said, str) else "", api_key, retry_after, str(code) if isinstance(code, (int, str)) and str(code) != str(status) else "")

def _query_zoomeye(path: str, body: Dict[str, Any], api_key: str, ttl: Any = None) -> Dict[str, Any]:
    key = _provider_key("zoomeye", api_key)

    def read(resp, payload):
        if resp.status_code == 200 and not (isinstance(payload, dict) and "code" in payload):
            return _unreadable("ZoomEye")
        if resp.status_code != 200 or str(payload["code"]) != "60000":  # ZoomEye also reports problems with HTTP 200
            return zoomeye_error(resp.status_code, payload, key, _retry_after(resp))
        if path == "/search":
            if payload.get("data") is None and _count(payload.get("total")) == 0:
                payload["data"] = []
            if not isinstance(payload.get("data"), list):
                return _unreadable("ZoomEye")
        elif not isinstance(payload.get("data"), dict):
            return _unreadable("ZoomEye")

    return _provider_request("zoomeye", "ZoomEye", api_key, ZOOMEYE_CACHE, f"{path}?{json.dumps(body, sort_keys=True)}", _ZOOMEYE_INTERVAL,
                             lambda key: requests.post(f"{ZOOMEYE_API}{path}", json=body or None, headers={"API-KEY": key, "User-Agent": "MANTIS"}, timeout=20), read, ttl,
                             lambda payload: payload if path != "/search" or not payload["data"] or _zoomeye_records(payload["data"]) else _unexpected("ZoomEye"))

def _zoomeye_records(rows: Any) -> List[Dict[str, Any]]:
    records = [_zoomeye_record(row) for row in rows if isinstance(row, dict)]
    return [r for r in records if r.get("ip") or r.get("domain") or r.get("url") or r.get("hostname")]

def _zoomeye_record(row: Dict[str, Any]) -> Dict[str, Any]:
    get = lambda path, limit=500: _flat(_dig(row, path), limit)
    names = {"country": "country.name", "region": "province.name", "city": "city.name", "isp": "isp.name", "organization": "organization.name"}
    tls = _dig(row, "ssl")
    tls = tls if isinstance(tls, (str, list)) else ""  # with nested answers the same name holds the fingerprints
    return _present({
        **{name: get(name) for name in ("ip", "port", "domain", "hostname", "rdns", "service", "protocol", "product", "version", "device", "os", "title", "update_time", "idc", "honeypot")},
        "url": get("url", 2000), **{name: get(path) or get(name) for name, path in names.items()}, "asn": _as_number(_dig(row, "asn")),
        "server": get("header.server.name"), "jarm": get("ssl.jarm"), "ja3s": get("ssl.ja3s"),
        "http_header": get("header", 3000) if not isinstance(_dig(row, "header"), dict) else "", "service_banner": get("banner", 3000), "tls_text": _flat(tls, 6000),
    })

def query_zoomeye_search(query_string: str, api_key: str, page: int = 1, pagesize: int = 20, sub_type: str = "all") -> Dict[str, Any]:
    """One request. ZoomEye charges for returned results, so the page size stays as small as the caller asks."""
    query = (query_string or "").strip()
    if not query:
        return {"error": "ZoomEye did not get a search query.", "error_code": "request"}
    page, pagesize = max(1, int(page or 1)), max(1, min(int(pagesize or 20), 100))
    data = _query_zoomeye("/search", {"qbase64": base64.b64encode(query.encode("utf-8")).decode("ascii"), "fields": ",".join(ZOOMEYE_FIELDS),
                                      "sub_type": sub_type, "page": page, "pagesize": pagesize}, api_key,
                          lambda payload: ZOOMEYE_CACHE_TTL["hit" if payload["data"] else "empty"])
    if data.get("error"):
        return data
    records = _zoomeye_records(data["data"])
    total = _count(data.get("total"))
    result = {"source": "ZoomEye", "provider": "zoomeye", "query": query, "collected_at": data["_collected_at"], "cached": bool(data.get("_cached")),
              "normalized": {"provider": "zoomeye", "query": query, "records": records, "count": len(records), "malformed": len(data["data"]) - len(records),
                             "total": total if total is not None else len(records), "total_reported": total is not None, "page": page, "page_size": pagesize}}
    if not records:
        result["lookup_status"] = "no_records"
    return result

def query_zoomeye_ip(ip: str, api_key: str) -> Dict[str, Any]:
    value = normalize_ip(ip)
    return query_zoomeye_search(f'ip="{value}"', api_key) if is_ip(value) else {"error": "ZoomEye was not queried, because this is not an IP address.", "error_code": "request"}

def query_zoomeye_domain(domain: str, api_key: str) -> Dict[str, Any]:
    value = normalize_domain(domain)
    return query_zoomeye_search(f'domain="{value}"', api_key) if is_domain(value) else {"error": "ZoomEye was not queried, because this is not a domain.", "error_code": "request"}

def _zoomeye_account(api_key: str) -> Dict[str, Any]:
    answer = _query_zoomeye("/userinfo", {}, api_key)
    if answer.get("error"):
        return answer
    plan = answer["data"].get("subscription")
    plan = plan if isinstance(plan, dict) else {}
    return {"plan": str(_flat(plan.get("plan"), 80)), "expires": _day(plan.get("end_date")), "points": _count(plan.get("points")), "zoomeye_points": _count(plan.get("zoomeye_points"))}


PULSEDIVE_API_BASE = "https://pulsedive.com/api"
PULSEDIVE_ALLOWED_PATHS = {"/indicator.php", "/explore.php", "/threat.php", "/feed.php"}
PULSEDIVE_BLOCKED_MARKERS = ("analyze", "probe", "submit", "queue", "qid")
PULSEDIVE_BLOCKED_QUERY_MARKERS = ("analyze.php", "/api/analyze", "probe=", "submit=", "qid=", "queue")
PULSEDIVE_CACHE: Dict[str, Any] = {}
PULSEDIVE_CACHE_TTL = {"hit": 21600, "miss": 3600, "search": 1800, "lazy": 21600, "error": 300}

def _pulsedive_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = PULSEDIVE_CACHE.get(key)
        if not entry:
            return None
        value, created, ttl = entry
        if time.time() - created > ttl:
            try:
                PULSEDIVE_CACHE.pop(key, None)
            except Exception:
                pass
            return None
        return value

def _pulsedive_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(PULSEDIVE_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            PULSEDIVE_CACHE.pop(next(iter(PULSEDIVE_CACHE)), None)
        try:
            PULSEDIVE_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _pulsedive_key(_api_key: str = "") -> str:
    return _provider_key("pulsedive", _api_key)

def _pulsedive_rate_headers(headers: Any) -> Dict[str, str]:
    names = ("X-Requests-Remaining-Second", "X-Requests-Remaining-Day", "X-Requests-Remaining-Month")
    return {name: str(headers.get(name)) for name in names if headers is not None and headers.get(name) is not None}

def _sanitize_pulsedive_response(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: _sanitize_pulsedive_response(v) for k, v in value.items() if str(k).lower() != "key"}
    if isinstance(value, list):
        return [_sanitize_pulsedive_response(v) for v in value]
    return value

def _pulsedive_request(path: str, params: Dict[str, Any] = None, api_key: str = "", cache_ttl: int = None) -> Dict[str, Any]:
    if path not in PULSEDIVE_ALLOWED_PATHS:
        return {"error": "Unsupported Pulsedive endpoint. MANTIS only allows passive indicator, explore, threat, and feed lookups."}
    params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    lowered_path = path.lower()
    if any(marker in lowered_path for marker in PULSEDIVE_BLOCKED_MARKERS):
        return {"error": "Blocked Pulsedive active/submission workflow."}
    for key in params:
        if str(key).strip().lower() in {"probe", "submit", "qid", "queue"}:
            return {"error": "Blocked Pulsedive active/submission parameter."}
    server_key = _pulsedive_key(api_key)
    if server_key:
        params["key"] = server_key
    cache_key = f"pulsedive:{path}:{urllib.parse.urlencode(sorted((k, str(v)) for k, v in params.items() if k != 'key'))}:{_key_owner(server_key)}"
    error_key = f"{cache_key}:error"
    cached = _pulsedive_cache_get(cache_key) or _pulsedive_cache_get(error_key) or _load_answer(PULSEDIVE_CACHE, cache_key)
    if cached is not None:
        return cached
    url = f"{PULSEDIVE_API_BASE}{path}"
    try:
        resp = requests.request("GET", url, params=params, timeout=20)
        rate_limit = _pulsedive_rate_headers(resp.headers)
        if resp.status_code in {204, 404}:
            result = {"data": [], "message": "No existing Pulsedive intelligence found.", "collected_at": _utc_now()}
            if rate_limit:
                result["rate_limit"] = rate_limit
            _pulsedive_cache_set(cache_key, result, PULSEDIVE_CACHE_TTL["miss"])
            _save_answer(cache_key, result, PULSEDIVE_CACHE_TTL["miss"])
            return result
        try:
            data = resp.json()
        except ValueError:
            data = {"error": "Pulsedive sent an unreadable response"}
        data = _sanitize_pulsedive_response(data)
        if resp.status_code == 200:
            if isinstance(data, dict) and data.get("error"):
                result = {"data": [], "message": data.get("error") or "No existing Pulsedive intelligence found."} if is_not_found_error(data) else data
            else:
                result = data if isinstance(data, dict) else {"data": data}
            if rate_limit and isinstance(result, dict):
                result["rate_limit"] = rate_limit
            if result.get("error"):
                _pulsedive_cache_set(error_key, result, PULSEDIVE_CACHE_TTL["error"])
            else:
                result["collected_at"] = _utc_now()
                _pulsedive_cache_set(cache_key, result, cache_ttl or PULSEDIVE_CACHE_TTL["hit"])
                _save_answer(cache_key, result, cache_ttl or PULSEDIVE_CACHE_TTL["hit"])
            return result
        if resp.status_code == 429:
            result = {"error": "Pulsedive rate limit exceeded (HTTP 429)", "message": data.get("error") if isinstance(data, dict) else resp.text}
        elif resp.status_code in {401, 403}:
            result = {"error": f"Pulsedive access restricted (HTTP {resp.status_code})", "message": data.get("error") if isinstance(data, dict) else resp.text}
        else:
            result = {"error": f"Pulsedive HTTP {resp.status_code}", "message": data.get("error") if isinstance(data, dict) else resp.text}
        if rate_limit:
            result["rate_limit"] = rate_limit
        _pulsedive_cache_set(error_key, result, PULSEDIVE_CACHE_TTL["error"])
        return result
    except requests.Timeout:
        return {"error": "Pulsedive timed out"}
    except Exception:  # the exception text contains the request address with the key
        return {"error": "Pulsedive could not be reached"}

def _pd_values(value: Any) -> List[Any]:
    if value in (None, ""):
        return []
    if isinstance(value, list):
        out: List[Any] = []
        for item in value:
            out.extend(_pd_values(item))
        return out
    if isinstance(value, tuple):
        out: List[Any] = []
        for item in value:
            out.extend(_pd_values(item))
        return out
    return [value]

def _pd_clean_dict(obj: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in obj.items() if v not in (None, "", [], {})}

def _pd_compact_indicator(row: Dict[str, Any]) -> Dict[str, Any]:
    summary = row.get("summary") if isinstance(row.get("summary"), dict) else {}
    props = summary.get("properties") if isinstance(summary.get("properties"), dict) else row.get("properties")
    return _pd_clean_dict({
        "iid": row.get("iid"),
        "indicator": row.get("indicator") or row.get("ioc") or row.get("value"),
        "type": row.get("type"),
        "risk": row.get("risk"),
        "first_seen": row.get("stamp_added"),
        "last_seen": row.get("stamp_seen") or row.get("stamp_updated"),
        "updated": row.get("stamp_updated"),
        "retired": row.get("retired") or row.get("stamp_retired"),
        "threats": row.get("threats") or summary.get("threats"),
        "feeds": row.get("feeds") or summary.get("feeds"),
        "attributes": row.get("attributes") or summary.get("attributes"),
        "properties": normalize_pulsedive_properties({"properties": props or {}}).get("property_groups", []),
    })

def _pd_property_record(item: Dict[str, Any]) -> Dict[str, Any]:
    """One dated property of Pulsedive. ``latest`` stays None when the flag is missing."""
    flag = str(item.get("latest")).strip().lower() if item.get("latest") is not None else ""
    record = {"name": str(item.get("name") or "").lstrip("+"), "value": _pd_values(item.get("value")),
              "stamp_seen": item.get("stamp_seen") or "", "latest": {"1": True, "true": True, "0": False, "false": False}.get(flag)}
    if item.get("pid") is not None:
        record["pid"] = item["pid"]
    return record

def normalize_pulsedive_properties(raw: Any, indicator: str = "", historical: bool = False) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {"historical": historical, "property_groups": []}
    props = raw.get("properties") if isinstance(raw.get("properties"), dict) else raw
    groups = []
    for name, values in props.items():
        if name in {"rate_limit", "error", "message"}:
            continue
        if not values:
            continue
        if isinstance(values, dict):
            rows = [{"name": str(k).lstrip("+"), "value": _pd_values(v)} for k, v in values.items() if _pd_values(v)]
        elif isinstance(values, list):
            records = [_pd_property_record(v) for v in values if isinstance(v, dict) and v.get("name") not in (None, "")]
            other = [v for v in values if not (isinstance(v, dict) and v.get("name") not in (None, ""))]
            rows = records + ([{"name": name, "value": _pd_values(other)}] if _pd_values(other) else [])
        else:
            rows = [{"name": name, "value": [values]}]
        if rows:
            groups.append({"type": name, "fields": rows})
    return _pd_clean_dict({
        "indicator": indicator,
        "historical": historical,
        "property_groups": groups,
        "dns": props.get("dns") if isinstance(props.get("dns"), dict) else None,
        "whois": props.get("whois") if isinstance(props.get("whois"), dict) else None,
        "http": props.get("http") if isinstance(props.get("http"), dict) else None,
        "ssl": props.get("ssl") if isinstance(props.get("ssl"), dict) else None,
        "geo": props.get("geo") if isinstance(props.get("geo"), dict) else None,
    })

def normalize_pulsedive_links(raw: Any, source_indicator: str = "") -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    relationships: List[Dict[str, Any]] = []
    if not isinstance(raw, dict):
        return {"links": rows, "relationships": relationships}
    for group, values in raw.items():
        if group in {"rate_limit", "error", "message"} or not isinstance(values, list):
            continue
        for item in values:
            if not isinstance(item, dict):
                continue
            row = _pd_clean_dict({
                "group": group,
                "iid": item.get("iid"),
                "indicator": item.get("indicator"),
                "type": item.get("type"),
                "risk": item.get("risk"),
                "linked_at": item.get("stamp_linked"),
                "summary": item.get("summary"),
            })
            rows.append(row)
            target = row.get("indicator")
            if target:
                rel = "related_to"
                gl = str(group).lower()
                if "active dns" in gl:
                    rel = "resolves_to"
                elif "redirect" in gl:
                    rel = "redirects_to"
                elif "url" in gl:
                    rel = "associated_with_url"
                relationships.append(_pd_clean_dict({
                    "source": source_indicator,
                    "relation": rel,
                    "target": target,
                    "target_type": row.get("type"),
                    "provenance": "Pulsedive indicator links",
                    "group": group,
                    "timestamp": row.get("linked_at"),
                }))
    return {"links": rows, "relationships": relationships}

def _pd_relationships_from_indicator(raw: Dict[str, Any], norm_props: Dict[str, Any]) -> List[Dict[str, Any]]:
    src = raw.get("indicator") or ""
    rels: List[Dict[str, Any]] = []
    for threat in raw.get("threats") or []:
        if isinstance(threat, dict) and (threat.get("name") or threat.get("threat")):
            rels.append(_pd_clean_dict({"source": src, "relation": "associated_with", "target": threat.get("name") or threat.get("threat"), "target_type": "threat", "provenance": "Pulsedive threat link", "timestamp": threat.get("stamp_linked")}))
    for feed in raw.get("feeds") or []:
        if isinstance(feed, dict) and (feed.get("name") or feed.get("feed")):
            name = feed.get("name") or feed.get("feed")
            org = feed.get("organization")
            rels.append(_pd_clean_dict({"source": src, "relation": "sourced_from", "target": f"{org}/{name}" if org else name, "target_type": "feed", "provenance": "Pulsedive feed link", "timestamp": feed.get("stamp_linked")}))
    dns = norm_props.get("dns") or {}
    for key, relation, target_type in (("a", "resolves_to", "ip"), ("aaaa", "resolves_to", "ip"), ("mx", "uses_mail_server", "domain"), ("ns", "uses_nameserver", "domain")):
        for value in _pd_values(dns.get(key)):
            rels.append({"source": src, "relation": relation, "target": value, "target_type": target_type, "provenance": "Pulsedive DNS property"})
    ssl = norm_props.get("ssl") or {}
    for value in _pd_values(ssl.get("domain")):
        rels.append({"source": src, "relation": "associated_with_certificate_domain", "target": value, "target_type": "domain", "provenance": "Pulsedive SSL property"})
    for value in _pd_values(ssl.get("ip")):
        rels.append({"source": src, "relation": "associated_with_certificate_ip", "target": value, "target_type": "ip", "provenance": "Pulsedive SSL property"})
    redirects = raw.get("redirects") if isinstance(raw.get("redirects"), dict) else {}
    for item in _pd_values(redirects.get("to")):
        if isinstance(item, dict) and item.get("indicator"):
            rels.append({"source": src, "relation": "redirects_to", "target": item.get("indicator"), "target_type": "indicator", "provenance": "Pulsedive redirects"})
    for item in _pd_values(redirects.get("from")):
        if isinstance(item, dict) and item.get("indicator"):
            rels.append({"source": item.get("indicator"), "relation": "redirects_to", "target": src, "target_type": "indicator", "provenance": "Pulsedive redirects"})
    return rels

def normalize_pulsedive_indicator(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("data") == []:
        return {"found": False, "message": "No existing Pulsedive intelligence found."}
    props = normalize_pulsedive_properties(raw, raw.get("indicator") or "")
    indicator = _pd_clean_dict({
        "iid": raw.get("iid"),
        "indicator": raw.get("indicator"),
        "type": raw.get("type"),
        "risk": raw.get("risk"),
        "recommended_risk": raw.get("risk_recommended"),
        "manual_risk": raw.get("manualrisk"),
        "classification": raw.get("classification") or raw.get("category"),
        "active": False if raw.get("retired") in {1, True, "1", "true", "retired"} else True,
        "retired": raw.get("retired"),
        "first_seen": raw.get("stamp_added"),
        "last_seen": raw.get("stamp_seen"),
        "updated": raw.get("stamp_updated"),
        "last_provider_enrichment": raw.get("stamp_probed"),
        "retired_at": raw.get("stamp_retired"),
        "recent": raw.get("recent"),
        "submissions": raw.get("submissions"),
        "umbrella_rank": raw.get("umbrella_rank"),
        "umbrella_domain": raw.get("umbrella_domain"),
    })
    return _pd_clean_dict({
        "found": True,
        "indicator": indicator,
        "risk_factors": raw.get("riskfactors") or [],
        "threats": raw.get("threats") or [],
        "feeds": raw.get("feeds") or [],
        "attributes": raw.get("attributes") or {},
        "properties": props,
        "relationships": _pd_relationships_from_indicator(raw, props),
        "comments": raw.get("comments") or [],
    })

def normalize_pulsedive_explore(raw: Any, mode: str = "indicators") -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {"results": [], "mode": mode}
    results = raw.get("results") if isinstance(raw.get("results"), list) else []
    if mode == "threats":
        norm_results = [normalize_pulsedive_threat(item) for item in results if isinstance(item, dict)]
    else:
        norm_results = [_pd_compact_indicator(item) for item in results if isinstance(item, dict)]
    return _pd_clean_dict({"mode": mode, "query": raw.get("query"), "results": norm_results, "count": len(norm_results)})

def normalize_pulsedive_threat(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("data") == []:
        return {"found": False, "message": "No existing Pulsedive threat intelligence found."}
    return _pd_clean_dict({
        "found": True,
        "tid": raw.get("tid"),
        "name": raw.get("threat") or raw.get("name"),
        "category": raw.get("category") or raw.get("type"),
        "aliases": raw.get("othernames") or raw.get("aliases") or [],
        "risk": raw.get("risk"),
        "description": raw.get("description") or raw.get("wikisummary"),
        "notes": raw.get("notes"),
        "wiki_reference": raw.get("wikireference"),
        "retired": raw.get("retired"),
        "first_seen": raw.get("stamp_added"),
        "last_seen": raw.get("stamp_seen") or raw.get("stamp_updated"),
        "updated": raw.get("stamp_updated"),
        "related": raw.get("related") or [],
        "attributes": raw.get("attributes") or {},
        "ttps": raw.get("ttps") or [],
        "news": raw.get("news") or [],
        "comments": raw.get("comments") or [],
        "summary": raw.get("summary") or {},
        "feeds": (raw.get("summary") or {}).get("feeds") if isinstance(raw.get("summary"), dict) else None,
    })

def normalize_pulsedive_feed(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("data") == []:
        return {"found": False, "message": "No existing Pulsedive feed intelligence found."}
    return _pd_clean_dict({
        "found": True,
        "fid": raw.get("fid"),
        "name": raw.get("feed") or raw.get("name"),
        "organization": raw.get("organization"),
        "category": raw.get("category"),
        "pricing": raw.get("pricing"),
        "website": raw.get("website"),
        "schedule": raw.get("schedule"),
        "description": raw.get("description"),
        "access_link": raw.get("accesslink"),
        "first_seen": raw.get("stamp_added"),
        "last_seen": raw.get("stamp_seen") or raw.get("stamp_updated"),
        "updated": raw.get("stamp_updated"),
        "indicators": raw.get("indicators") or {},
        "summary": raw.get("summary") or {},
    })

def normalize_pulsedive_linked_indicators(raw: Any) -> Dict[str, Any]:
    if not isinstance(raw, dict):
        return {"results": []}
    results = raw.get("results") if isinstance(raw.get("results"), list) else []
    return _pd_clean_dict({
        "page_current": raw.get("page_current"),
        "page_next": raw.get("page_next"),
        "results": [_pd_compact_indicator(item) for item in results if isinstance(item, dict)],
        "summary": {k: v for k, v in raw.items() if k not in {"results", "page_current", "page_next", "rate_limit"} and v not in (None, "", [], {})},
    })

def _pd_escape_query_value(value: str, wildcard: bool = False) -> str:
    value = str(value or "").strip()
    value = re.sub(r"[\r\n]", " ", value)[:500]
    value = value.replace("\\", "\\\\").replace('"', '\\"')
    if wildcard:
        value = f"*{value.strip('*')}*"
    if re.search(r"\s|[()]", value):
        return f'"{value}"'
    return value

def build_pulsedive_query(value: str, query_type: str = "auto") -> str:
    raw = str(value or "").strip()
    lowered = raw.lower()
    if any(marker in lowered for marker in PULSEDIVE_BLOCKED_QUERY_MARKERS):
        raise ValueError("Pulsedive active/submission workflow is not allowed.")
    qtype = (query_type or "auto").strip().lower()
    if qtype in {"pulsedive_query", "native", "expert"}:
        if not raw or len(raw) > 1000 or "\n" in raw or "\r" in raw:
            raise ValueError("Invalid Pulsedive Explore query.")
        return raw
    if not raw:
        raise ValueError("Pulsedive query cannot be empty.")
    if qtype == "risk":
        risk = raw.lower()
        if risk not in {"unknown", "none", "low", "medium", "high", "critical", "retired"}:
            raise ValueError("Invalid Pulsedive risk filter.")
        return f"risk={risk}"
    if qtype in {"type", "indicator_type"}:
        typ = raw.lower()
        if typ not in {"domain", "ip", "ipv4", "ipv6", "url"}:
            raise ValueError("Invalid Pulsedive indicator type.")
        return f"type={'ip' if typ in {'ipv4', 'ipv6'} else typ}"
    if qtype in {"threat", "malware", "malware_family", "threat_actor", "campaign"}:
        return f"threat={_pd_escape_query_value(raw, wildcard=True)}"
    if qtype in {"feed", "source"}:
        return f"feed={_pd_escape_query_value(raw, wildcard=True)}"
    if qtype in {"port", "protocol", "technology", "seen", "added", "updated", "retired"}:
        return f"{qtype}={_pd_escape_query_value(raw)}"
    if qtype in {"property", "dns", "ssl", "certificate", "http", "content_type"}:
        field = "content-type" if qtype == "content_type" else qtype
        return raw if "=" in raw else f"{field}={_pd_escape_query_value(raw, wildcard=True)}"
    if qtype == "domain" or is_domain(normalize_domain(raw)):
        return f"ioc={_pd_escape_query_value(normalize_domain(raw))}"
    if qtype == "ip" or is_ip(normalize_ip(raw)):
        return f"ioc={_pd_escape_query_value(normalize_ip(raw))}"
    if qtype == "url" or is_url(normalize_url(raw)):
        return f"ioc={_pd_escape_query_value(normalize_url(raw))}"
    return f"ioc={_pd_escape_query_value(raw, wildcard=True)} or threat={_pd_escape_query_value(raw, wildcard=True)}"

def query_pulsedive(indicator: str, api_key: str = "") -> Dict[str, Any]:
    value = (indicator or "").strip()
    raw = _pulsedive_request("/indicator.php", {"indicator": value}, api_key, PULSEDIVE_CACHE_TTL["hit"])
    if is_not_found_error(raw) or raw.get("data") == []:
        return {"data": [], "message": "No existing Pulsedive intelligence found.", "collected_at": raw.get("collected_at")}
    if raw.get("error"):
        return raw
    normalized = normalize_pulsedive_indicator(raw)
    result = {"collected_at": raw.get("collected_at"), "indicator": raw, "normalized": normalized, "relationships": normalized.get("relationships", []), "rate_limit": raw.get("rate_limit")}
    iid = (normalized.get("indicator") or {}).get("iid")
    if iid:
        # Linked indicators and property history are requested when the analyst opens them. Free plans allow one request a second.
        if str((raw.get("rate_limit") or {}).get("X-Requests-Remaining-Second", "")) == "0":
            time.sleep(1.1)
        result["details"] = {"properties": query_pulsedive_indicator_properties(str(iid), api_key)}
    return result


def query_pulsedive_indicator_properties(iid: str, api_key: str = "", historical: bool = False) -> Dict[str, Any]:
    raw = _pulsedive_request("/indicator.php", {"iid": iid, "get": "properties", "historical": 1 if historical else 0}, api_key, PULSEDIVE_CACHE_TTL["lazy"])
    if raw.get("error") or raw.get("data") == []:
        return raw
    return {"properties": raw, "normalized": normalize_pulsedive_properties(raw, historical=historical), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_indicator_links(iid: str, api_key: str = "", indicator: str = "") -> Dict[str, Any]:
    raw = _pulsedive_request("/indicator.php", {"iid": iid, "get": "links"}, api_key, PULSEDIVE_CACHE_TTL["lazy"])
    if raw.get("error") or raw.get("data") == []:
        return raw
    normalized = normalize_pulsedive_links(raw, indicator)
    return {"links": raw, "normalized": normalized, "relationships": normalized.get("relationships", []), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_explore(query: str, api_key: str = "", query_type: str = "auto", mode: str = "indicators", limit: int = 50) -> Dict[str, Any]:
    mode = (mode or "indicators").strip().lower()
    if mode not in {"indicators", "threats"}:
        mode = "indicators"
    try:
        q = build_pulsedive_query(query, query_type)
    except ValueError as e:
        return {"error": str(e)}
    try:
        lim = max(1, min(int(limit or 50), 250))
    except (TypeError, ValueError):
        lim = 50
    raw = _pulsedive_request("/explore.php", {"q": q, "type": mode, "limit": lim, "format": "json"}, api_key, PULSEDIVE_CACHE_TTL["search"])
    if raw.get("error"):
        return raw
    if raw.get("data") == []:
        return {"results": [], "query": q, "message": "No existing Pulsedive intelligence found."}
    return {"query": q, "mode": mode, "results": raw.get("results", []), "raw": raw, "normalized": normalize_pulsedive_explore(raw, mode), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_threat(threat: str, api_key: str = "") -> Dict[str, Any]:
    raw = _pulsedive_request("/threat.php", {"threat": (threat or "").strip()}, api_key, PULSEDIVE_CACHE_TTL["hit"])
    if raw.get("error") or raw.get("data") == []:
        return raw if raw.get("error") else {"data": [], "message": "No existing Pulsedive threat intelligence found."}
    return {"threat": raw, "normalized": normalize_pulsedive_threat(raw), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_threat_links(tid: str, api_key: str = "", page: int = 0, summary: bool = False) -> Dict[str, Any]:
    params = {"tid": tid, "get": "links", "summary": 1 if summary else 0, "splitrisk": 1 if summary else 0}
    try:
        page_num = max(0, int(page or 0))
    except (TypeError, ValueError):
        page_num = 0
    if page_num:
        params["page"] = page_num
    raw = _pulsedive_request("/threat.php", params, api_key, PULSEDIVE_CACHE_TTL["lazy"])
    if raw.get("error") or raw.get("data") == []:
        return raw
    return {"tid": tid, "links": raw, "normalized": normalize_pulsedive_linked_indicators(raw), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_feed(fid: str = "", feed: str = "", organization: str = "", api_key: str = "") -> Dict[str, Any]:
    params = {"fid": fid}
    if not fid:
        params = {"feed": (feed or "").strip(), "organization": (organization or "").strip()}
    raw = _pulsedive_request("/feed.php", params, api_key, PULSEDIVE_CACHE_TTL["hit"])
    if raw.get("error") or raw.get("data") == []:
        return raw if raw.get("error") else {"data": [], "message": "No existing Pulsedive feed intelligence found."}
    return {"feed": raw, "normalized": normalize_pulsedive_feed(raw), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_feed_links(fid: str, api_key: str = "", page: int = 0, summary: bool = False) -> Dict[str, Any]:
    params = {"fid": fid, "get": "links", "summary": 1 if summary else 0, "splitrisk": 1 if summary else 0}
    try:
        page_num = max(0, int(page or 0))
    except (TypeError, ValueError):
        page_num = 0
    if page_num:
        params["page"] = page_num
    raw = _pulsedive_request("/feed.php", params, api_key, PULSEDIVE_CACHE_TTL["lazy"])
    if raw.get("error") or raw.get("data") == []:
        return raw
    return {"fid": fid, "links": raw, "normalized": normalize_pulsedive_linked_indicators(raw), "rate_limit": raw.get("rate_limit")}

def query_pulsedive_keyword(keyword: str, api_key: str = "") -> Dict[str, Any]:
    value = (keyword or "").strip()
    results = _collect_callables({
        "explore_indicators": lambda: query_pulsedive_explore(value, api_key, query_type="keyword", mode="indicators", limit=50),
        "explore_threats": lambda: query_pulsedive_explore(value, api_key, query_type="threat", mode="threats", limit=50),
        "threat": lambda: query_pulsedive_threat(value, api_key),
    }, max_workers=3)
    threat = results.get("threat", {})
    tid = None
    if isinstance(threat, dict):
        tid = (threat.get("normalized") or {}).get("tid") or (threat.get("threat") or {}).get("tid")
    if tid:
        results["threat_links_summary"] = query_pulsedive_threat_links(str(tid), api_key, summary=True)
    return _keep_success(results) or {"data": [], "message": "No existing Pulsedive intelligence found."}

NETLAS_API_BASE = "https://app.netlas.io/api"
_NETLAS_CACHE: Dict[str, Any] = {}
import threading
_NETLAS_CACHE_LOCK = _PROVIDER_CACHE_LOCK
NETLAS_CACHE_TTL = 900
NETLAS_PAGE_SIZE = 20  # fixed by Netlas: "returns up to 20 results"
_NETLAS_INTERVAL = 1.0  # https://docs.netlas.io/api-reference/: 60 searches per minute
# Names from https://docs.netlas.io/knowledge-base/field-reference/responses/ and its WHOIS and certificate pages.
NETLAS_FIELDS = (
    "ip", "host", "port", "prot4", "prot7", "protocol", "uri", "@timestamp", "target.domain", "isp", "geo.country", "geo.city", "jarm", "tag",
    "http.title", "http.status_code", "http.headers.server", "http.headers.x_powered_by", "http.favicon.hash_sha256", "http.body_sha256",
    "certificate.subject_dn", "certificate.issuer_dn", "certificate.names", "certificate.serial_number", "certificate.fingerprint_sha256",
    "certificate.validity", "whois.asn", "whois.net.name", "whois.net.organization", "whois.net.cidr",
)


def _netlas_cache_get(key: str) -> Any:
    return _store_get(_NETLAS_CACHE, key)


def _netlas_cache_set(key: str, value: Any) -> None:
    _store_set(_NETLAS_CACHE, key, value, NETLAS_CACHE_TTL)


def _netlas_query_allowed(query: str) -> bool:
    value = str(query or "").strip()
    return bool(value and len(value) <= 1200 and "\n" not in value and "\r" not in value and ";" not in value)


def build_netlas_query(value: str, query_type: str = "auto") -> str:
    """The type decides between an ASN and a port. A bare number without a type is refused, because it can be both."""
    raw = str(value or "").strip()
    qtype = str(query_type or "auto").strip().lower()
    if not raw:
        return ""
    if qtype == "port":
        return f"port:{raw}" if raw.isdigit() and 0 < int(raw) <= 65535 else ""
    asn = re.fullmatch(r"(?i)(AS)?(\d{1,10})", raw)
    if qtype == "asn":
        return f"whois.asn.number:{asn.group(2)}" if asn else ""
    if qtype in {"netlas_query", "expert", "keyword", "infra"} and re.search(r"[a-zA-Z_@][\w.]*:", raw) and not is_ip(normalize_ip(raw)):
        return raw[:1200] if _netlas_query_allowed(raw) else ""
    try:
        if "/" in raw:
            return f'ip:"{ipaddress.ip_network(raw, strict=False)}"'
    except ValueError:
        pass
    ip_value = normalize_ip(raw)
    if is_ip(ip_value):
        return f'ip:"{ip_value}"' if ":" in ip_value else f"ip:{ip_value}"
    if asn:
        return f"whois.asn.number:{asn.group(2)}" if asn.group(1) else ""
    domain_value = normalize_domain(raw)
    if is_domain(domain_value):
        return f'(host:{domain_value} OR domain:{domain_value} OR certificate.names:{domain_value})'
    cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", raw)[:300].replace("\\", "\\\\").replace('"', '\\"')
    return f'http.title:"{cleaned}" OR protocol:"{cleaned}" OR http.description:"{cleaned}"'


def _netlas_software(tags: Any) -> List[Dict[str, Any]]:
    """Software that Netlas detected: {"name": "nginx", "category": ["Web servers"], "nginx": {"version": "1.18"}}."""
    found = []
    for tag in tags if isinstance(tags, list) else [tags]:
        if not isinstance(tag, dict):
            tag = {"name": tag} if isinstance(tag, str) else {}
        name = str(_flat(tag.get("name"), 120))
        if name:
            detail = tag.get(name) if isinstance(tag.get(name), dict) else {}
            found.append(_present({"name": name, "version": _flat(tag.get("version") or detail.get("version"), 80), "category": _flat(tag.get("category"), 200)}))
    return found[:50]


def _netlas_record(item: Any) -> Dict[str, Any]:
    """One response. Netlas puts it into "data", and older or flat records have the fields directly."""
    row = item.get("data") if isinstance(item, dict) and isinstance(item.get("data"), dict) else item
    if not isinstance(row, dict):
        return {}
    get = lambda *paths: next((v for v in (_flat(_dig(row, path)) for path in paths) if v != ""), "")
    names = _dig(row, "certificate.names")
    asn = _dig(row, "whois.asn.number") or _dig(row, "asn")
    record = _present({
        "ip": get("ip"), "host": get("host", "domain", "target.domain"), "port": get("port"), "transport": get("prot4"), "protocol": get("protocol", "prot7"),
        "uri": get("uri"), "domain": get("domain", "target.domain"),
        "http_title": get("http.title"), "http_status": get("http.status_code"), "http_server": get("http.headers.server"), "powered_by": get("http.headers.x_powered_by"),
        "favicon_sha256": get("http.favicon.hash_sha256"), "body_sha256": get("http.body_sha256"),
        "certificate_subject": get("certificate.subject_dn"), "certificate_issuer": get("certificate.issuer_dn"), "certificate_sha256": get("certificate.fingerprint_sha256"),
        "certificate_serial": str(get("certificate.serial_number")), "certificate_valid_from": get("certificate.validity.start"), "certificate_valid_to": get("certificate.validity.end"),
        "certificate_names": list(dict.fromkeys(str(n) for n in names if isinstance(n, str)))[:100] if isinstance(names, list) else [],
        "jarm": get("jarm"), "asn": _as_number(asn).removeprefix("AS"), "asn_name": get("whois.asn.name"),
        "network_name": get("whois.net.name"), "organization": get("whois.net.organization"), "network": get("whois.net.cidr"), "isp": get("isp"),
        "country": get("geo.country"), "city": get("geo.city"), "software": _netlas_software(_dig(row, "tag")),
        "last_seen": get("@timestamp", "last_updated", "timestamp", "last_seen", "scan_date"),
    })
    return record if any(record.get(k) for k in ("ip", "host", "uri")) else {}


def normalize_netlas_response(raw: Any, query: str, start: int = 0, size: int = NETLAS_PAGE_SIZE) -> Dict[str, Any]:
    body = raw if isinstance(raw, dict) and not raw.get("error") else {}
    rows = next((body[key] for key in ("items", "results", "data", "responses") if isinstance(body.get(key), list)), [])
    records = [record for record in map(_netlas_record, rows) if record]
    # The documented answer has no total. A number is only shown when the provider sent one.
    total = next((n for n in (_count(v.get("value") if isinstance(v, dict) else v) for v in (body.get("total"), body.get("count"), body.get("result_count"))) if n is not None), None)
    return {
        "source": "Netlas",
        "kind": "response_search",
        "query": query,
        "records": records[:size],
        "count": len(records[:size]),
        "malformed": len(rows) - len(records),
        "total": total if total is not None else len(records),
        "total_reported": total is not None,
        "start": start,
        "size": min(size, NETLAS_PAGE_SIZE),
        "has_more": start + len(rows) < total if total is not None else len(rows) >= NETLAS_PAGE_SIZE,
        "semantics": {"passive_scan_data": True, "presence_does_not_mean_malicious": True},
    }


def netlas_error(status: int, payload: Any, api_key: str = "", retry_after: Any = "") -> Dict[str, Any]:
    body = payload if isinstance(payload, dict) else {}
    said = next((body[k] for k in ("detail", "message", "error", "title") if isinstance(body.get(k), str)), "")
    kind = "credits" if body.get("type") == "daily_request_limit_exceeded" else ""  # documented next to throttling, both with HTTP 429
    return _provider_error("Netlas", status, said, api_key, retry_after, kind=kind)


def _query_netlas(path: str, params: Dict[str, Any], api_key: str, ttl: Any = None) -> Dict[str, Any]:
    key = _provider_key("netlas", api_key)

    def read(resp, payload):
        if resp.status_code != 200 or isinstance(payload, dict) and payload.get("error"):
            return netlas_error(resp.status_code, payload, key, _retry_after(resp))
        if not isinstance(payload, dict) or path == "/responses/" and not isinstance(payload.get("items"), list):
            return _unreadable("Netlas")

    return _provider_request("netlas", "Netlas", api_key, _NETLAS_CACHE, f"{path}?{json.dumps(params, sort_keys=True)}", _NETLAS_INTERVAL,
                             lambda key: requests.get(f"{NETLAS_API_BASE}{path}", headers={"Authorization": f"Bearer {key}", "Accept": "application/json"}, params=params, timeout=25), read, ttl,
                             lambda payload: payload if path != "/responses/" or not payload["items"] or normalize_netlas_response(payload, "")["records"] else _unexpected("Netlas"))


def query_netlas_search(query: str, api_key: str = "", size: int = 20, start: int = 0,
                        query_type: str = "netlas_query") -> Dict[str, Any]:
    """One request for up to 20 responses, the most that Netlas returns."""
    built = build_netlas_query(query, query_type)
    if not built:
        number = str(query or "").strip().isdigit()
        return {"error": "Netlas was not queried. " + ("A number alone can be a port or an ASN. Search for port:443 or AS13335." if number else "The search text is not valid."), "error_code": "request"}
    size, start = max(1, min(int(size or 20), NETLAS_PAGE_SIZE)), max(0, min(int(start or 0), 9980))
    data = _query_netlas("/responses/", {"q": built, "start": start, "fields": ",".join(NETLAS_FIELDS)}, api_key, lambda payload: NETLAS_CACHE_TTL if payload["items"] else 600)
    if data.get("error"):
        return data
    normalized = normalize_netlas_response(data, built, start, size)
    # The normalized records hold every requested field, so the original answer is not kept a second time.
    result = {"source": "Netlas", "normalized": normalized, "collected_at": data["_collected_at"], "cached": bool(data.get("_cached"))}
    if not normalized["records"]:
        result["lookup_status"] = "no_records"
    return result


def query_netlas(indicator: str, query_type: str, api_key: str = "") -> Dict[str, Any]:
    return query_netlas_search(indicator, api_key, query_type=query_type)


def _netlas_account(api_key: str) -> Dict[str, Any]:
    """Two requests: the profile proves the key, and the counters alone would also answer without one."""
    profile = _query_netlas("/users/current/", {}, api_key)
    if profile.get("error"):
        return profile
    counters = _query_netlas("/users/profile_data/", {}, api_key)
    left, coins = (counters.get(k) if isinstance(counters.get(k), dict) else {} for k in ("requests_left", "coins"))
    return {"plan": str(_flat(profile.get("plan"), 80)), "expires": _day(profile.get("plan_active_until")), "counters_error": counters.get("error", ""),
            "requests_left": _count(left.get("remained")), "requests_limit": _count(left.get("limit")), "requests_reset": _day(left.get("will_be_updated")),
            "coins_left": _count(coins.get("left")), "coins_limit": _count(coins.get("plan_coins_amount")), "coins_reset": _day(coins.get("next_time_coins_will_be_updated"))}


DRIFTNET_API_BASE = "https://api.driftnet.io/v1"
DRIFTNET_PASSIVE_PATHS = {
    "/admin/user",
    "/scan/protocols",
    "/scan/protocols/body",
    "/scan/ports",
    "/scan/ipports",
    "/scan/domains",
    "/scan/favicons",
    "/scan/ja4scan",
    "/scan/ja4tscan",
    "/scan/jarm",
    "/domain/fdns",
    "/domain/mx",
    "/domain/txt",
    "/domain/rdns",
    "/domain/whois",
    "/domain/reverse",
    "/ip/whois",
    "/ip/whois/pocs",
    "/ip/pwhois",
    "/ip/rwhois",
    "/ip/rdns",
    "/ip/routes",
    "/ip/reverse",
    "/ct/log",
}
DRIFTNET_ACTIVE_MARKERS = (
    "/prioritize", "prioritize", "scan-on-demand", "live-scan",
    "screenshot", "/submit", "/monitor", "/monitors", "mutation",
)
DRIFTNET_DATASET_PATHS = {
    "protocols": "/scan/protocols",
    "protocol_body": "/scan/protocols/body",
    "body": "/scan/protocols/body",
    "ports": "/scan/ports",
    "ipports": "/scan/ipports",
    "domains": "/scan/domains",
    "domain_scans": "/scan/domains",
    "fdns": "/domain/fdns",
    "mx": "/domain/mx",
    "txt": "/domain/txt",
    "rdns": "/domain/rdns",
    "domain_whois": "/domain/whois",
    "domain_reverse": "/domain/reverse",
    "ip_whois": "/ip/whois",
    "ip_pocs": "/ip/whois/pocs",
    "ip_pwhois": "/ip/pwhois",
    "bgp": "/ip/pwhois",
    "rwhois": "/ip/rwhois",
    "routes": "/ip/routes",
    "ip_rdns": "/ip/rdns",
    "ip_reverse": "/ip/reverse",
    "ct": "/ct/log",
    "favicons": "/scan/favicons",
    "ja4": "/scan/ja4scan",
    "ja4t": "/scan/ja4tscan",
    "jarm": "/scan/jarm",
}
DRIFTNET_CACHE: Dict[str, Any] = {}
DRIFTNET_CACHE_TTL = {"hit": 1800, "empty": 600}
_DRIFTNET_INTERVAL = 0.0  # documented: five requests at the same time for each token, a lookup sends three

def _driftnet_clean_path(path: str) -> str:
    return "/" + (path or "").split("?", 1)[0].strip().strip("/")

def _driftnet_path_allowed(path: str) -> bool:
    clean = _driftnet_clean_path(path).lower()
    if any(marker in clean for marker in DRIFTNET_ACTIVE_MARKERS):
        return False
    return clean in DRIFTNET_PASSIVE_PATHS

def _query_driftnet(path: str, api_key: str = "", params: Dict[str, Any] = None, shape: Any = None) -> Dict[str, Any]:
    """One request to an allowed address. `shape(payload)` maps the answer before anything is stored."""
    clean = _driftnet_clean_path(path)
    if not _driftnet_path_allowed(clean):
        return {"error": "Driftnet endpoint not allowlisted (passive-only integration)", "error_code": "request"}
    params = {k: v for k, v in (params or {}).items() if v not in (None, "")}
    key = _provider_key("driftnet", api_key)

    def read(resp, payload):
        if resp.status_code == 204:
            return None
        if resp.status_code == 404:
            return {"error": "Driftnet answered with HTTP 404. It does not document whether this means that there is no record.", "error_code": "unclear", "http_status": 404}
        if resp.status_code != 200 or isinstance(payload, dict) and payload.get("error"):
            return _access_error("Driftnet", resp.status_code, payload, key, _retry_after(resp))
        if not isinstance(payload, (dict, list)):
            return _unreadable("Driftnet")

    account = clean == "/admin/user"
    return _provider_request("driftnet", "Driftnet", api_key, DRIFTNET_CACHE, json.dumps([clean, sorted((k, str(v)) for k, v in params.items())]), _DRIFTNET_INTERVAL,
                             lambda key: requests.request("GET", f"{DRIFTNET_API_BASE}{clean}", headers={"Authorization": f"Bearer {key}"}, params=params, timeout=25),
                             read, None if account else lambda payload: DRIFTNET_CACHE_TTL["empty" if payload.get("empty") else "hit"],
                             lambda payload: shape(payload if payload is not None else {}))

def _driftnet_quote(value: str) -> str:
    v = (value or "").strip().replace("\\", "\\\\").replace('"', '\\"')
    if not v:
        return ""
    return f'"{v}"' if re.search(r"\s|[:()]", v) else v

def build_driftnet_expression(value: str, query_type: str = "auto") -> str:
    raw = (value or "").strip()
    qtype = (query_type or "auto").strip().lower()
    if not raw:
        return ""
    if any(marker in raw.lower() for marker in DRIFTNET_ACTIVE_MARKERS):
        return ""
    if qtype in {"driftnet_query", "expression", "expert"}:
        return raw[:1000]
    try:
        if "/" in raw:
            ipaddress.ip_network(raw, strict=False)
            return raw
    except ValueError:
        pass
    if is_ip(normalize_ip(raw)):
        return raw
    if qtype in {"domain", "hostname", "host"} or is_domain(normalize_domain(raw)):
        return f"host:{_driftnet_quote(normalize_domain(raw) or raw)}"
    if qtype in {"port", "tcp_port"} and raw.isdigit():
        return f"port-tcp:{raw}"
    if qtype == "udp_port" and raw.isdigit():
        return f"port-udp:{raw}"
    if qtype in {"service", "protocol"}:
        return f"protocol={raw}"
    if qtype in {"certificate", "cert", "issuer", "subject", "title", "url", "http_header"}:
        field = {"certificate": "subject", "cert": "subject", "http_header": "http-header"}.get(qtype, qtype)
        return f"{field}:{_driftnet_quote(raw)}"
    if qtype in {"favicon_sha1", "body_sha1", "content_sha1", "obj_sha1"}:
        return f"obj-sha1:{raw}"
    if qtype in {"nameserver", "dns", "whois", "registration", "keyword"}:
        return f"search-term:{_driftnet_quote(raw)}"
    return f"search-term:{_driftnet_quote(raw)}"

def _dt_unique(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for item in items:
        key = tuple(sorted((k, str(v)) for k, v in item.items() if v not in (None, "", [], {})))
        if key and key not in seen:
            seen.add(key)
            out.append(item)
    return out

_DRIFTNET_DNS = {"dns-a": "A", "dns-aaaa": "AAAA", "dns-ns": "NS", "dns-ptr": "PTR", "dns-mx": "MX", "dns-txt": "TXT", "dns-cname": "CNAME", "dns-soa": "SOA"}
_DRIFTNET_LISTS = {"host": "hosts", "ip": "ips", "protocol": "protocols", "url": "urls", "title": "titles", "product-info": "products", "product-tag": "tags", "cpe": "cpe", "obj-sha1": "content_sha1",
                   "server-banner": "banners", "geo-country": "countries", "entity": "entities"}

def normalize_driftnet_report(report: Dict[str, Any], dataset: str = "") -> Dict[str, Any]:
    """One observation. Driftnet describes it as a list of typed values. A type MANTIS does not know is kept by its name."""
    row: Dict[str, Any] = {"date": _flat(report.get("date")), "id": _flat(report.get("id")), "ports": [], "headers": [], "fingerprints": {}, "certificate": {}, "other": []}
    row.update({name: [] for name in _DRIFTNET_LISTS.values()})
    for item in [i for i in report.get("items") or [] if isinstance(i, dict)][:500]:
        kind, context, value = str(item.get("type") or "").lower(), str(_flat(item.get("context"))), str(_flat(item.get("value"), 2000))
        if not value:
            continue
        if kind.startswith("port-") and value.isdigit():
            row["ports"].append({"port": int(value), "transport": kind[5:]})
        elif kind == "host" and context == "cert-dns-name":
            row["certificate"].setdefault("names", []).append(value)
        elif kind in ("subject", "issuer"):
            row["certificate"].setdefault(kind, []).append(value)
        elif kind == "server-banner":
            row["banners"].append(_present({"protocol": context, "value": value}))
        elif kind == "http-header":
            row["headers"].append(_present({"name": context, "value": value}))
        elif re.match(r"(favicon|murmur3|ja4tscan|ja4scan|jarm|ja3)", kind):
            row["fingerprints"].setdefault({"ja4scan": "ja4", "ja4tscan": "ja4t"}.get(kind, kind), []).append(value)
        elif kind in _DRIFTNET_LISTS and not context.startswith("dns-"):
            row[_DRIFTNET_LISTS[kind]].append(value)
        else:
            row["other"].append(_present({"type": kind, "context": context, "value": value[:500]}))
    server = next((m[1] for h in row["headers"] if (m := re.match(r"(?:server:\s*)(.+)", h["value"], re.I)) or h.get("name", "").lower() == "server" and (m := re.match(r"(.+)", h["value"]))), "")
    for name, value in row.items():
        if isinstance(value, list):
            row[name] = _dt_unique(value)[:200] if value and isinstance(value[0], dict) else list(dict.fromkeys(value))[:200]
    cert = row["certificate"]
    row["certificate"] = _present({"subject": ", ".join(dict.fromkeys(cert.get("subject", []))), "issuer": ", ".join(dict.fromkeys(cert.get("issuer", []))), "names": list(dict.fromkeys(cert.get("names", [])))[:200]})
    row["fingerprints"] = {name: list(dict.fromkeys(values))[:20] for name, values in row["fingerprints"].items()}
    # `ip` and `host` name the observed system for Infrastructure Hunting. A lookup of a certificate has neither.
    return _present({**row, "dataset": dataset, "server_header": server, "ip": row["ips"][0] if row["ips"] else "", "host": row["hosts"][0] if row["hosts"] else "",
                     **(row["ports"][0] if row["ports"] else {})})

def _driftnet_dns(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The records of one DNS observation. The name that was asked is the value without a DNS context."""
    items = [(str(i.get("type") or "").lower(), str(i.get("context") or "").lower(), str(_flat(i.get("value"), 4000))) for i in report.get("items") or [] if isinstance(i, dict)]
    name, rows = next((value for kind, context, value in items if kind in ("host", "ip") and not context.startswith("dns-") and value), ""), []
    for kind, context, value in items:
        if not context.startswith("dns-") or not value:
            continue
        if kind == "mx-preference":
            mail = next((r for r in reversed(rows) if r["type"] == "MX" and "priority" not in r), None)
            if mail and value.isdigit():
                mail["priority"] = int(value)
            continue
        row = {"type": "AAAA" if kind == "ip" and ":" in value and context == "dns-a" else _DRIFTNET_DNS.get(context, context[4:].upper()), "name": name, "value": value, "date": str(_flat(report.get("date")))}
        if row["type"] == "TXT" and (m := re.match(r"(\S+)\s+TXT\s+(.*)$", value, re.S)):
            row.update(name=m[1].rstrip("."), value=m[2])
        rows.append(row)
    return _dt_unique([_present(row) for row in rows])

def _driftnet_registration(raw: Any, dataset: str) -> Dict[str, Any]:
    """Registration of a network or a domain. Names, addresses and contacts of people are left out."""
    raw = raw[0] if isinstance(raw, list) and raw and isinstance(raw[0], dict) else raw if isinstance(raw, dict) else {}
    part = lambda name: raw[name] if isinstance(raw.get(name), dict) else {}
    net, org, route, domain, owner = part("net"), part("org"), part("as"), part("domain"), part("registrant")
    first = lambda name, *places: next((str(_flat(p.get(name))) for p in places if _flat(p.get(name)) != ""), "")
    if domain:
        servers = domain.get("nameservers") if isinstance(domain.get("nameservers"), list) else re.split(r"[,\s]+", str(_flat(domain.get("nameservers"))))
        return _present({"type": "domain", "domain": first("name", domain) or str(_flat(raw.get("query"))), "registrar": first("registrar_name", domain), "created": first("created_norm", domain) or first("created", domain),
                         "updated": first("updated_norm", domain) or first("updated", domain), "expires": first("expires_norm", domain) or first("expires", domain), "dnssec": first("dnssec", domain),
                         "status": [s for s in re.split(r",\s*", first("status", domain)) if s][:30], "nameservers": [str(s) for s in servers if s][:30],
                         "organization": first("organization", owner), "country": first("country", owner)})
    if not (net or org or route):
        return {}
    country = first("country", org, net)
    lines = org.get("address") if isinstance(org.get("address"), list) else []
    if not country and lines and re.fullmatch(r"[A-Z]{2}", str(lines[-1])):  # the last line of a documented address is the country
        country = lines[-1]
    return _present({"type": "route" if route or "pwhois" in dataset or dataset == "bgp" else "network", "asn": _as_number(first("as_number", route, org)), "as_name": first("as_name", route, org),
                     "organization": first("name", org), "network_name": first("net_name", net), "cidr": first("cidr", route, net, org), "registry": first("registry", route, net, org), "country": country,
                     "created": first("created", route, net, org), "updated": first("last_modified", route, net, org)})

_DRIFTNET_DNS_SETS = {"fdns", "mx", "txt", "rdns", "ip_rdns"}
_DRIFTNET_REGISTRATION_SETS = {"domain_whois", "ip_whois", "ip_pwhois", "bgp", "rwhois"}

def _driftnet_shape(dataset: str, raw: Any) -> Dict[str, Any]:
    """Maps an answer to the lists that MANTIS shows. The answer itself is not kept."""
    out: Dict[str, Any] = {"dataset": dataset, "meta": {}, "results": [], "dns": [], "registrations": [], "ports": []}
    if dataset in {"ports", "ipports"} and isinstance(raw, dict):
        values = raw.get("values")
        if raw and not isinstance(values, dict):
            return _unexpected("Driftnet")
        out["ports"] = sorted(({"port": int(p), "count": _count(n)} for p, n in (values or {}).items() if str(p).isdigit()), key=lambda r: r["port"])
        out.update({"honeypot": True} if raw.get("honeypot") is True else {})
    elif dataset in _DRIFTNET_REGISTRATION_SETS:
        found = _driftnet_registration(raw, dataset)
        if raw and not found:
            return _unexpected("Driftnet")
        out["registrations"] = [found] if found else []
    else:
        rows = raw if isinstance(raw, list) else raw.get("results") if isinstance(raw, dict) else None
        if raw and not isinstance(rows, list):
            return _unexpected("Driftnet")
        rows = [r for r in rows or [] if isinstance(r, dict)]
        reports = [r for r in rows if isinstance(r.get("items"), list)]
        if dataset in _DRIFTNET_DNS_SETS:
            out["dns"] = [row for r in reports for row in _driftnet_dns(r)]
        else:
            out["results"] = [row for row in (normalize_driftnet_report(r, dataset) for r in reports) if len(row) > 1]
        if dataset in {"domain_reverse", "ip_reverse", "routes"}:
            out["registrations"] = [r for r in (_driftnet_registration(row, dataset) or _present({"type": "network", "cidr": str(_flat(row.get("cidr"))), "asn": _as_number(row.get("asn"))}) for row in rows) if len(r) > 1]
        if rows and not (out["dns"] or out["results"] or out["registrations"]):
            return _unexpected("Driftnet")
        out["meta"] = {k: _count(raw.get(k)) for k in ("page", "pages", "result_count") if _count(raw.get(k)) is not None} if isinstance(raw, dict) else {}
    empty = not any(out[k] for k in ("results", "dns", "registrations", "ports"))
    return {"normalized": {k: v for k, v in out.items() if v not in ([], {}) or k in ("results", "meta")}, "empty": empty}

def _driftnet_part(path: str, dataset: str, api_key: str, params: Dict[str, Any]) -> Dict[str, Any]:
    return _query_driftnet(path, api_key, params, lambda raw: _driftnet_shape(dataset, raw))

def query_driftnet_dataset(dataset: str, indicator: str = "", query_type: str = "auto", api_key: str = "", page: int = 0,
                           most_recent: bool = True, summarize: str = "", from_date: str = "", to_date: str = "",
                           filter_value: str = "", expression: str = "") -> Dict[str, Any]:
    dset = (dataset or "protocols").strip().lower()
    path = DRIFTNET_DATASET_PATHS.get(dset)
    if not path:
        return {"error": "Unknown Driftnet dataset", "error_code": "request"}
    page = max(0, min(int(page or 0), 99))
    params: Dict[str, Any] = {"page": page}
    if most_recent and dset not in {"domain_whois", "ip_whois", "ip_pocs", "ip_pwhois", "routes", "rwhois", "domain_reverse", "ip_reverse"}:
        params["most_recent"] = "true"
    value = (indicator or "").strip()
    qtype = (query_type or "auto").strip().lower()
    if path in {"/domain/whois", "/domain/fdns", "/domain/mx", "/domain/txt", "/scan/domains"} and qtype in {"domain", "auto"} and value and is_domain(normalize_domain(value)):
        params["domain" if path == "/domain/whois" else "host"] = normalize_domain(value)
        if path == "/domain/whois":
            params["apex_domain"] = "true"
    elif path in {"/scan/protocols", "/scan/ports", "/scan/ipports", "/domain/fdns", "/domain/rdns", "/ip/whois", "/ip/whois/pocs", "/ip/pwhois", "/ip/rwhois", "/ip/rdns", "/ip/routes", "/scan/ja4scan", "/scan/ja4tscan", "/scan/jarm"} and value and (
        qtype in {"ip", "cidr"} or (qtype == "auto" and (is_ip(normalize_ip(value)) or "/" in value))
    ):
        params["ip"] = value
    elif path in {"/scan/favicons"} and qtype in {"md5", "sha1", "sha256", "murmur3"}:
        params[qtype] = value
    elif path in {"/scan/ja4scan", "/scan/ja4tscan", "/scan/jarm"} and value and qtype in {"ja4", "ja4t", "jarm", "hash"}:
        params["hash"] = value
    elif path in {"/domain/reverse", "/ip/reverse"} and value:
        params["phrase"] = value
    elif value or expression:
        params["expression"] = expression or build_driftnet_expression(value, qtype)
    if summarize:
        params["summarize"] = summarize[:80]
    if from_date:
        params["from"] = from_date[:32]
    if to_date:
        params["to"] = to_date[:32]
    if filter_value:
        params["filter"] = filter_value[:300]
    answer = _driftnet_part(path, dset, api_key, params)
    if answer.get("error"):
        return answer
    return {"source": "Driftnet", "dataset": dset, "indicator": value, "query_type": qtype, "normalized": answer["normalized"], "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached")),
            **({"lookup_status": "no_records"} if answer.get("empty") else {})}

def query_driftnet_search(value: str, api_key: str = "", dataset: str = "protocols", query_type: str = "auto", page: int = 0,
                          most_recent: bool = True, summarize: str = "", from_date: str = "", to_date: str = "",
                          filter_value: str = "") -> Dict[str, Any]:
    return query_driftnet_dataset(dataset, value, query_type=query_type, api_key=api_key, page=page,
                                  most_recent=most_recent, summarize=summarize, from_date=from_date,
                                  to_date=to_date, filter_value=filter_value)

def _driftnet_account(api_key: str = "") -> Dict[str, Any]:
    """Plan and quota. Driftnet also sends the name, mail address and token of the account. These are dropped here."""
    def shape(raw):
        quota = raw.get("quota") if isinstance(raw, dict) and isinstance(raw.get("quota"), dict) else None
        if quota is None:
            return _unexpected("Driftnet")
        usage, limit = _count(quota.get("api_usage")), _count(quota.get("api_limit"))
        return {"plan": _flat(raw.get("user_class")), "usage": usage, "limit": limit, "remaining": limit - usage if usage is not None and limit is not None and 0 <= usage <= limit else None,
                "next_reset": _flat(quota.get("next_reset")), "priority_usage": _count(quota.get("priority_usage")), "priority_limit": _count(quota.get("priority_limit"))}
    answer = _query_driftnet("/admin/user", api_key, {}, shape)
    return answer if answer.get("error") else {k: v for k, v in answer.items() if not k.startswith("_")}

# At most three requests for each lookup. Further records follow only when the analyst asks for them.
_DRIFTNET_LOOKUPS = {
    "ip": (("services", "protocols", "/scan/protocols", lambda v: {"ip": v, "most_recent": "true"}),
           ("dns", "fdns", "/domain/fdns", lambda v: {"ip": v, "most_recent": "true"}),
           ("network", "ip_pwhois", "/ip/pwhois", lambda v: {"ip": v})),
    "cidr": (("services", "protocols", "/scan/protocols", lambda v: {"ip": v, "most_recent": "true"}),),
    "domain": (("dns", "fdns", "/domain/fdns", lambda v: {"host": v, "most_recent": "true"}),
               ("services", "domains", "/scan/domains", lambda v: {"host": v, "most_recent": "true"}),
               ("registration", "domain_whois", "/domain/whois", lambda v: {"domain": v, "apex_domain": "true"})),
    "keyword": (("services", "protocols", "/scan/protocols", lambda v: {"expression": build_driftnet_expression(v, "keyword"), "most_recent": "true"}),),
}

def query_driftnet(indicator: str, query_type: str, api_key: str = "") -> Dict[str, Any]:
    """A failed part never hides the others. When all failed, the lookup is an error."""
    indicator = (indicator or "").strip()
    kind = "cidr" if query_type == "ip" and "/" in indicator else "keyword" if query_type == "infra" else query_type
    if kind not in _DRIFTNET_LOOKUPS or not indicator:
        return {"error": "Invalid Driftnet query type", "error_code": "request"}
    if not _provider_key("driftnet", api_key):  # nothing is started without a key
        return _query_driftnet("/scan/protocols", api_key, {}, dict)
    parts = _collect_callables({name: _for_caller(functools.partial(_driftnet_part, path, dataset, api_key, params(indicator))) for name, dataset, path, params in _DRIFTNET_LOOKUPS[kind]}, max_workers=3)
    base = {"source": "Driftnet", "kind": kind, "indicator": indicator}
    failed = {name: part for name, part in parts.items() if part.get("error")}
    good = {name: part for name, part in parts.items() if name not in failed}
    if not good:
        return {**base, **next(iter(failed.values()))}
    return {**base, "normalized": {name: part["normalized"] for name, part in good.items()},
            "provider_errors": [{"section": name, "message": part["error"], **_present({k: part.get(k) for k in ("error_code", "detail", "http_status", "retry_after")})} for name, part in failed.items()],
            "collected_at": min(part["_collected_at"] for part in good.values()), "cached": all(part.get("_cached") for part in good.values()),
            **({"lookup_status": "no_records"} if not failed and all(part.get("empty") for part in good.values()) else {})}

def query_driftnet_keyword(keyword: str, api_key: str = "") -> Dict[str, Any]:
    return query_driftnet(keyword, "keyword", api_key)

URLSCAN_API_BASE = "https://urlscan.io/api/v1"
# Existing scans only. There is no helper for POST, so nothing here can submit a URL to be visited.
URLSCAN_READ_PATHS = re.compile(r"/search/|/result/[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}/|/quotas")
_URLSCAN_CACHE: Dict[str, Any] = {}
_URLSCAN_INTERVAL = 0.5
_URLSCAN_LIMIT_BYTES = 40_000_000  # a scan of a large page has several megabytes, and only a small part is kept


def _urlscan_limits(resp: Any) -> Dict[str, Any]:
    """The rate limit that came with an answer. The names of the headers are read as announced, and missing ones stay unknown."""
    headers = {str(k).lower(): v for k, v in dict(getattr(resp, "headers", None) or {}).items()}
    get = lambda name: headers.get(f"x-rate-limit-{name}")
    text = lambda value: value if isinstance(value, str) and re.fullmatch(r"[\w:.+-]{1,40}", value) else None
    return _present({"action": text(get("action")), "window": text(get("window")), "scope": text(get("scope")), "limit": _count(get("limit")), "remaining": _count(get("remaining")),
                     "reset": text(get("reset")), "reset_after": _count(get("reset-after"))})


def _urlscan_get(path: str, api_key: str, params: Dict[str, Any], shape: Any, ttl: Any = None) -> Dict[str, Any]:
    if not URLSCAN_READ_PATHS.fullmatch(path):
        return {"error": "URLScan.io endpoint is not allowed. MANTIS reads existing scans only.", "error_code": "request"}
    seen: Dict[str, Any] = {}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        seen.update(_urlscan_limits(resp))
        if resp.status_code == 200:
            return None if isinstance(payload, dict) else _unreadable("URLScan.io")
        problem = _access_error("URLScan.io", resp.status_code, payload, _provider_key("urlscan", api_key), _retry_after(resp) or (seen.get("reset_after") if resp.status_code == 429 else ""))
        return {**problem, **({"rate_limit": dict(seen)} if seen else {})}

    answer = _provider_request("urlscan", "URLScan.io", api_key, _URLSCAN_CACHE, f"{path}?{urllib.parse.urlencode(sorted(params.items()))}", _URLSCAN_INTERVAL,
                               lambda key: _bounded_get(f"{URLSCAN_API_BASE}{path}", _URLSCAN_LIMIT_BYTES, 30, headers={"API-Key": key, "Accept": "application/json"}, params=params), read, ttl, shape)
    return {**answer, "rate_limit": dict(seen)} if seen and not answer.get("error") else answer


def _plain_number(value: Any) -> Any:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def _urlscan_text(value: Any, limit: int = 300) -> str:
    return value.strip()[:limit] if isinstance(value, str) else str(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else ""


def _urlscan_words(value: Any, limit: int = 30) -> List[str]:
    rows = value if isinstance(value, list) else []
    return list(dict.fromkeys(filter(None, (_urlscan_text(r.get("name") or r.get("key"), 100) if isinstance(r, dict) else _urlscan_text(r, 100) for r in rows))))[:limit]


def _urlscan_verdict(verdicts: Any) -> Dict[str, Any]:
    """flagged, unflagged, none or unknown. A verdict that is missing says nothing about the page, and "unflagged" is no proof that it is safe."""
    if not isinstance(verdicts, dict) or not verdicts:
        return {"state": "unknown", "sources": []}
    def one(part: Dict[str, Any]) -> str:
        flagged, judged = part.get("malicious"), part.get("hasVerdicts")
        if flagged is True:
            return "flagged"
        return "none" if judged is not None and not judged else "unflagged" if flagged is False else "unknown"
    parts = {name: verdicts[name] for name in ("overall", "urlscan", "engines", "community") if isinstance(verdicts.get(name), dict) and verdicts[name]}
    if "malicious" in verdicts or "hasVerdicts" in verdicts:
        parts = {"overall": verdicts, **parts}
    sources = [{"name": name, "state": one(part), **_present({"score": _plain_number(part.get("score")), "categories": _urlscan_words(part.get("categories")), "brands": _urlscan_words(part.get("brands")), "tags": _urlscan_words(part.get("tags"))})}
               for name, part in parts.items()]
    states = [s["state"] for s in sources]
    return {"state": next((s for s in ("flagged", "unflagged", "none") if s in states), "unknown"), "sources": sources}


def _urlscan_visibility(task: Dict[str, Any]) -> str:
    value = _urlscan_text(task.get("visibility"), 20).lower()
    return value if value in {"public", "unlisted", "private"} else "unknown"


def _urlscan_brief(item: Dict[str, Any]) -> Dict[str, Any]:
    """One scan of a search. A scan that is not known to be public keeps only what shows that it exists: no scan ID, address, title, tag or reference."""
    task, page, stats = (item.get(name) if isinstance(item.get(name), dict) else {} for name in ("task", "page", "stats"))
    visibility, verdict = _urlscan_visibility(task), _urlscan_verdict(item.get("verdicts"))
    base = {"time": _urlscan_text(task.get("time"), 40), "task_visibility": visibility, "verdict": verdict["state"], "page_status": _count(page.get("status"))}
    if visibility != "public":
        return {**_present(base), "restricted": True}
    uuid = _urlscan_text(task.get("uuid") or item.get("_id"), 36).lower()
    uuid = uuid if re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", uuid) else ""
    return _present({
        **base, "uuid": uuid, "result_url": f"https://urlscan.io/result/{uuid}/" if uuid else "", "has_screenshot": bool(uuid and item.get("screenshot")),
        "task_url": _safe_url(task.get("url")), "task_domain": _urlscan_text(task.get("domain")), "task_apex": _urlscan_text(task.get("apexDomain")), "task_method": _urlscan_text(task.get("method"), 40),
        "task_source": _urlscan_text(task.get("source"), 60), "task_tags": _urlscan_words(task.get("tags")),
        "page_url": _safe_url(page.get("url")), "page_domain": _urlscan_text(page.get("domain")), "page_apex": _urlscan_text(page.get("apexDomain")), "page_ip": _urlscan_text(page.get("ip"), 60), "page_ptr": _urlscan_text(page.get("ptr")),
        "page_asn": _urlscan_text(page.get("asn"), 20), "page_asnname": _urlscan_text(page.get("asnname")), "page_country": _urlscan_text(page.get("country"), 60), "page_city": _urlscan_text(page.get("city"), 100),
        "page_server": _urlscan_text(page.get("server")), "page_title": _urlscan_text(page.get("title")), "page_mime": _urlscan_text(page.get("mimeType"), 100), "page_language": _urlscan_text(page.get("language"), 20),
        "redirected": _urlscan_text(page.get("redirected"), 40), "domain_age_days": _count(page.get("domainAgeDays")), "apex_age_days": _count(page.get("apexDomainAgeDays")),
        "tls_issuer": _urlscan_text(page.get("tlsIssuer")), "tls_valid_from": _urlscan_time(page.get("tlsValidFrom")), "tls_valid_days": _count(page.get("tlsValidDays")), "tls_age_days": _count(page.get("tlsAgeDays")),
        "brands": _urlscan_words([b for s in verdict["sources"] for b in s.get("brands", [])]),
        "stats": _present({"requests": _count(stats.get("requests")), "uniq_ips": _count(stats.get("uniqIPs")), "uniq_countries": _count(stats.get("uniqCountries")), "data_length": _count(stats.get("dataLength"))}),
    })


def _urlscan_time(value: Any) -> str:
    """ISO time. The certificates of a scan state seconds since 1970."""
    if isinstance(value, (int, float)) and not isinstance(value, bool) and 0 < value < 4e9:
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return _urlscan_text(value, 40)


def _urlscan_match(scan: Dict[str, Any], query: str, kind: str) -> str:
    """How a scan fits the search: the page itself, a page below the domain, the submitted address, or a page of another site that contacted the indicator."""
    q = query.lower()
    if kind == "domain":
        page, task = scan.get("page_domain", "").lower(), scan.get("task_domain", "").lower()
        return "primary" if page == q else "task" if task == q else "subdomain" if page.endswith(f".{q}") or task.endswith(f".{q}") else "contacted"
    if kind == "ip":
        return "primary" if scan.get("page_ip") == query else "contacted"
    if kind == "url":
        same = lambda value: bool(value) and value.rstrip("/") == _safe_url(query).rstrip("/")
        return "primary" if same(scan.get("page_url")) else "task" if same(scan.get("task_url")) else "contacted"
    return "match"


def _urlscan_files(value: Any) -> List[Dict[str, Any]]:
    rows = [_present({"filename": _urlscan_text(f.get("filename"), 200), "filesize": _count(f.get("filesize")), "mime": _urlscan_text(f.get("mimeType") or f.get("mimeDescription"), 100),
                      "sha256": _urlscan_text(f.get("sha256"), 64).lower(), "state": _urlscan_text(f.get("state"), 40), "url": _safe_url(f.get("url"))}) for f in (value if isinstance(value, list) else []) if isinstance(f, dict)]
    return _dt_unique([r for r in rows if r])[:100]


def _urlscan_search(search: str, query: str, kind: str, api_key: str, size: Any = 10) -> Dict[str, Any]:
    """One search. Restricted scans of a key that several analysts share are only counted, because the key alone does not entitle them."""
    size = max(1, min(_count(size) or 10, 100))
    shared = deployment_config.is_server_mode() and not (api_key or "").strip()

    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        rows = payload.get("results")
        if not isinstance(rows, list):
            return _unexpected("URLScan.io")
        found, seen, unread, withheld = [], set(), 0, 0
        for row in rows[:size]:
            if not isinstance(row, dict) or not isinstance(row.get("task"), dict) and not isinstance(row.get("page"), dict):
                unread += 1
                continue
            scan = _urlscan_brief(row)
            if scan.get("restricted"):
                withheld += shared
                if not shared:
                    found.append({**scan, "match_kind": "restricted"})
                continue
            key = scan.get("uuid") or json.dumps(scan, sort_keys=True)
            if key in seen:
                continue
            seen.add(key)
            if kind in ("downloaded_file", "http_response"):
                scan["match_kind"] = kind
                files = [f for f in _urlscan_files(row.get("files")) if f.get("sha256") == query] if kind == "downloaded_file" else []
                scan.update({"file": files[0]} if files else {})
            else:
                scan["match_kind"] = _urlscan_match(scan, query, kind)
            found.append(scan)
        if rows and unread == len(rows[:size]):
            return _unexpected("URLScan.io")
        total = _count(payload.get("total"))
        return {"scans": found, "total": total if total is not None and total >= 0 else None, "total_capped": total == 10000 or None, "has_more": payload.get("has_more") if isinstance(payload.get("has_more"), bool) else None,
                "days": _count(payload.get("search_date_limit_days")), "unread": unread, "withheld": withheld, "size": size}

    return _urlscan_get("/search/", api_key, {"q": search, "size": size}, shape, lambda answer: 21600 if answer["scans"] else 3600)


def _urlscan_lookup(kind: str, query: str, parts: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    failed, good = {n: p for n, p in parts.items() if p.get("error")}, {n: p for n, p in parts.items() if not p.get("error")}
    base = {"source": "URLScan", "kind": kind, "indicator": _safe_url(query) if kind == "url" else query}
    scans = [s for p in good.values() for s in p["scans"]]
    if failed and not scans:
        return {**base, **next(iter(failed.values()))}
    first = next(iter(good.values()))
    totals = [p["total"] for p in good.values()]
    normalized = _present({"scans": scans, "total": totals[0] if len(parts) == 1 else None, "totals": {n: p["total"] for n, p in good.items() if p["total"] is not None} if len(parts) > 1 else None, "total_capped": any(p["total_capped"] for p in good.values()) or None,
                           "days": first["days"], "unread": sum(p["unread"] for p in good.values()) or None, "withheld": sum(p["withheld"] for p in good.values()) or None, "size": first["size"]})
    result = {**base, "normalized": {"source": "URLScan", "query": base["indicator"], "query_kind": kind, "scans": [], **normalized}, "collected_at": min(p["_collected_at"] for p in good.values()), "cached": all(p.get("_cached") for p in good.values()),
              "provider_errors": [{"section": n.replace("_", " "), "message": p["error"], **_present({k: p.get(k) for k in ("error_code", "detail", "http_status", "retry_after")})} for n, p in failed.items()]}
    limits = next((p["rate_limit"] for p in good.values() if p.get("rate_limit")), None)
    if limits:
        result["rate_limit"] = limits
    if not scans:
        hidden = normalized.get("withheld")
        result.update(lookup_status="unclear" if hidden else "no_records", message=f"URLScan.io found {hidden} scan{'s' if hidden != 1 else ''} that are not public. MANTIS does not show them with the key of the server." if hidden
                      else "URLScan.io has no scan that this key can find. This says nothing about whether the indicator is safe.")
    return result


def query_urlscan(indicator: str, query_type: str, api_key: str, size: int = 10) -> Dict[str, Any]:
    """Existing scans of a domain, IP address, URL or SHA-256 hash. One request, for a hash two."""
    value = (indicator or "").strip()
    if not value:
        return {"error": "Empty URLScan query", "error_code": "request"}
    if query_type == "downloaded_file":
        return query_urlscan_hash(value, api_key, size)
    value = (normalize_domain(value).lower() or value.lower()) if query_type == "domain" else (normalize_ip(value) or value) if query_type == "ip" else value
    term = value.replace("\\", "\\\\").replace('"', '\\"')
    search = {"domain": f'page.domain:"{term}" OR domain:"{term}" OR task.domain:"{term}"', "ip": f'page.ip:"{term}" OR ip:"{term}"',
              "url": f'task.url:"{term}" OR page.url:"{term}" OR task.url.keyword:"{term}" OR page.url.keyword:"{term}"'}.get(query_type)
    if not search:
        return {"error": "URLScan.io does not support this lookup type.", "error_code": "request"}
    return _urlscan_lookup(query_type, value, {"search": _urlscan_search(search, value, query_type, api_key, size)})


def query_urlscan_hash(file_hash: str, api_key: str, size: int = 10) -> Dict[str, Any]:
    """Two searches, kept apart: files that a page downloaded, and HTTP responses with this hash."""
    value = (file_hash or "").strip().lower()
    if get_hash_type(value) != "sha256":
        return {"error": "URLScan.io can only be searched for SHA-256 hashes.", "error_code": "request"}
    parts = {"downloaded_file": _urlscan_search(f'files.sha256:"{value}"', value, "downloaded_file", api_key, size)}
    if parts["downloaded_file"].get("error_code") not in {"missing_key", "auth", "rate_limit"}:
        parts["http_response"] = _urlscan_search(f'hash:"{value}"', value, "http_response", api_key, size)
    return _urlscan_lookup("hash", value, parts)


def query_urlscan_keyword(keyword: str, api_key: str, size: int = 10) -> Dict[str, Any]:
    value = (keyword or "").strip()
    if not value:
        return {"error": "Empty URLScan keyword", "error_code": "request"}
    term = value.replace("\\", "\\\\").replace('"', '\\"')
    return _urlscan_lookup("keyword", value, {"search": _urlscan_search(f'filename:"{term}" OR page.title:"{term}"', value, "keyword", api_key, size)})


def query_urlscan_infra(query: str, api_key: str, size: int = 10) -> Dict[str, Any]:
    value = (query or "").strip()
    if not value:
        return {"error": "Empty URLScan infrastructure query", "error_code": "request"}
    asn, term = re.fullmatch(r"(?:AS)?(\d{1,10})", value, re.IGNORECASE), value.replace("\\", "\\\\").replace('"', '\\"')
    search = f"asn:{asn[1]} OR page.asn:{asn[1]}" if asn else f'server:"{term}" OR page.tlsIssuer:"{term}" OR asnname:"{term}"'
    return _urlscan_lookup("infra", value, {"search": _urlscan_search(search, value, "infra", api_key, size)})


def urlscan_telegram_rows(domain: str, api_key: str, size: int = 50) -> Dict[str, Any]:
    """For the Telegram discovery that an analyst starts: the addresses of public scans as they are, because this module looks for bot references in them. Never cached."""
    term = (domain or "").strip().replace("\\", "\\\\").replace('"', '\\"')
    text = lambda source, *names: {n: source[n] for n in names if isinstance(source.get(n), str)}

    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        if not isinstance(payload.get("results"), list):
            return _unexpected("URLScan.io")
        rows = [(r.get("task") or {}, r.get("page") or {}) for r in payload["results"] if isinstance(r, dict) and isinstance(r.get("task") or {}, dict) and isinstance(r.get("page") or {}, dict)]
        return {"results": [{"task": {**text(task, "url", "domain", "time"), "tags": _urlscan_words(task.get("tags"))}, "page": text(page, "url", "domain", "title", "ip")} for task, page in rows if _urlscan_visibility(task) == "public"]}
    return _urlscan_get("/search/", api_key, {"q": f'page.domain:"{term}" OR domain:"{term}" OR task.domain:"{term}"', "size": max(1, min(_count(size) or 50, 100))}, shape)


def _urlscan_detail(raw: Dict[str, Any], uuid: str) -> Dict[str, Any]:
    """One scan, reduced to listed fields. The answer also holds every request with headers, cookies and page content. None of this is kept."""
    if not isinstance(raw.get("task"), dict) and not isinstance(raw.get("page"), dict):
        return _unexpected("URLScan.io")
    part = lambda source, name, kind: source.get(name) if isinstance(source.get(name), kind) else kind()
    task, page, stats, lists, data, meta = (part(raw, name, dict) for name in ("task", "page", "stats", "lists", "data", "meta"))
    visibility = _urlscan_visibility(task)
    if visibility != "public":
        return {"error": f"This scan is {'not marked as public' if visibility == 'unknown' else visibility}. MANTIS does not load its details. Open it in your URLScan.io account.", "error_code": "restricted"}
    processors = part(meta, "processors", dict)
    found = lambda name: [r for r in part(part(processors, name, dict), "data", list) if isinstance(r, dict)]
    LIMIT = 200
    unique = lambda name, clean=_urlscan_text: list(dict.fromkeys(filter(None, (clean(v) for v in part(lists, name, list)))))
    contacted = {name: unique(name, _safe_url if name == "urls" else _urlscan_text) for name in ("domains", "ips", "urls")}
    links = unique("linkDomains")
    brief = {k: v for k, v in _urlscan_brief({"task": {**task, "uuid": uuid}, "page": page, "stats": stats, "verdicts": raw.get("verdicts"), "screenshot": True}).items() if k not in ("stats", "verdict")}
    technologies = [_present({"name": _urlscan_text(t.get("app"), 100), "categories": _urlscan_words(t.get("categories")), "confidence": _plain_number(t.get("confidenceTotal"))}) for t in found("wappa")]
    certificates = [_present({"subject": _urlscan_text(c.get("subjectName")), "issuer": _urlscan_text(c.get("issuer")), "valid_from": _urlscan_time(c.get("validFrom")), "valid_to": _urlscan_time(c.get("validTo"))}) for c in part(lists, "certificates", list) if isinstance(c, dict)]
    protocols = [_present({"name": _urlscan_text(p.get("protocol"), 40) or "Not stated", "count": _count(p.get("count")), "size": _count(p.get("size"))}) for p in part(stats, "protocolStats", list) if isinstance(p, dict)]
    judged = [v for v in part(raw, "verdicts", dict).values() if isinstance(v, dict)]
    brands = _dt_unique([_present({"name": _urlscan_text(b.get("name"), 100), "countries": _urlscan_words(b.get("country")), "sectors": _urlscan_words(b.get("vertical"))}) for v in judged for b in part(v, "brands", list) if isinstance(b, dict) and _urlscan_text(b.get("name"), 100)])
    number = lambda *names: next((v for v in (_plain_number(stats.get(n)) for n in names) if v is not None), None)
    return {"normalized": _present({
        **brief, "verdicts": _urlscan_verdict(raw.get("verdicts")), "technologies": [t for t in technologies if t.get("name")][:LIMIT], "certificates": [c for c in certificates if c][:LIMIT],
        "contacted": {k: v[:LIMIT] for k, v in contacted.items() if v}, "contacted_totals": {k: len(v) for k, v in contacted.items() if v}, "link_domains": links[:LIMIT], "link_domains_total": len(links) or None,
        "brands_named": brands[:20], "networks": unique("asns")[:50], "umbrella_rank": _count(page.get("umbrellaRank")), "protocols": protocols[:20], "countries": unique("countries")[:50], "servers": unique("servers")[:50], "files": _urlscan_files(found("download") or data.get("files")),
        "counts": _present({"requests": len(part(data, "requests", list)) or None, "secure_requests": number("secureRequests"), "secure_percentage": number("securePercentage"), "ipv6_percentage": number("IPv6Percentage"), "countries": number("uniqCountries"), "links": number("totalLinks"), "blocked_ads": number("adBlocked"), "flagged_requests": number("malicious")}),
    })}


def query_urlscan_result(uuid: str, api_key: str) -> Dict[str, Any]:
    """The details of one existing public scan, when an analyst asks for them."""
    value = (uuid or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", value):
        return {"error": "Invalid URLScan result UUID", "error_code": "request"}
    answer = _urlscan_get(f"/result/{value}/", api_key, {}, lambda payload: _urlscan_detail(payload, value), lambda _: 86400)
    if answer.get("http_status") == 404:
        return {**answer, "error": "URLScan.io does not show this scan to the key. It can be deleted or not public (HTTP 404)."}
    return answer if answer.get("error") else {"source": "URLScan", "kind": "result", "uuid": value, "normalized": answer["normalized"], "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached")), **_present({"rate_limit": answer.get("rate_limit")})}


def _urlscan_account(api_key: str) -> Dict[str, Any]:
    """The limits of GET /quotas for each action and time window. Team and user names in the answer are not read."""
    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        limits = payload.get("limits")
        if not isinstance(limits, dict):
            return _unexpected("URLScan.io")
        rows = [_present({"action": action, "window": window, **{k: _count(values.get(k)) for k in ("limit", "used", "remaining")}, "reset": _urlscan_text(values.get("reset"), 40)})
                for action in ("search", "retrieve", "public", "unlisted", "private") if isinstance(limits.get(action), dict)
                for window in ("minute", "hour", "day") if isinstance((values := limits[action].get(window)), dict)]
        return {"scope": _urlscan_text(payload.get("scope"), 20), "limits": rows}
    answer = _urlscan_get("/quotas", api_key, {}, shape)
    return answer if answer.get("error") else {"scope": answer["scope"], "limits": answer["limits"]}


# Without "www": that host answers with a redirect, which turns a POST into a GET.
HA_API_BASE = "https://hybrid-analysis.com/api/v2"
# Passive-only allowlist (verified against official API v2 docs). Only
# read-only search/report retrieval is reachable from MANTIS. Anything
# involving submission, upload, quick-scan, rescan/reanalysis or detonation
# is explicitly denied — there is no generic HA proxy.
HA_PASSIVE_GET_PREFIXES = ("/search/hash", "/report/", "/overview/")
HA_PASSIVE_POST_PATHS = ("/search/terms",)
HA_ACTIVE_MARKERS = ("submit", "upload", "quick-scan", "quick_scan", "rescan",
                     "reanalys", "detonat", "file-collection", "file_collection", "refresh", "/sample", "pcap", "memory")
HA_SUPPORTED_HASHES = ("md5", "sha1", "sha256", "sha512")
# Historical sandbox intel is stable: searches 6h, report details 12h,
# empty results 1h. Expiry triggers another lookup, never reanalysis.
_HA_CACHE: Dict[str, Any] = {}
_HA_CACHE_TTL = {"hit": 21600, "report": 43200, "miss": 3600}

def _ha_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _HA_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _HA_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _ha_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_HA_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _HA_CACHE.pop(next(iter(_HA_CACHE)), None)
        try:
            _HA_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

_HA_LIMITS: Dict[str, Dict[str, Any]] = {}

def _ha_note_limits(api_key: str, headers: Any) -> None:
    """Keeps the limits that Hybrid Analysis sends with a normal answer. Only whole numbers in the known form are taken."""
    try:
        value = json.loads(next((v for k, v in (headers or {}).items() if str(k).lower() == "api-limits"), ""))
        parts = {name: value.get(name) if isinstance(value.get(name), dict) else {} for name in ("limits", "used")}
    except (AttributeError, TypeError, ValueError):
        return
    windows = [{"window": str(k)[:20], "limit": limit, "used": _ha_number(parts["used"].get(k))} for k, limit in list(parts["limits"].items())[:6] if isinstance(limit, int) and not isinstance(limit, bool)]
    if windows:
        _HA_LIMITS[_account(api_key)] = {"windows": windows, "stated_at": _utc_now()}

def _ha_with_quota(result: Dict[str, Any], api_key: str) -> Dict[str, Any]:
    """Adds the last stated limits. They are not part of the saved answer, because they would be out of date."""
    quota = _HA_LIMITS.get(_account(api_key))
    return {**result, "quota": quota} if quota else result

def _ha_request(method: str, path: str, api_key: str, params: Dict[str, Any] = None,
                form: Dict[str, Any] = None, timeout: int = 20) -> Any:
    """Shared read-only HA request helper. Rejects anything outside the
    passive allowlist, most importantly all submission/scan/rescan paths."""
    lowered = (path or "").lower()
    for marker in HA_ACTIVE_MARKERS:
        if marker in lowered:
            return {"error": "Hybrid Analysis active operation denied (passive-only integration)"}
    method = (method or "GET").upper()
    allowed = ((method == "GET" and lowered.startswith(HA_PASSIVE_GET_PREFIXES))
               or (method == "POST" and lowered in HA_PASSIVE_POST_PATHS))
    # Binary artifact downloads are out of scope (metadata only).
    if "dropped-files" in lowered:
        return {"error": "Hybrid Analysis artifact download not supported (metadata only)"}
    if not allowed:
        return {"error": "Hybrid Analysis endpoint not allowlisted (passive-only integration)"}
    if not api_key:
        return {"error": "No API Key provided"}
    headers = {"api-key": api_key, "User-Agent": "Falcon Sandbox", "Accept": "application/json"}
    try:
        if method == "GET":
            resp = requests.get(f"{HA_API_BASE}{path}", headers=headers, params=params or {}, timeout=timeout, allow_redirects=False)
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            resp = requests.post(f"{HA_API_BASE}{path}", headers=headers, data=form or {}, timeout=timeout, allow_redirects=False)
    except requests.exceptions.Timeout:
        return {"error": "Hybrid Analysis request timeout"}
    except requests.exceptions.RequestException as exc:
        logger.warning("Hybrid Analysis request failed: %s", type(exc).__name__)
        return {"error": "Hybrid Analysis could not be reached (connection failed)"}
    _ha_note_limits(api_key, getattr(resp, "headers", None))
    status = resp.status_code
    try:
        body = resp.json()
    except ValueError:
        body = None
    if status == 200:
        return body if isinstance(body, (dict, list)) else {"error": "Hybrid Analysis returned an unexpected response"}
    if status == 400:
        return {"error": "Hybrid Analysis rejected the request as invalid (HTTP 400)"}
    if status == 401:
        return {"error": "Hybrid Analysis did not accept the API key (HTTP 401)"}
    if status == 403:
        return {"error": "Hybrid Analysis denied access: the API key or its level does not cover this request (HTTP 403)"}
    if status == 404:
        # Only an answer of the API itself is a negative result.
        return {"error": "Not Found"} if isinstance(body, dict) else {"error": "Hybrid Analysis returned an unexpected response (HTTP 404)"}
    if status == 410:
        return {"error": "This report belongs to an archive. Only the reports of its files exist (HTTP 410)", "archive": True}
    if status == 429:
        return {"error": "Hybrid Analysis rate limit exceeded (HTTP 429)"}
    return {"error": f"Hybrid Analysis provider error (HTTP {status})"}

def _account(api_key: str) -> str:
    """Part of the cache key, so that one account never sees the saved answers of another."""
    return hashlib.sha256((api_key or "").strip().encode()).hexdigest()[:16]

def _sandbox_saved(cache: Dict[str, Any], key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = cache.get(key)
        if entry and time.time() - entry[1] > entry[2]:
            entry = cache.pop(key, None) and None
    value = entry[0] if entry else _load_answer(cache, key)
    return {**value, "from_cache": True} if isinstance(value, dict) else None

def _sandbox_keep(cache: Dict[str, Any], key: str, value: Dict[str, Any], ttl: int, private: bool = False) -> Dict[str, Any]:
    value = {**value, "collected_at": _utc_now()}
    with _PROVIDER_CACHE_LOCK:
        if len(cache) >= _PROVIDER_CACHE_MAX_ENTRIES:
            cache.pop(next(iter(cache)), None)
        cache[key] = (value, time.time(), ttl)
    if not private:  # a private report stays in memory and is not written to disk
        _save_answer(key, value, ttl)
    return value

def _ha_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))



def _ha_pick_list(obj: Dict[str, Any], *keys: str) -> List[str]:
    out: List[str] = []
    for key in keys:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            out.append(value.strip())
        elif isinstance(value, list):
            out.extend([str(v).strip() for v in value if isinstance(v, (str, int)) and str(v).strip()])
    return list(dict.fromkeys(out))

def _ha_number(value: Any) -> Optional[int]:
    """A missing score is not a score of 0."""
    try:
        return int(value) if value is not None and not isinstance(value, bool) and str(value).strip() else None
    except (TypeError, ValueError):
        return None

def _ha_text(*values: Any) -> str:
    return next((str(v).strip() for v in values if isinstance(v, (str, int)) and str(v).strip().lower() not in {"", "none", "null", "nan"}), "")

def normalize_ha_report_brief(item: Dict[str, Any]) -> Dict[str, Any]:
    """One analysis of a search result. Runs of the same file stay separate."""
    if not isinstance(item, dict):
        return {}
    report_id = _ha_text(item.get("job_id"), item.get("id"))
    hashes = {name: _ha_text(item.get(name)).lower() for name in ("sha256", "sha1", "md5")}
    if not report_id and not any(hashes.values()):
        return {}
    return {
        "id": report_id, **hashes,
        "environment_id": item.get("environment_id"),
        "environment": _ha_text(item.get("environment_description"), item.get("environment")),
        "verdict": _ha_text(item.get("verdict")).lower(),
        "threat_score": _ha_number(item.get("threat_score")),
        "av_detect": _ha_number(item.get("av_detect")),
        "vx_family": _ha_text(item.get("vx_family"), item.get("vxfamily")),
        "filename": _ha_text(item.get("submit_name"), item.get("submitname"), item.get("filename")),
        "file_type": _ha_text(item.get("type"), item.get("filetype"), item.get("file_type")),
        "file_size": _ha_number(item.get("size")),
        "analysis_time": _ha_text(item.get("analysis_start_time"), item.get("start_time")),
        "state": _ha_text(item.get("state")),
        "error_type": _ha_text(item.get("error_type")),
        "error_origin": _ha_text(item.get("error_origin")),
    }

def _ha_items(raw: Any) -> List[Dict[str, Any]]:
    """The analyses in an answer. GET /search/hash sends {sha256s, reports}, POST /search/terms sends {search_terms, count, result}."""
    if isinstance(raw, list):
        return [item for part in raw if isinstance(part, dict) for item in (_ha_items(part) if isinstance(part.get("result"), list) or isinstance(part.get("reports"), list) else [part])]
    if not isinstance(raw, dict):
        return []
    found = next((raw[k] for k in ("reports", "result", "data", "results", "samples") if isinstance(raw.get(k), list)), None)
    return [x for x in (found if found is not None else [raw]) if isinstance(x, dict)]

def normalize_ha_search(raw: Any, query: str, query_kind: str, overview: Any = None) -> Dict[str, Any]:
    briefs = [b for b in (normalize_ha_report_brief(x) for x in _ha_items(raw)) if b]
    o = overview if isinstance(overview, dict) and not _ha_is_error(overview) else {}
    known = [str(v).lower() for v in (raw.get("sha256s") if isinstance(raw, dict) and isinstance(raw.get("sha256s"), list) else []) if get_hash_type(str(v)) == "sha256"]
    first = briefs[0] if briefs else {}
    same_file = query_kind == "hash"  # a search by address or tag returns different files
    if same_file and len(known) == 1:
        for brief in briefs:
            brief["sha256"] = brief["sha256"] or known[0]
    sample = {name: first.get(name) or "" if same_file else "" for name in ("md5", "sha1", "sha256", "filename", "file_type")}
    sample.update({"file_size": first.get("file_size") if same_file else None, "mime_type": ""})
    if same_file and get_hash_type(query):
        sample[get_hash_type(query)] = query
    if o:
        sample.update({"sha256": _ha_text(o.get("sha256")).lower() or sample["sha256"], "filename": _ha_text(o.get("last_file_name")) or sample["filename"],
                       "file_type": _ha_text(o.get("type")) or sample["file_type"], "file_size": _ha_number(o.get("size")) if o.get("size") is not None else sample["file_size"],
                       "other_names": [str(x) for x in o.get("other_file_name") or [] if x][:30], "architecture": _ha_text(o.get("architecture")), "submitted_at": _ha_text(o.get("submitted_at"))})
    scored = [b for b in briefs if b["threat_score"] is not None]
    best = max(scored, key=lambda b: b["threat_score"]) if scored else {}
    verdicts = list(dict.fromkeys(b["verdict"] for b in briefs if b["verdict"]))
    families = list(dict.fromkeys(f for f in [_ha_text(o.get("vx_family"))] + [b["vx_family"] for b in briefs] if f))
    detections = [n for n in [_ha_number(o.get("multiscan_result"))] + [b["av_detect"] for b in briefs] if n is not None]
    score = _ha_number(o.get("threat_score"))
    anchor = sample["sha256"] or sample["sha1"] or sample["md5"] or query
    scanners = [{"name": _ha_text(x.get("name")), "status": _ha_text(x.get("status")), "positives": _ha_number(x.get("positives")), "total": _ha_number(x.get("total")), "percent": _ha_number(x.get("percent"))}
                for x in (o.get("scanners") if isinstance(o.get("scanners"), list) else []) if isinstance(x, dict) and x.get("name")]
    return {
        "source": "Hybrid Analysis", "query": query, "query_kind": query_kind, "sample": sample,
        "assessment": {"verdict": _ha_text(o.get("verdict")).lower() or best.get("verdict") or (verdicts[0] if len(verdicts) == 1 else ""),
                       "threat_score": score if score is not None else best.get("threat_score"), "av_detect": max(detections, default=None),
                       "vx_family": families[0] if families else "", "verdicts": verdicts, "families": families, "tags": [str(t) for t in o.get("tags") or [] if t][:50] if isinstance(o.get("tags"), list) else []},
        "known_sha256": known, "scanners": scanners[:20], "reports": briefs,
        "relationships": [{"source": anchor, "relation": "has_report", "target": rid, "target_type": "report"} for rid in dict.fromkeys(b["id"] for b in briefs if b["id"])] if same_file else [],
    }

_HA_NONE = {"source": "Hybrid Analysis", "lookup_status": "no_records", "note": "Hybrid Analysis has no matching report.", "reports": []}

def query_hybrid_analysis(indicator: str, api_key: str) -> Dict[str, Any]:
    return _ha_with_quota(_hybrid_analysis(indicator, api_key), api_key)

def _hybrid_analysis(indicator: str, api_key: str) -> Dict[str, Any]:
    """Existing analyses of a file: one search and, when the file is known, one overview."""
    file_hash = (indicator or "").strip().lower()
    if get_hash_type(file_hash) not in HA_SUPPORTED_HASHES:
        return {"lookup_status": "not_applicable", "note": "Hybrid Analysis looks up MD5, SHA-1, SHA-256 and SHA-512 hashes."}
    if not (api_key or "").strip():
        return {"error": "No API Key provided"}
    cache_key = f"hybrid-analysis:v2:{_account(api_key)}:hash:{file_hash}"
    cached = _sandbox_saved(_HA_CACHE, cache_key)
    if cached:
        return cached
    raw = _ha_request("GET", "/search/hash", api_key, params={"hash": file_hash})
    if _ha_is_error(raw):
        return _sandbox_keep(_HA_CACHE, cache_key, _HA_NONE, _HA_CACHE_TTL["miss"]) if raw["error"] == "Not Found" else raw
    known = [str(v) for v in raw.get("sha256s") or [] if get_hash_type(str(v)) == "sha256"] if isinstance(raw, dict) and isinstance(raw.get("sha256s"), list) else []
    listed = isinstance(raw, list) or isinstance(raw.get("reports"), list) or isinstance(raw.get("sha256s"), list)
    if not listed:
        return {"error": "Hybrid Analysis returned an unexpected response"}
    if not known and not [b for b in (normalize_ha_report_brief(x) for x in _ha_items(raw)) if b]:
        return _sandbox_keep(_HA_CACHE, cache_key, _HA_NONE, _HA_CACHE_TTL["miss"])
    overview = _ha_request("GET", f"/overview/{known[0].lower()}", api_key) if len(known) == 1 else {}
    result: Dict[str, Any] = {"source": "Hybrid Analysis", "reports": _ha_items(raw), "normalized": normalize_ha_search(raw, file_hash, "hash", overview)}
    if _ha_is_error(overview):
        result["partial"] = "The file overview could not be loaded: " + overview["error"]
    return _sandbox_keep(_HA_CACHE, cache_key, result, _HA_CACHE_TTL["miss" if result.get("partial") else "hit"])

# Read-only POST /search/terms fields verified in official API v2 docs.
HA_TERMS_FIELDS = ("filename", "filetype", "env_id", "country", "verdict", "av_detect",
                   "vx_family", "tag", "port", "host", "domain", "url", "similar_to")

def query_ha_terms(field: str, value: str, api_key: str, limit: int = 100) -> Dict[str, Any]:
    return _ha_with_quota(_ha_terms(field, value, api_key, limit), api_key)

def _ha_terms(field: str, value: str, api_key: str, limit: int = 100) -> Dict[str, Any]:
    """Correlate an indicator against EXISTING sandbox reports only.
    Never submits, rescans or detonates anything."""
    field = (field or "").strip().lower()
    value = (value or "").strip()
    if field not in HA_TERMS_FIELDS:
        return {"error": f"Unsupported Hybrid Analysis search field: {field or 'empty'}"}
    if not value:
        return {"error": "Empty Hybrid Analysis search value"}
    if not (api_key or "").strip():
        return {"error": "No API Key provided"}
    cache_key = f"hybrid-analysis:v2:{_account(api_key)}:{field}:{value.lower()}"
    cached = _sandbox_saved(_HA_CACHE, cache_key)
    if cached:
        return cached
    raw = _ha_request("POST", "/search/terms", api_key, form={field: value})
    if _ha_is_error(raw):
        return _sandbox_keep(_HA_CACHE, cache_key, _HA_NONE, _HA_CACHE_TTL["miss"]) if raw["error"] == "Not Found" else raw
    parts = [p for p in (raw if isinstance(raw, list) else [raw]) if isinstance(p, dict)]
    if parts and not any(isinstance(p.get("result"), list) or p.get("job_id") for p in parts):
        return {"error": "Hybrid Analysis returned an unexpected response"}
    items = _ha_items(raw)
    if not items:
        return _sandbox_keep(_HA_CACHE, cache_key, _HA_NONE, _HA_CACHE_TTL["miss"])
    total = next((_ha_number(p.get("count")) for p in parts if _ha_number(p.get("count")) is not None), None)
    items = items[:max(1, min(int(limit or 100), 200))]
    result = {"source": "Hybrid Analysis", "total": total, "reports": items, "normalized": normalize_ha_search(items, value, field)}
    return _sandbox_keep(_HA_CACHE, cache_key, result, _HA_CACHE_TTL["hit"])

def query_ha_domain(domain: str, api_key: str) -> Dict[str, Any]:
    return query_ha_terms("domain", normalize_domain(domain), api_key)

def query_ha_ip(ip: str, api_key: str) -> Dict[str, Any]:
    return query_ha_terms("host", normalize_ip(ip), api_key)

def query_ha_url(url: str, api_key: str) -> Dict[str, Any]:
    return query_ha_terms("url", (url or "").strip(), api_key)

_HA_REPORT_ID_RE = None

def _ha_report_id(report_id: str) -> str:
    import re as _re
    global _HA_REPORT_ID_RE
    if _HA_REPORT_ID_RE is None:
        _HA_REPORT_ID_RE = _re.compile(r"^[A-Za-z0-9:_\-]{1,128}$")
    value = (report_id or "").strip()
    if not value or "\n" in value or "\r" in value or "/" in value:
        return ""
    if not _HA_REPORT_ID_RE.match(value):
        return ""
    return value

def _ha_detail_list(obj: Dict[str, Any], *keys: str) -> List[Dict[str, Any]]:
    for key in keys:
        value = obj.get(key)
        if isinstance(value, list):
            return [x for x in value if isinstance(x, dict)]
    return []

def normalize_ha_network(summary: Dict[str, Any]) -> Dict[str, Any]:
    network: Dict[str, Any] = {"domains": [], "ips": [], "urls": [], "ports": [], "protocols": []}
    if not isinstance(summary, dict):
        return network
    candidates: List[Dict[str, Any]] = []
    for key in ("network", "network_info", "traffic", "connections", "hosts"):
        value = summary.get(key)
        if isinstance(value, dict):
            candidates.append(value)
        elif isinstance(value, list):
            candidates.extend([x for x in value if isinstance(x, dict)])
    domains, ips, urls, ports, protocols = [], [], [], [], []
    host_lists = _ha_pick_list(summary, "hosts", "contacted_hosts", "ips", "ip_addresses")
    for key in ("hosts", "contacted_hosts", "ips", "ip_addresses"):
        for container in candidates:
            host_lists.extend(_ha_pick_list(container, key))
    for host in host_lists:
        base = host.split(":")[0].strip("[]")
        if is_ip(base):
            ips.append(base)
            if ":" in host and host.rsplit(":", 1)[1].isdigit():
                ports.append(host.rsplit(":", 1)[1])
        elif "." in host:
            domains.append(host.split(":")[0].split("/")[0])
    for key in ("domains", "contacted_domains", "dns", "dns_requests"):
        for container in candidates:
            domains.extend(_ha_pick_list(container, key))
    domains.extend(_ha_pick_list(summary, "domains", "contacted_domains"))
    for key in ("urls", "contacted_urls", "http_requests", "http", "requests"):
        for container in candidates:
            for item in ([container.get(key)] if isinstance(container.get(key), str) else (container.get(key) or [])):
                if isinstance(item, str) and item.strip():
                    urls.append(item.strip())
                elif isinstance(item, dict):
                    for ukey in ("url", "uri", "request", "host"):
                        if isinstance(item.get(ukey), str) and item[ukey].strip():
                            urls.append(item[ukey].strip())
                            break
    urls.extend(_ha_pick_list(summary, "urls", "contacted_urls"))
    for container in candidates:
        for pkey in ("ports", "dst_ports", "destination_ports"):
            value = container.get(pkey)
            if isinstance(value, list):
                ports.extend([str(v) for v in value if str(v).isdigit()])
        for prkey in ("protocols", "proto"):
            value = container.get(prkey)
            if isinstance(value, list):
                protocols.extend([str(v) for v in value if str(v).strip()])
            elif isinstance(value, str) and value.strip():
                protocols.append(value.strip())
    dedupe = lambda seq: list(dict.fromkeys([s for s in seq if s]))
    return {"domains": dedupe(domains)[:50], "ips": dedupe(ips)[:50], "urls": dedupe(urls)[:50],
            "ports": dedupe(ports)[:20], "protocols": dedupe(protocols)[:20]}

def normalize_ha_behavior(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(summary, dict):
        return out
    for key in ("signatures", "behavior", "behaviors", "indicators", "analysis_indicators"):
        for sig in _ha_detail_list(summary, key):
            out.append({
                "id": str(sig.get("identifier") or sig.get("id") or ""),
                "name": sig.get("name") or sig.get("description") or sig.get("title") or "",
                "description": sig.get("description") or "",
                "category": sig.get("category") or "",
                "classification": sig.get("threat_level_readable") or sig.get("threat_level") or sig.get("classification") or "",
                "relevance": sig.get("relevance") if sig.get("relevance") is not None else "",
            })
    seen, uniq = set(), []
    for sig in out:
        key = (sig["id"], sig["name"])
        if key not in seen and (sig["id"] or sig["name"]):
            seen.add(key)
            uniq.append(sig)
    return uniq[:50]

def normalize_ha_mitre(summary: Dict[str, Any], behavior: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    def add(technique_id: str, name: str, tactic: str) -> None:
        technique_id = (technique_id or "").strip().upper()
        if not technique_id or technique_id in seen:
            return
        seen.add(technique_id)
        out.append({"technique_id": technique_id, "name": name or "", "tactic": tactic or ""})
    if isinstance(summary, dict):
        for key in ("mitre_attcks", "mitre", "attack", "ttps"):
            for entry in _ha_detail_list(summary, key):
                add(str(entry.get("attck_id") or entry.get("technique_id") or entry.get("id") or ""),
                    str(entry.get("attck_name") or entry.get("technique") or entry.get("name") or ""),
                    str(entry.get("tactic") or ""))
                text = " ".join([str(entry.get(k) or "") for k in ("description", "signature", "name")])
                for match in re.finditer(r"T\d{4}(?:\.\d{3})?", text):
                    add(match.group(0), "", "")
    for sig in behavior:
        text = " ".join([str(sig.get("name") or ""), str(sig.get("description") or ""), str(sig.get("id") or "")])
        for match in re.finditer(r"T\d{4}(?:\.\d{3})?", text.upper()):
            add(match.group(0), "", "")
    return out[:50]

def normalize_ha_processes(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(summary, dict):
        return out
    for key in ("processes", "process_list", "extracted_processes"):
        for proc in _ha_detail_list(summary, key):
            try:
                pid = int(proc.get("pid") or proc.get("process_id") or 0) or None
            except (TypeError, ValueError):
                pid = None
            try:
                ppid = int(proc.get("ppid") or proc.get("parent_id") or 0) or None
            except (TypeError, ValueError):
                ppid = None
            out.append({
                "name": proc.get("name") or proc.get("process_name") or proc.get("image") or "",
                "pid": pid,
                "ppid": ppid,
                "command_line": proc.get("command_line") or proc.get("cmd") or "",
                "image": proc.get("image") or proc.get("path") or "",
            })
    seen, uniq = set(), []
    for proc in out:
        key = (proc["name"], proc["pid"], proc["command_line"])
        if key not in seen and (proc["name"] or proc["command_line"]):
            seen.add(key)
            uniq.append(proc)
    return uniq[:50]

def normalize_ha_dropped(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not isinstance(summary, dict):
        return out
    for key in ("extracted_files", "dropped_files", "dropped", "files_extracted", "artifacts"):
        for entry in _ha_detail_list(summary, key):
            hashes = {"md5": entry.get("md5") or "", "sha1": entry.get("sha1") or "", "sha256": entry.get("sha256") or ""}
            out.append({
                "filename": entry.get("name") or entry.get("filename") or entry.get("file") or "",
                "path": entry.get("path") or entry.get("filepath") or "",
                "size": entry.get("size") if isinstance(entry.get("size"), int) else None,
                "file_type": entry.get("type") or entry.get("filetype") or "",
                **hashes,
            })
    seen, uniq = set(), []
    for entry in out:
        key = (entry["sha256"] or entry["sha1"] or entry["md5"] or entry["filename"])
        if key and key not in seen:
            seen.add(key)
            uniq.append(entry)
    return uniq[:50]

def normalize_ha_report_detail(summary: Any, state: Any, report_id: str) -> Dict[str, Any]:
    summary = summary if isinstance(summary, dict) else {}
    behavior = normalize_ha_behavior(summary)
    network = normalize_ha_network(summary)
    mitre = normalize_ha_mitre(summary, behavior)
    processes = normalize_ha_processes(summary)
    dropped = normalize_ha_dropped(summary)
    children: List[Dict[str, Any]] = []
    for source in (state if isinstance(state, dict) else {}, summary):
        for key in ("children", "child_reports", "related_reports", "related"):
            for child in _ha_detail_list(source, key):
                child_id = str(child.get("job_id") or child.get("id") or "")
                if child_id:
                    children.append({"id": child_id,
                                     "verdict": child.get("verdict") or "",
                                     "threat_score": child.get("threat_score") or 0})
    seen, uniq_children = set(), []
    for child in children:
        if child["id"] not in seen:
            seen.add(child["id"])
            uniq_children.append(child)
    anchor = summary.get("sha256") or report_id
    rels: List[Dict[str, Any]] = []
    seen_rel = set()
    def add_rel(source: str, relation: str, target: str, target_type: str) -> None:
        if not source or not target:
            return
        key = (source, relation, target)
        if key not in seen_rel:
            seen_rel.add(key)
            rels.append({"source": source, "relation": relation, "target": target, "target_type": target_type})
    for domain in network["domains"]:
        add_rel(anchor, "contacts", domain, "domain")
    for ip in network["ips"]:
        add_rel(anchor, "contacts", ip, "ip")
    for url in network["urls"]:
        add_rel(anchor, "accesses", url, "url")
    for port in network["ports"]:
        add_rel(anchor, "connects_to", port, "port")
    for entry in dropped:
        child_hash = entry.get("sha256") or entry.get("sha1") or entry.get("md5") or ""
        add_rel(anchor, "drops", child_hash, "hash")
    for ttp in mitre:
        add_rel(anchor, "uses_technique", ttp["technique_id"], "attack_id")
    for child in uniq_children:
        add_rel(report_id, "related_report", child["id"], "report")
    return {
        "source": "Hybrid Analysis",
        "report_id": report_id,
        "sample": {"sha256": summary.get("sha256") or "", "sha1": summary.get("sha1") or "",
                   "md5": summary.get("md5") or "", "filename": summary.get("submit_name") or summary.get("submitname") or ""},
        "assessment": {"verdict": summary.get("verdict") or "", "threat_score": _ha_number(summary.get("threat_score")),
                       "av_detect": _ha_number(summary.get("av_detect")), "vx_family": summary.get("vxfamily") or summary.get("vx_family") or ""},
        "network": network,
        "behavior": behavior,
        "mitre": mitre,
        "processes": processes,
        "dropped_files": dropped,
        "related_reports": uniq_children,
        "relationships": rels,
    }

def query_ha_report(report_id: str, api_key: str) -> Dict[str, Any]:
    return _ha_with_quota(_ha_report(report_id, api_key), api_key)

def _ha_report(report_id: str, api_key: str) -> Dict[str, Any]:
    """Lazy: retrieve ONE existing report summary (+ state for children).
    Read-only; never submits or rescans."""
    validated = _ha_report_id(report_id)
    if not validated:
        return {"error": "Invalid Hybrid Analysis report ID"}
    if not (api_key or "").strip():
        return {"error": "No API Key provided"}
    cache_key = f"hybrid-analysis:v2:{_account(api_key)}:report:{validated}"
    cached = _sandbox_saved(_HA_CACHE, cache_key)
    if cached:
        return cached
    summary = _ha_request("GET", f"/report/{validated}/summary", api_key)
    state: Any = {}
    if _ha_is_error(summary):
        if not summary.get("archive"):
            return {"error": "Hybrid Analysis has no report with this ID"} if summary["error"] == "Not Found" else summary
        state = _ha_request("GET", f"/report/{validated}/state", api_key)
        if _ha_is_error(state):
            return summary
        summary = {}
    elif not isinstance(summary, dict) or not (summary.get("job_id") or summary.get("sha256") or summary.get("state")):
        return {"error": "Hybrid Analysis returned an unexpected response"}
    result: Dict[str, Any] = {"report_id": validated, "summary": summary, "state": state, "normalized": normalize_ha_report_detail(summary, state, validated)}
    finished = str(summary.get("state") or "").upper() in {"SUCCESS", "ERROR", ""}
    return _sandbox_keep(_HA_CACHE, cache_key, result, _HA_CACHE_TTL["report"]) if finished else {**result, "collected_at": _utc_now()}

def query_shodan(ip: str, api_key: str) -> Dict[str, Any]:
    return query_shodan_ip(ip, api_key)

SHODAN_API_BASE = "https://api.shodan.io"
SHODAN_HOST_FIELDS = (
    "ip_str,port,transport,org,isp,asn,hostnames,domains,timestamp,product,version,"
    "cpe,os,tags,cloud.provider,cloud.region,cloud.service,location.country_code,location.country_name,location.city,"
    "ssl.cert.subject.cn,ssl.cert.issuer.cn,ssl.cert.serial,ssl.cert.fingerprint.sha256,ssl.cert.fingerprint.sha1,"
    "ssl.jarm,ssl.cert.names,ssl.version,ssl.alpn,http.title,http.server,http.favicon.hash,http.html_hash,http.components,http.status,"
    "vulns,data,_shodan.module,devicetype,info"
)
SHODAN_FACETS = "country:10,org:10,asn:10,port:10,product:10,os:10,cloud.provider:10,tag:10"
# Every endpoint MANTIS may call. All of them only read what Shodan has already indexed.
SHODAN_READ_PATHS = re.compile(r"/(?:api-info|shodan/host/(?:search(?:/(?:filters|facets|tokens))?|count|[0-9a-f:.]+|[0-9a-f]*%3a[0-9a-f%.]*)|dns/domain/[a-z0-9._-]+|dns/resolve|dns/reverse)", re.IGNORECASE)
_SHODAN_CACHE: Dict[str, Any] = {}
_SHODAN_CACHE_TTL = {"host": 21600, "history": 86400, "search": 1800, "count": 1800, "metadata": 86400, "miss": 3600}

# The analyst a lookup runs for. main.py sets it for every request.
LOOKUP_USER: contextvars.ContextVar = contextvars.ContextVar("lookup_user", default="")

def _for_caller(fn: Any) -> Any:
    """Worker threads do not inherit the context, so the analyst is handed over."""
    return functools.partial(contextvars.copy_context().run, fn)

def _shodan_server_key_shared() -> bool:
    return _server_key_shared("shodan")

def shodan_server_key(names: Any = SERVER_KEY_ENVS["shodan"]) -> str:
    """The key of the server, or nothing when analysts may not use it. Every module that reads this key must ask here."""
    return provider_server_key("shodan", names)

def _shodan_key(_api_key: str = "") -> str:
    """The key of the analyst always comes first. A key that fails is never replaced by the key of the server."""
    return (_api_key or "").strip() or shodan_server_key()

def _shodan_cache_get(key: str) -> Any:
    with _PROVIDER_CACHE_LOCK:
        entry = _SHODAN_CACHE.get(key)
        if not entry:
            return None
        try:
            value, stored_at, ttl = entry
            if time.time() - stored_at > ttl:
                _SHODAN_CACHE.pop(key, None)
                return None
        except Exception:
            return None
        return value

def _shodan_cache_set(key: str, value: Any, ttl: int) -> None:
    with _PROVIDER_CACHE_LOCK:
        if len(_SHODAN_CACHE) >= _PROVIDER_CACHE_MAX_ENTRIES:
            _SHODAN_CACHE.pop(next(iter(_SHODAN_CACHE)), None)
        try:
            _SHODAN_CACHE[key] = (value, time.time(), ttl)
        except Exception:
            pass

def _shodan_sanitize_error(message: Any, api_key: str = "") -> str:
    text = str(message or "")
    if api_key:
        text = text.replace(api_key, "[redacted]").replace(urllib.parse.quote(api_key, safe=""), "[redacted]")
    text = re.sub(r"((?:[?&]|\b)key=)[^&\s'\"]+", r"\1[redacted]", text, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", re.sub(r"<[^>]*>", " ", text)).strip()[:200]

def _shodan_allowed_path(path: str) -> bool:
    return bool(SHODAN_READ_PATHS.fullmatch(path or ""))

def _shodan_error(resp: Any, api_key: str) -> Dict[str, Any]:
    """Shodan does not document its status codes, so the text of the answer decides first."""
    status = resp.status_code
    try:
        body = resp.json()
        said = body.get("error") or body.get("message") if isinstance(body, dict) else ""
    except ValueError:
        said = ""
    said = _shodan_sanitize_error(said, api_key)
    low = said.lower()
    if status == 402 or "credit" in low and re.search(r"insufficient|not enough|no .*credits|out of|exceed|exhaust|upgrade", low):
        code, text = "credits", "Shodan has no query credits left for this API key, quota exceeded"
    elif status == 429 or "rate limit" in low or "too many requests" in low:
        code, text = "rate_limit", "Shodan rate limit exceeded"
    elif re.search(r"membership|upgrade|subscription|paid plan|requires .*plan", low):
        code, text = "plan", "Shodan denied access, because the plan of this API key does not cover this request"
    elif status == 401 or "invalid api key" in low:
        code, text = "auth", "Shodan did not accept the API key"
    elif status == 403:
        code, text = "plan", "Shodan denied access. The API key or its plan does not cover this request"
    elif status >= 500:
        code, text = "provider", "Shodan had a server error"
    else:
        code, text = "request", "Shodan did not accept the request"
    result = {"error": f"{text} (HTTP {status})." + (f" Shodan answered: {said}" if said else ""), "error_code": code, "http_status": status}
    wait = str((getattr(resp, "headers", None) or {}).get("Retry-After") or "").strip()
    if code == "rate_limit" and wait.isdigit():
        result["retry_after"] = min(int(wait), 86400)
    return result

_SHODAN_INTERVAL = 1.0  # https://account.shodan.io/billing: "a rate limit of 1 request per second"
_SHODAN_NEXT: Dict[str, float] = {}

def _shodan_wait(key_name: str, interval: Optional[float] = None) -> None:
    """Keeps the requests of one key apart, also when parts of a lookup run at the same time. FOFA uses it with its own interval."""
    with _PROVIDER_CACHE_LOCK:
        now = time.monotonic()
        for name in [n for n, at in _SHODAN_NEXT.items() if at < now]:
            del _SHODAN_NEXT[name]
        start = max(now, _SHODAN_NEXT.get(key_name, 0))
        _SHODAN_NEXT[key_name] = start + (_SHODAN_INTERVAL if interval is None else interval)
    if start > now:
        time.sleep(start - now)

def _query_shodan(path: str, api_key: str, params: Dict[str, Any] = None,
                  cache_ttl: int = 1800) -> Dict[str, Any]:
    """One request, never repeated. Only answers of Shodan are kept, errors are not."""
    if not _shodan_allowed_path(path):
        return {"error": "Shodan endpoint not allowlisted (passive-only integration)", "error_code": "blocked"}
    api_key = _shodan_key(api_key)
    if not api_key:
        shared = _shodan_server_key_shared() or not any((os.environ.get(n) or "").strip() for n in SERVER_KEY_ENVS["shodan"])
        return {"error": "Shodan was not queried, because no API key is set." + ("" if shared else " The key of the server is not shared with analysts."),
                "error_code": "missing_key", "missing_key": True}
    params = {k: v for k, v in (params or {}).items() if k != "key"}
    # The analyst and the key are part of the name, so a cached answer never reaches another account or outlives a changed key.
    owner = f"{hashlib.sha256(api_key.encode()).hexdigest()}:{hashlib.sha256(LOOKUP_USER.get().encode()).hexdigest()[:16]}"
    cache_key = f"shodan:{owner}:{path}:{urllib.parse.urlencode(sorted(params.items()), doseq=True)}"
    pause_key = f"shodan:{owner}:pause"
    cached = _shodan_cache_get(cache_key) if cache_ttl else None
    if cached is not None:
        return {**cached, "_cached": True} if isinstance(cached, dict) else cached
    until = _shodan_cache_get(pause_key)
    if until and until > time.time():
        return {"error": "Shodan rate limit exceeded. No request was sent, because Shodan asked to wait.", "error_code": "rate_limit", "retry_after": int(until - time.time()) + 1}
    _shodan_wait(owner.split(":")[0])
    try:
        resp = requests.get(f"{SHODAN_API_BASE}{path}", params={**params, "key": api_key}, timeout=25)
        if resp.status_code == 404:
            result = {"error": "Not Found", "error_code": "no_records", "lookup_status": "no_records"}
            cache_ttl = min(cache_ttl, _SHODAN_CACHE_TTL["miss"])
        elif resp.status_code != 200:
            result = _shodan_error(resp, api_key)
            if result.get("retry_after"):
                _shodan_cache_set(pause_key, time.time() + result["retry_after"], result["retry_after"])
            return result
        else:
            result = resp.json()
            if not isinstance(result, (dict, list)) or isinstance(result, dict) and result.get("error"):
                return {"error": "Shodan reported an error. " + _shodan_sanitize_error(result.get("error") if isinstance(result, dict) else "", api_key), "error_code": "provider"}
    except requests.exceptions.Timeout:
        return {"error": "Shodan request timed out. Its records are unknown.", "error_code": "timeout"}
    except requests.exceptions.ConnectionError:
        return {"error": "Shodan could not be reached.", "error_code": "network"}
    except ValueError:
        return {"error": "Shodan sent an unreadable answer.", "error_code": "provider"}
    except Exception as exc:
        logger.warning("Shodan request failed: %s", type(exc).__name__)
        return {"error": "Shodan request failed.", "error_code": "network"}
    if isinstance(result, dict):
        result["_collected_at"] = _utc_now()
    if cache_ttl:
        _shodan_cache_set(cache_key, result, cache_ttl)
    return dict(result) if isinstance(result, dict) else result

def _shodan_origin(raw: Any) -> Dict[str, Any]:
    """When the answer was collected, and whether it came from the memory of this server."""
    return {"collected_at": raw.pop("_collected_at", ""), "cached": bool(raw.pop("_cached", False))} if isinstance(raw, dict) else {}

def check_shodan_access(api_key: str) -> Dict[str, Any]:
    """Plan and credits of the key. One request that costs no credits and shows no key."""
    answer = _query_shodan("/api-info", api_key, cache_ttl=0)
    key = _shodan_key(api_key)
    if answer.get("error"):
        return {**saved_shodan_access(api_key), **{k: answer[k] for k in ("error", "error_code", "missing_key", "retry_after") if k in answer}}
    limits = answer.get("usage_limits") if isinstance(answer.get("usage_limits"), dict) else {}
    number = lambda v: v if isinstance(v, int) and not isinstance(v, bool) else None
    state = {"plan": _shodan_text(answer.get("plan"))[:80], "checked_at": _utc_now(),
             **{name: number(answer.get(name)) for name in ("query_credits", "scan_credits")},
             "limits": {name: number(limits.get(name)) for name in ("query_credits", "scan_credits")}}
    try:
        persistent_snapshot.save("shodan_access", hashlib.sha256(key.encode()).hexdigest(), state, daily=False)
    except OSError:
        pass
    return state

def saved_shodan_access(api_key: str) -> Dict[str, Any]:
    """The last successful check of this key. Sends no request."""
    key = _shodan_key(api_key)
    return (persistent_snapshot.load("shodan_access", hashlib.sha256(key.encode()).hexdigest()) or {}).get("data") or {} if key else {}

def _shodan_text(value: Any) -> str:
    return str(value).strip() if isinstance(value, (str, int, float)) and str(value).strip() else ""

def _shodan_list(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v).strip() for v in value if isinstance(v, (str, int, float)) and str(v).strip()]
    text = _shodan_text(value)
    return [text] if text else []

def _shodan_nested(data: Dict[str, Any], path: str) -> Any:
    current: Any = data
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        current = current.get(part)
    return current

def normalize_shodan_http(entry: Dict[str, Any]) -> Dict[str, Any]:
    http = entry.get("http") if isinstance(entry.get("http"), dict) else {}
    favicon = http.get("favicon") if isinstance(http.get("favicon"), dict) else {}
    return {
        "title": _shodan_text(http.get("title") or entry.get("http.title")),
        "server": _shodan_text(http.get("server") or entry.get("http.server")),
        "host": _shodan_text(http.get("host") or entry.get("http.host")),
        "status": _shodan_text(http.get("status") or http.get("status_code") or entry.get("http.status")),
        "html_hash": _shodan_text(http.get("html_hash") or entry.get("http.html_hash")),
        "favicon_hash": _shodan_text(favicon.get("hash") or entry.get("http.favicon.hash")),
        "redirects": http.get("redirects") if isinstance(http.get("redirects"), list) else [],
        "components": list((http.get("components") or {}).keys())[:25] if isinstance(http.get("components"), dict) else [],
        "header_hash": _shodan_text(http.get("headers_hash")),
        "robots_hash": _shodan_text(http.get("robots_hash")),
        "securitytxt_hash": _shodan_text(http.get("securitytxt_hash")),
    }

def normalize_shodan_ssl(entry: Dict[str, Any]) -> Dict[str, Any]:
    ssl = entry.get("ssl") if isinstance(entry.get("ssl"), dict) else {}
    cert = ssl.get("cert") if isinstance(ssl.get("cert"), dict) else {}
    subject = cert.get("subject") if isinstance(cert.get("subject"), dict) else {}
    issuer = cert.get("issuer") if isinstance(cert.get("issuer"), dict) else {}
    pubkey = cert.get("pubkey") if isinstance(cert.get("pubkey"), dict) else {}
    fp = cert.get("fingerprint") if isinstance(cert.get("fingerprint"), dict) else {}
    fp_sha256 = _shodan_text(fp.get("sha256") or cert.get("fingerprint") or entry.get("ssl.cert.fingerprint.sha256") or entry.get("ssl.cert.fingerprint"))
    fp_sha1 = _shodan_text(fp.get("sha1") or entry.get("ssl.cert.fingerprint.sha1"))
    # JARM and JA3S are different fingerprints: a missing JARM stays missing.
    jarm = _shodan_text(ssl.get("jarm") or entry.get("ssl.jarm") or entry.get("jarm"))
    cipher = ssl.get("cipher") if isinstance(ssl.get("cipher"), dict) else {}
    alpn = _shodan_list(ssl.get("alpn") or entry.get("ssl.alpn"))
    return {
        "subject": {k: _shodan_text(v) for k, v in subject.items() if _shodan_text(v)} if subject else {"cn": _shodan_text(entry.get("ssl.cert.subject.cn"))},
        "issuer": {k: _shodan_text(v) for k, v in issuer.items() if _shodan_text(v)} if issuer else {"cn": _shodan_text(entry.get("ssl.cert.issuer.cn"))},
        "serial": _shodan_text(cert.get("serial") or entry.get("ssl.cert.serial")),
        "fingerprint_sha256": fp_sha256,
        "fingerprint_sha1": fp_sha1,
        "jarm": jarm,
        "ja3s_fingerprint": _shodan_text(ssl.get("ja3s") or entry.get("ssl.ja3s")),
        "versions": _shodan_list(ssl.get("versions"))[:12],
        "cipher_bits": cipher.get("bits"),
        "signature_algorithm": _shodan_text(cert.get("sig_alg")),
        "alpn": alpn,
        "issued": _shodan_text(cert.get("issued")),
        "expires": _shodan_text(cert.get("expires")),
        "expired": cert.get("expired") if isinstance(cert.get("expired"), bool) else None,
        "version": _shodan_text(cert.get("version")),
        "cipher": _shodan_text(ssl.get("cipher", {}).get("name") if isinstance(ssl.get("cipher"), dict) else ssl.get("cipher")),
        "protocol": _shodan_text(ssl.get("tls_version") or ssl.get("version") or entry.get("ssl.version")),
        "names": _shodan_list(cert.get("names") or entry.get("ssl.cert.names"))[:50],
        "pubkey_type": _shodan_text(pubkey.get("type")),
        "pubkey_bits": pubkey.get("bits"),
    }

def normalize_shodan_vulns(value: Any) -> List[Dict[str, Any]]:
    """Banners hold an object with details, the host record a list of names. Missing details stay missing."""
    if isinstance(value, list):
        value = {name: None for name in value if isinstance(name, str)}
    if not isinstance(value, dict):
        return []
    out = []
    for cve, detail in value.items():
        detail = detail if isinstance(detail, dict) else {}
        out.append({
            "cve": str(cve).upper(),
            "cvss": detail.get("cvss"),
            "summary": _shodan_text(detail.get("summary")),
            "verified": detail.get("verified") if isinstance(detail.get("verified"), bool) else None,
            **{name: detail[name] for name in ("cvss_version", "epss", "ranking_epss", "kev") if isinstance(detail.get(name), (int, float))},
            **({"references": _shodan_list(detail["references"])[:20]} if detail.get("references") else {}),
        })
    return out[:500]

def normalize_shodan_service(entry: Any) -> Dict[str, Any]:
    if not isinstance(entry, dict):
        return {}
    shodan_meta = entry.get("_shodan") if isinstance(entry.get("_shodan"), dict) else {}
    http = normalize_shodan_http(entry)
    ssl = normalize_shodan_ssl(entry)
    cloud_raw = entry.get("cloud") if isinstance(entry.get("cloud"), dict) else {}
    cloud = {
        "provider": _shodan_text(cloud_raw.get("provider") or entry.get("cloud.provider")),
        "region": _shodan_text(cloud_raw.get("region") or entry.get("cloud.region")),
        "service": _shodan_text(cloud_raw.get("service") or entry.get("cloud.service")),
    }
    cloud = {k: v for k, v in cloud.items() if v}
    tags = _shodan_list(entry.get("tags"))
    service = {
        "ip": _shodan_text(entry.get("ip_str")),
        "port": entry.get("port"),
        "transport": _shodan_text(entry.get("transport")) or "tcp",
        "timestamp": _shodan_text(entry.get("timestamp")),
        "product": _shodan_text(entry.get("product")),
        "version": _shodan_text(entry.get("version")),
        "info": _shodan_text(entry.get("info")),
        "devicetype": _shodan_text(entry.get("devicetype") or entry.get("device")),
        "tags": tags[:20],
        "cloud": cloud,
        "cpe": _shodan_list(entry.get("cpe")),
        "module": _shodan_text(shodan_meta.get("module") or entry.get("_shodan.module")),
        "banner": _shodan_text(entry.get("data"))[:4000],
        "hostnames": _shodan_list(entry.get("hostnames"))[:50],
        "domains": _shodan_list(entry.get("domains"))[:50],
        "asn": _shodan_text(entry.get("asn")),
        "isp": _shodan_text(entry.get("isp")),
        "organization": _shodan_text(entry.get("org")),
        "os": _shodan_text(entry.get("os")),
        "location": entry.get("location") if isinstance(entry.get("location"), dict) else {},
        "http": {k: v for k, v in http.items() if v not in ("", [], {}, None)},
        "ssl": {k: v for k, v in ssl.items() if v not in ("", [], {}, None)},
        "vulnerabilities": normalize_shodan_vulns(entry.get("vulns")),
    }
    ssh = entry.get("ssh") if isinstance(entry.get("ssh"), dict) else {}
    ssh = {name: _shodan_text(ssh.get(name)) for name in ("type", "fingerprint", "hassh") if _shodan_text(ssh.get(name))}
    if ssh:
        service["ssh_service"] = ssh
    return service

def normalize_shodan_host(raw: Any, query_ip: str = "", history: bool = False) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("error"):
        return {"source": "Shodan", "kind": "host", "ip": query_ip, "services": [], "relationships": []}
    services = [normalize_shodan_service(x) for x in (raw.get("data") or [])]
    services = [s for s in services if s.get("port") is not None or s.get("banner")]
    seen_services, unique_services = set(), []
    for svc in services:
        key = (svc.get("ip") or raw.get("ip_str") or query_ip, svc.get("port"), svc.get("transport"), svc.get("timestamp"))
        if key not in seen_services:
            seen_services.add(key)
            unique_services.append(svc)
    ports = raw.get("ports") if isinstance(raw.get("ports"), list) else sorted({s.get("port") for s in unique_services if s.get("port") is not None})
    ip_value = _shodan_text(raw.get("ip_str") or query_ip)
    hostnames = _shodan_list(raw.get("hostnames"))[:100]
    domains = _shodan_list(raw.get("domains"))[:100]
    # One entry for each CVE, with the ports it was reported for. A named CVE never replaces one with details.
    merged: Dict[str, Dict[str, Any]] = {v["cve"]: v for v in normalize_shodan_vulns(raw.get("vulns"))}
    for svc in unique_services:
        for vuln in svc.get("vulnerabilities", []):
            known = merged.get(vuln["cve"]) or {}
            best = {**known, **{k: v for k, v in vuln.items() if v not in (None, "", [])}}
            best["verified"] = True if True in (known.get("verified"), vuln["verified"]) else vuln["verified"] if vuln["verified"] is not None else known.get("verified")
            best["ports"] = sorted({*(known.get("ports") or []), *([svc["port"]] if isinstance(svc.get("port"), int) else [])})
            merged[vuln["cve"]] = {"cvss": None, "summary": "", **best}
    vulns = list(merged.values())
    relationships = []
    seen = set()

    def add_rel(source: str, relation: str, target: str, target_type: str) -> None:
        if not source or not target:
            return
        key = (source, relation, target)
        if key not in seen:
            seen.add(key)
            relationships.append({"source": source, "relation": relation, "target": target, "target_type": target_type})

    asn = _shodan_text(raw.get("asn"))
    if asn and not asn.upper().startswith("AS"):
        asn = f"AS{asn}"
    add_rel(ip_value, "belongs_to", asn, "asn")
    add_rel(ip_value, "operated_by", _shodan_text(raw.get("org")), "organization")
    add_rel(ip_value, "provided_by", _shodan_text(raw.get("isp")), "isp")
    for hostname in hostnames:
        add_rel(ip_value, "reverse_resolves_to", hostname, "hostname")
    for domain in domains:
        for hostname in hostnames or [ip_value]:
            add_rel(hostname, "associated_with", domain, "domain")
    for svc in unique_services:
        service_id = f"{ip_value}:{svc.get('port')}/{svc.get('transport')}"
        add_rel(ip_value, "exposes", service_id, "service")
        add_rel(service_id, "runs", " ".join([svc.get("product", ""), svc.get("version", "")]).strip(), "product")
        for cpe in svc.get("cpe") or []:
            add_rel(service_id, "identified_as", cpe, "cpe")
        add_rel(service_id, "observed_at", svc.get("timestamp"), "timestamp")
        ssl = svc.get("ssl") or {}
        http = svc.get("http") or {}
        subject_cn = (ssl.get("subject") or {}).get("CN") or (ssl.get("subject") or {}).get("cn")
        issuer_cn = (ssl.get("issuer") or {}).get("CN") or (ssl.get("issuer") or {}).get("cn")
        add_rel(service_id, "presents_certificate_subject", subject_cn, "certificate_subject")
        add_rel(service_id, "presents_certificate_issuer", issuer_cn, "certificate_issuer")
        add_rel(service_id, "presents_certificate_serial", ssl.get("serial"), "certificate_serial")
        for name in ssl.get("names") or []:
            add_rel(service_id, "certificate_references", name, "domain")
        for vuln in svc.get("vulnerabilities", []):
            add_rel(service_id, "associated_with", vuln.get("cve"), "cve")
        if ssl.get("jarm"):
            add_rel(service_id, "exhibits_jarm_fingerprint", ssl.get("jarm"), "jarm")
        if svc.get("cloud", {}).get("provider"):
            add_rel(ip_value, "hosted_on_cloud", svc["cloud"]["provider"], "cloud_provider")
        for tag in svc.get("tags") or []:
            add_rel(ip_value, "tagged_as", tag, "tag")
        if http.get("favicon_hash"):
            add_rel(service_id, "serves_favicon_hash", http.get("favicon_hash"), "favicon_hash")
    return {
        "source": "Shodan",
        "kind": "host_history" if history else "host",
        "ip": ip_value,
        "last_update": _shodan_text(raw.get("last_update")),
        "hostnames": hostnames,
        "domains": domains,
        "ports": ports,
        "asn": asn,
        "isp": _shodan_text(raw.get("isp")),
        "organization": _shodan_text(raw.get("org")),
        "os": _shodan_text(raw.get("os")),
        "tags": _shodan_list(raw.get("tags"))[:50],
        "location": {
            "country": _shodan_text(raw.get("country_name") or _shodan_nested(raw, "location.country_name")),
            "country_code": _shodan_text(raw.get("country_code") or _shodan_nested(raw, "location.country_code")),
            "city": _shodan_text(raw.get("city") or _shodan_nested(raw, "location.city")),
            "region": _shodan_text(raw.get("region_code") or _shodan_nested(raw, "location.region_code")),
            "latitude": raw.get("latitude") if raw.get("latitude") is not None else _shodan_nested(raw, "location.latitude"),
            "longitude": raw.get("longitude") if raw.get("longitude") is not None else _shodan_nested(raw, "location.longitude"),
        },
        "services": unique_services,
        "vulnerabilities": vulns[:500],
        "vulnerabilities_total": len(vulns),
        # False means that the answer has no such field, which says nothing about the host.
        "vulnerabilities_reported": "vulns" in raw or any(isinstance(x, dict) and "vulns" in x for x in raw.get("data") or []),
        "truncated_fields": _shodan_list(_shodan_nested(raw, "metadata.truncated"))[:50],
        "semantics": {
            "label": "Internet Infrastructure Intelligence",
            "found_does_not_mean_malicious": True,
            "historical_observation_not_current_state": True,
            "cve_association_not_confirmed_exploitability": True,
        },
        "relationships": relationships,
    }

def normalize_shodan_search(raw: Any, query: str, page: int = 1) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("error"):
        return {"source": "Shodan", "kind": "search", "query": query, "page": page, "matches": [], "facets": {}, "total": 0, "relationships": []}
    matches = [normalize_shodan_service(x) for x in (raw.get("matches") or [])]
    matches = [m for m in matches if m.get("ip") or m.get("port")]
    seen, unique = set(), []
    for match in matches:
        key = (match.get("ip"), match.get("port"), match.get("transport"), match.get("timestamp"))
        if key not in seen:
            seen.add(key)
            unique.append(match)
    total = raw.get("total") if isinstance(raw.get("total"), int) else len(unique)
    relationships = []
    for match in unique[:100]:
        ip = match.get("ip") or ""
        service_id = f"{ip}:{match.get('port')}/{match.get('transport')}"
        if ip and match.get("port") is not None:
            relationships.append({"source": ip, "relation": "exposes", "target": service_id, "target_type": "service"})
    return {
        "source": "Shodan",
        "kind": "search",
        "query": query,
        "page": page,
        "total": total,
        "matches": unique,
        "facets": raw.get("facets") if isinstance(raw.get("facets"), dict) else {},
        "pagination": {"page": page, "per_page": 100, "has_more": bool(total > page * 100)},
        "credit_note": "Search can consume Shodan query credits when filters are used or page > 1.",
        "relationships": relationships,
    }

def normalize_shodan_count(raw: Any, query: str) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("error"):
        return {"source": "Shodan", "kind": "count", "query": query, "total": 0, "facets": {}}
    return {"source": "Shodan", "kind": "count", "query": query,
            "total": raw.get("total", 0), "facets": raw.get("facets") if isinstance(raw.get("facets"), dict) else {}}

SHODAN_SAFE_FILTERS = {
    "ip": "ip", "net": "net", "cidr": "net", "asn": "asn", "hostname": "hostname", "domain": "hostname",
    "port": "port", "product": "product", "version": "version", "cpe": "cpe",
    "org": "org", "isp": "isp", "country": "country", "city": "city", "state": "state", "os": "os",
    "tag": "tag", "tags": "tag", "device": "device", "devicetype": "device",
    "vuln": "vuln", "cve": "vuln", "has_vuln": "has_vuln", "has_ssl": "has_ssl", "has_ipv6": "has_ipv6",
    "has_screenshot": "has_screenshot",
    "http_title": "http.title", "title": "http.title", "http.title": "http.title",
    "favicon_hash": "http.favicon.hash", "favicon": "http.favicon.hash", "http.favicon.hash": "http.favicon.hash", "hash": "http.favicon.hash",
    "http_server": "http.server", "server": "http.server", "http.server": "http.server",
    "http_html": "http.html", "html": "http.html", "http.html": "http.html",
    "http.status": "http.status", "http.component": "http.component",
    "ssl_subject": "ssl.cert.subject.cn", "ssl_issuer": "ssl.cert.issuer.cn", "ssl_serial": "ssl.cert.serial",
    "ssl.cert.subject.cn": "ssl.cert.subject.cn", "ssl.cert.issuer.cn": "ssl.cert.issuer.cn", "ssl.cert.serial": "ssl.cert.serial",
    "ssl.cert.fingerprint": "ssl.cert.fingerprint", "ssl.cert.names": "ssl.cert.names",
    "ssl.version": "ssl.version", "ssl.alpn": "ssl.alpn", "ssl.cipher.name": "ssl.cipher.name",
    "ssl.jarm": "ssl.jarm", "jarm": "ssl.jarm",
    "cloud.provider": "cloud.provider", "cloud": "cloud.provider", "cloud.region": "cloud.region", "cloud.service": "cloud.service",
    "shodan_query": "",
}
SHODAN_ALLOWED_RAW_FILTERS = {
    "ip", "net", "asn", "hostname", "domain", "port", "product", "version", "cpe", "org", "isp",
    "country", "city", "state", "postal", "geo", "os", "tag", "tags", "devicetype", "device",
    "vuln", "cve", "has_vuln", "has_ssl", "has_screenshot", "has_ipv6",
    "ssl", "ssl.alpn", "ssl.version", "ssl.cipher.name", "ssl.cipher.bits",
    "ssl.cert.subject.cn", "ssl.cert.issuer.cn", "ssl.cert.serial", "ssl.cert.fingerprint", "ssl.cert.names",
    "ssl.jarm", "jarm",
    "http.title", "title", "http.html", "html", "http.html_hash", "http.status", "http.server", "server",
    "http.component", "http.component_category", "http.favicon.hash", "favicon_hash", "hash",
    "cloud.provider", "cloud.region", "cloud.service", "cloud",
    "snmp.name", "ssh.cipher", "ssh.mac", "ssh.type", "before", "after",
}

def _shodan_escape_value(value: str) -> str:
    cleaned = re.sub(r"[\r\n\t]", " ", str(value or "")).strip()
    cleaned = cleaned[:200]
    if not cleaned:
        return ""
    if re.search(r"\s|[:\"]", cleaned):
        return '"' + cleaned.replace("\\", "\\\\").replace('"', '\\"') + '"'
    return cleaned

def _shodan_raw_query_allowed(query: str) -> bool:
    value = (query or "").strip()
    if not value or len(value) > 500 or "\n" in value or "\r" in value:
        return False
    scan_value = re.sub(r'"(?:\\.|[^"\\])*"', '""', value)
    for match in re.finditer(r"([A-Za-z0-9_.-]+):", scan_value):
        filter_name = match.group(1).lower()
        if filter_name not in SHODAN_ALLOWED_RAW_FILTERS:
            return False
    return True

def build_shodan_query(value: str, query_type: str = "auto") -> str:
    raw = (value or "").strip()
    qtype = (query_type or "auto").strip().lower()
    if not raw or "\n" in raw or "\r" in raw:
        return ""
    if qtype in {"auto", "keyword", "infra"}:
        if _shodan_raw_query_allowed(raw) and re.search(r"[A-Za-z0-9_.-]+:", raw):
            return raw[:500]
        try:
            network = ipaddress.ip_network(raw, strict=False)
            if "/" in raw:
                return f"net:{network}"
        except ValueError:
            pass
        ip_candidate = normalize_ip(raw)
        if is_ip(ip_candidate):
            return f"ip:{ip_candidate}"
        if re.match(r"^AS\d{1,10}$", raw, re.IGNORECASE):
            return f"asn:{raw.upper()}"
        if re.match(r"^\d{1,5}$", raw):
            port = int(raw)
            if 0 < port <= 65535:
                return f"port:{port}"
        if ":" not in raw:
            domain = normalize_domain(raw)
            if is_domain(domain):
                return f"hostname:{domain}"
        if len(raw) == 2 and raw.isalpha():
            return f"country:{raw.upper()}"
        return _shodan_escape_value(raw)
    if qtype == "ip":
        ip_candidate = normalize_ip(raw)
        return f"ip:{ip_candidate}" if is_ip(ip_candidate) else ""
    if qtype in {"net", "cidr"}:
        try:
            return f"net:{ipaddress.ip_network(raw, strict=False)}"
        except ValueError:
            return ""
    if qtype == "asn":
        return f"asn:{raw.upper() if raw.upper().startswith('AS') else 'AS' + raw}" if re.match(r"^(?:AS)?\d{1,10}$", raw, re.IGNORECASE) else ""
    if qtype == "port":
        return f"port:{int(raw)}" if raw.isdigit() and 0 < int(raw) <= 65535 else ""
    if qtype == "http_server":
        return _shodan_escape_value(f"Server: {raw}")
    field = SHODAN_SAFE_FILTERS.get(qtype)
    if field is None:
        return ""
    if field == "":
        return raw[:500] if _shodan_raw_query_allowed(raw) else ""
    return f"{field}:{_shodan_escape_value(raw)}" if _shodan_escape_value(raw) else ""

def query_shodan_search(query: str, api_key: str, limit_fields: bool = True, page: int = 1,
                        query_type: str = "shodan_query") -> Dict[str, Any]:
    shodan_query = build_shodan_query(query, query_type)
    if not shodan_query:
        return {"error": "Invalid Shodan search query"}
    try:
        page = max(1, min(int(page or 1), 100))
    except (TypeError, ValueError):
        page = 1
    params = {"query": shodan_query, "facets": SHODAN_FACETS, "minify": "false", "page": page}
    if limit_fields:
        params["fields"] = SHODAN_HOST_FIELDS
    raw = _query_shodan("/shodan/host/search", api_key, params, _SHODAN_CACHE_TTL["search"])
    if isinstance(raw, dict) and raw.get("error"):
        return raw
    origin = _shodan_origin(raw)
    return {"raw": raw, "normalized": normalize_shodan_search(raw, shodan_query, page), **origin}

def query_shodan_count(query: str, api_key: str, query_type: str = "shodan_query") -> Dict[str, Any]:
    shodan_query = build_shodan_query(query, query_type)
    if not shodan_query:
        return {"error": "Invalid Shodan count query"}
    raw = _query_shodan("/shodan/host/count", api_key, {"query": shodan_query, "facets": SHODAN_FACETS},
                        _SHODAN_CACHE_TTL["count"])
    if isinstance(raw, dict) and raw.get("error"):
        return raw
    return {"raw": raw, "normalized": normalize_shodan_count(raw, shodan_query)}

def normalize_shodan_dns_domain(raw: Any, domain: str) -> Dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("error"):
        return {}
    subdomains = _shodan_list(raw.get("subdomains"))
    raw_data = raw.get("data") if isinstance(raw.get("data"), list) else []
    records = []
    resolved_ips = set()
    for item in raw_data:
        if not isinstance(item, dict):
            continue
        sub = _shodan_text(item.get("subdomain"))
        full_sub = f"{sub}.{domain}" if sub else domain
        rtype = _shodan_text(item.get("type"))
        val = _shodan_text(item.get("value"))
        last_seen = _shodan_text(item.get("last_seen"))
        if rtype in ("A", "AAAA") and is_ip(val):
            resolved_ips.add(val)
        records.append({
            "subdomain": sub,
            "full_name": full_sub,
            "type": rtype,
            "value": val,
            "last_seen": last_seen,
        })
    tags = _shodan_list(raw.get("tags"))
    more = bool(raw.get("more"))
    return {
        "domain": domain,
        "subdomains": subdomains[:200],
        "total_subdomains": len(subdomains),
        "records": records[:200],
        "resolved_ips": sorted(resolved_ips),
        "tags": tags,
        "more": more,
    }

def query_shodan_domain(domain: str, api_key: str) -> Dict[str, Any]:
    """Two requests, about two query credits: the DNS records and the hosts with this name.

    The search already reports its total, and the DNS records already hold the addresses, so nothing else is asked.
    """
    domain = normalize_domain(domain)
    if not is_domain(domain):
        return {"error": "Invalid Shodan domain query"}
    domain_path = urllib.parse.quote(domain, safe="")
    results = _collect_callables({
        "dns_domain": _for_caller(lambda: _query_shodan(f"/dns/domain/{domain_path}", api_key, cache_ttl=_SHODAN_CACHE_TTL["metadata"])),
        "host_search": _for_caller(lambda: query_shodan_search(domain, api_key, query_type="domain")),
    }, max_workers=2)
    dns, search = (results.get(name) if isinstance(results.get(name), dict) else {"error": "Shodan request failed."} for name in ("dns_domain", "host_search"))
    failed = [part for part in (dns, search) if part.get("error") and part.get("lookup_status") != "no_records"]
    if dns.get("error") and search.get("error"):
        return failed[0] if failed else dns
    origin = _shodan_origin(dns)
    dns_norm = {} if dns.get("error") else normalize_shodan_dns_domain(dns, domain)
    search_norm = search.get("normalized") or {}
    return {
        "source": "Shodan", "kind": "domain", **origin,
        "partial_errors": [{"part": name, "error": part["error"]} for name, part in (("DNS records", dns), ("Host search", search)) if part in failed],
        "normalized": {
            "source": "Shodan", "kind": "domain", "domain": domain, "dns_domain": dns_norm, "search": search_norm,
            "total": search_norm.get("total", 0), "matches": search_norm.get("matches", []), "facets": search_norm.get("facets", {}),
        },
    }

def _shodan_host(ip: str, api_key: str, history: bool) -> Dict[str, Any]:
    ip = normalize_ip(ip)
    if not is_ip(ip):
        return {"error": "Invalid Shodan IP query"}
    raw = _query_shodan(f"/shodan/host/{urllib.parse.quote(ip, safe='')}", api_key, {"history": "true"} if history else {},
                        _SHODAN_CACHE_TTL["history" if history else "host"])
    if raw.get("error"):
        return raw
    origin = _shodan_origin(raw)
    # The normalized record holds every field MANTIS uses. A second, raw copy would double each saved lookup.
    return {"source": "Shodan", "kind": "host_history" if history else "host", "normalized": normalize_shodan_host(raw, ip, history=history), **origin}

def query_shodan_ip(ip: str, api_key: str) -> Dict[str, Any]:
    """One request. The host record already holds the host names and every indexed service."""
    return _shodan_host(ip, api_key, False)

def query_shodan_host_history(ip: str, api_key: str) -> Dict[str, Any]:
    return _shodan_host(ip, api_key, True)

def query_shodan_keyword(keyword: str, api_key: str) -> Dict[str, Any]:
    """One request. The search reports its total and facets itself."""
    query = build_shodan_query(keyword, "infra")
    if not query:
        return {"error": "Invalid Shodan infrastructure query"}
    search = query_shodan_search(query, api_key, query_type="shodan_query")
    return search if search.get("error") else {"host_search": search, **{k: search[k] for k in ("collected_at", "cached") if k in search}}


CENSYS_API_BASE = "https://api.platform.censys.io"
CENSYS_SEARCH_FIELDS = [
    "host.ip", "host.location.country", "host.location.country_code", "host.location.city",
    "host.autonomous_system.asn", "host.autonomous_system.name", "host.autonomous_system.description",
    "host.autonomous_system.bgp_prefix", "host.services.port", "host.services.protocol",
    "host.services.transport_protocol", "host.services.scan_time", "host.services.banner_hash_sha256",
    "host.services.software.product", "host.services.software.version", "host.services.software.vendor",
    "host.services.software.cpe", "web.hostname", "web.port", "web.scan_time",
    "web.endpoints.path", "web.endpoints.banner_hash_sha256", "web.endpoints.http.body_hash_sha256",
    "cert.fingerprint_sha256", "cert.names", "cert.parsed.subject_dn", "cert.parsed.issuer_dn",
]
CENSYS_AGGREGATE_FIELDS = {
    "ports": "host.services.port",
    "protocols": "host.services.protocol",
    "countries": "host.location.country",
    "asns": "host.autonomous_system.asn",
}
CENSYS_ACCEPT = {
    "host": "application/vnd.censys.api.v3.host.v1+json",
    "host_timeline": "application/vnd.censys.api.v3.host_timeline_event.v1+json",
    "webproperty": "application/vnd.censys.api.v3.webproperty.v1+json",
    "certificate": "application/vnd.censys.api.v3.certificate.v1+json",
}
CENSYS_ALLOWED_METHOD_PATHS = (
    ("GET", re.compile(r"^/v3/global/asset/host/[^/]+$")),
    ("GET", re.compile(r"^/v3/global/asset/host/[^/]+/timeline$")),
    ("GET", re.compile(r"^/v3/global/asset/webproperty/[^/]+$")),
    ("GET", re.compile(r"^/v3/global/asset/certificate/[A-Fa-f0-9]{64}$")),
    ("POST", re.compile(r"^/v3/global/search/query$")),
    ("POST", re.compile(r"^/v3/global/search/aggregate$")),
)
CENSYS_DENY_MARKERS = (
    "/scans", "/rescan", "/collections", "/accounts", "/tags", "/seeds",
    "/workspace", "/workspaces", "/comments", "/saved", "/exports", "/data-downloads",
)
# The two documented balance requests. They are free and start only with Check Access.
CENSYS_BALANCE_PATH = re.compile(r"^/v3/accounts/(users|organizations/[A-Za-z0-9-]{1,64})/credits$")
_CENSYS_CACHE: Dict[str, Any] = {}
_CENSYS_CACHE_TTL = {"asset": 21600, "timeline": 21600, "search": 1800, "aggregate": 1800, "empty": 600}
_CENSYS_INTERVAL = 0.05  # 25 requests per second are documented
_CENSYS_NAMES = 1000
_CENSYS_LOCKS: Dict[str, Any] = {}

def _censys_org_id(api_key: str = "") -> str:
    """The organization of the server. The token of an analyst is not tied to it on a Team Server unless the administrator says so."""
    org = next((os.environ[name].strip() for name in ("CENSYS_ORG_ID", "CENSYS_ORGANIZATION_ID", "MANTIS_CENSYS_ORG_ID", "IOCINTEL_CENSYS_ORG_ID") if (os.environ.get(name) or "").strip()), "")
    shared = (os.environ.get("MANTIS_CENSYS_SHARED_ORG") or "").strip().lower() in {"1", "true", "yes", "on"}
    if deployment_config.is_server_mode() and not shared and _provider_key("censys", api_key) != provider_server_key("censys"):
        return ""
    return org

def _censys_allowed_path(method: str, path: str) -> bool:
    method = (method or "GET").upper()
    clean = (path or "").split("?", 1)[0]
    lowered = clean.lower()
    if any(marker in lowered for marker in CENSYS_DENY_MARKERS):
        return False
    return any(method == allowed_method and pattern.match(clean) for allowed_method, pattern in CENSYS_ALLOWED_METHOD_PATHS)

def _query_censys(path: str, api_key: str = "", method: str = "GET", body: Dict[str, Any] = None,
                  params: Dict[str, Any] = None, accept: str = "application/json",
                  ttl: str = "search", shape: Any = None, request_id: str = "") -> Dict[str, Any]:
    """One request to an allowed address. `shape(result)` maps the answer before anything is stored."""
    method = (method or "GET").upper()
    account = method == "GET" and bool(CENSYS_BALANCE_PATH.match(path))
    if not account and not _censys_allowed_path(method, path):
        return {"error": "Censys was not queried, because this address is not one of its passive lookups.", "error_code": "request"}
    key, org = _provider_key("censys", api_key), _censys_org_id(api_key)
    params = {**(params or {}), **({"organization_id": org} if org and not account else {})}

    def read(resp, payload):
        status = resp.status_code
        if 200 <= status < 300:
            return None if isinstance(payload, dict) and isinstance(payload.get("result", payload), dict) else _unreadable("Censys")
        data = payload if isinstance(payload, dict) else {}
        said = data["error"] if isinstance(data.get("error"), dict) else data  # HTTP 401 nests its message
        text = " ".join(str(said.get(k) or "") for k in ("title", "detail", "message", "reason"))
        if status == 404 and re.search(r"permission|different org", text, re.I) is None and re.search(r"\bnot found\b|\bno (host|certificate|web ?property)\b", text, re.I):
            return {"error": "Censys has no record.", "error_code": "no_records"}
        if status == 404:
            return {"error": "Censys answered with HTTP 404. This can mean that there is no record or that the account may not read it.", "error_code": "unclear", "http_status": 404}
        if status in (400, 422) and re.search(r"organi[sz]ation.?id", text, re.I):
            return {"error": "Censys did not accept the organization ID. Check CENSYS_ORG_ID on the server." if org else "Censys needs an organization ID for this request. Set CENSYS_ORG_ID on the server.",
                    "error_code": "request", "http_status": status, "configuration": "CENSYS_ORG_ID"}
        problem = _access_error("Censys", status, {"message": said.get("detail") or said.get("message") or said.get("title")}, key, _retry_after(resp),
                                ((r"", "rate_limit"),) if status == 503 else ())
        return {name: value.replace(org, "[organization]") if org and isinstance(value, str) else value for name, value in problem.items()}

    owner = _key_owner(key)
    with _PROVIDER_CACHE_LOCK:
        lock = _CENSYS_LOCKS.setdefault(owner.split(":")[0], threading.Lock())
    with lock:  # small plans allow one request at a time, and a repeated click finds the first answer
        return _provider_request("censys", "Censys", api_key, _CENSYS_CACHE, request_id or json.dumps([method, path, body, params], sort_keys=True), _CENSYS_INTERVAL,
                                 lambda key: requests.request(method, f"{CENSYS_API_BASE}{path}", params=params, json=body if method == "POST" else None, timeout=25,
                                                              headers={"Authorization": f"Bearer {key}", "Accept": accept or "application/json"}),
                                 read, None if account else lambda payload: _CENSYS_CACHE_TTL["empty" if payload.get("empty") else ttl],
                                 lambda payload: shape(payload.get("result", payload)))

def _censys_result(kind: str, answer: Dict[str, Any], empty: Any = None) -> Dict[str, Any]:
    """What a lookup returns: the mapped records, when they were collected, and never the original answer."""
    if answer.get("error_code") == "no_records" and empty is not None:
        return {"source": "Censys", "kind": kind, "normalized": empty, "collected_at": _utc_now(), "cached": False, "lookup_status": "no_records"}
    if answer.get("error"):
        return answer
    result = {"source": "Censys", "kind": kind, "normalized": answer["normalized"], "collected_at": answer.get("_collected_at", ""), "cached": bool(answer.get("_cached"))}
    return {**result, "lookup_status": "no_records"} if answer.get("empty") else result

def _censys_list(value: Any) -> List[str]:
    out = []
    for item in value if isinstance(value, list) else [value]:
        text = _flat(item if not isinstance(item, dict) else item.get("name") or item.get("value") or item.get("common_name"))
        if text != "":
            out.append(str(text))
    return list(dict.fromkeys(out))

def _censys_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}

def _censys_dicts(value: Any) -> List[Dict[str, Any]]:
    return [item for item in value if isinstance(item, dict)] if isinstance(value, list) else [value] if isinstance(value, dict) else []

def _censys_software_items(value: Any) -> List[Dict[str, Any]]:
    items = [_present({"product": str(_flat(item.get("product") or item.get("name"))), "version": str(_flat(item.get("version"))), "vendor": str(_flat(item.get("vendor"))),
                       "cpe": _censys_list(item.get("cpe"))[:20], "confidence": item.get("confidence"), "evidence_source": _flat(item.get("source"))})
             for item in _censys_dicts(value)]
    return _dt_unique([item for item in items if set(item) - {"confidence", "evidence_source"}])[:50]

def _censys_http(endpoints: Any) -> List[Dict[str, Any]]:
    """One row for each web page. Every hash keeps its type, and bodies are not kept."""
    rows = []
    for endpoint in _censys_dicts(endpoints)[:20]:
        page = _censys_dict(endpoint.get("http"))
        headers = page.get("headers")
        pairs = [(h.get("key") or h.get("name"), h.get("value")) for h in headers if isinstance(h, dict)] if isinstance(headers, list) else list(_censys_dict(headers).items())
        chain = page.get("redirect_chain") if isinstance(page.get("redirect_chain"), list) else []
        status = page.get("status_code") if page.get("status_code") is not None else page.get("status")
        row = _present({
            "path": str(_flat(endpoint.get("path"))), "status": _count(status), "title": str(_flat(page.get("html_title") or page.get("title"))),
            "server": next((str(_flat(value)) for name, value in pairs if str(name).lower() == "server"), ""),
            "body_hashes": _present({kind: _flat(page.get(f"body_hash_{kind}")) for kind in ("sha256", "sha1", "md5")}),
            "banner_hash": _flat(endpoint.get("banner_hash_sha256")),
            "favicon_hashes": [_present({kind: _flat(icon.get(f"hash_{kind}")) for kind in ("sha256", "md5", "phash", "shodan")}) for icon in _censys_dicts(page.get("favicons"))[:10]],
            "redirects": [str(_flat(step.get("location") or step.get("url") if isinstance(step, dict) else step)) for step in chain[:10]],
            "observed_at": _flat(endpoint.get("scan_time")),
        })
        row["favicon_hashes"] = [icon for icon in row.get("favicon_hashes", []) if icon]
        if set(_present(row)) - {"path"}:
            rows.append(_present(row))
    return rows

def _censys_normalize_cert(cert: Any) -> Dict[str, Any]:
    cert = _censys_dict(cert)
    parsed = cert["parsed"] if isinstance(cert.get("parsed"), dict) else cert
    subject, issuer = _censys_dict(parsed.get("subject")), _censys_dict(parsed.get("issuer"))
    validity = _censys_dict(parsed.get("validity_period") or parsed.get("validity"))
    signature = parsed.get("signature_algorithm") or _dig(parsed, "signature.signature_algorithm")
    names = _censys_list(cert.get("names") or parsed.get("names") or parsed.get("subject_alt_names")) if cert.get("names") or parsed.get("names") or parsed.get("subject_alt_names") else []
    return _present({
        **{f"fingerprint_{kind}": _flat(cert.get(f"fingerprint_{kind}") or parsed.get(f"fingerprint_{kind}")) for kind in ("sha256", "sha1", "md5")},
        "subject_dn": _flat(parsed.get("subject_dn")), "issuer_dn": _flat(parsed.get("issuer_dn")),
        "subject_cn": _flat(subject.get("common_name") or subject.get("cn")), "issuer_cn": _flat(issuer.get("common_name") or issuer.get("cn")),
        "serial": str(_flat(parsed.get("serial_number") or parsed.get("serial"))), "signature_algorithm": _flat(signature),
        "valid_from": _flat(validity.get("not_before") or validity.get("start")), "valid_to": _flat(validity.get("not_after") or validity.get("end")),
        "validation_level": _flat(cert.get("validation_level")), "revoked": cert.get("revoked") if isinstance(cert.get("revoked"), bool) else None,
        "added_at": _flat(cert.get("added_at")), "names": names[:_CENSYS_NAMES], "names_total": len(names) or None,
    })

def _censys_vulns(value: Any) -> List[Dict[str, Any]]:
    rows = []
    for vuln in (value if isinstance(value, list) else [])[:50]:
        vuln = vuln if isinstance(vuln, dict) else {"id": vuln}
        scores = [_dig(vuln, f"metrics.{name}.score") for name in ("cvss_v40", "cvss_v31", "cvss_v30")] + [_dig(vuln, "cvss.score")]
        kev = vuln.get("kev")
        rows.append(_present({"id": str(_flat(vuln.get("id"))).upper(), "severity": _flat(vuln.get("severity")), "cvss": next((s for s in scores if isinstance(s, (int, float))), None),
                              "kev": kev if isinstance(kev, bool) else True if isinstance(kev, list) and kev else None}))
    return [row for row in rows if row.get("id")]

def _censys_tls(service: Dict[str, Any]) -> Dict[str, Any]:
    tls, jarm = _censys_dict(service.get("tls")), service.get("jarm")
    return _present({"version": _flat(tls.get("version_selected")), "cipher": _flat(tls.get("cipher_selected")), "ja3s": _flat(tls.get("ja3s")), "ja4s": _flat(tls.get("ja4s")),
                     "jarm": _flat(jarm.get("fingerprint") if isinstance(jarm, dict) else jarm)})

def _censys_normalize_service(service: Any) -> Dict[str, Any]:
    """A field that Censys did not send stays away. It is never filled with a usual value."""
    service = _censys_dict(service)
    software = _censys_software_items(service.get("software"))
    return _present({
        "ip": _flat(service.get("ip")), "port": _count(service.get("port")),
        "protocol": _flat(service.get("protocol") or service.get("service_name")), "transport": _flat(service.get("transport_protocol")),
        "observed_at": _flat(service.get("scan_time") or service.get("observed_at")),
        "banner": str(_flat(service.get("banner"), 4000)), "banner_hash": _flat(service.get("banner_hash_sha256")),
        "software": software, "operating_systems": _censys_software_items(service.get("operating_systems")), "hardware": _censys_software_items(service.get("hardware")),
        "http": _censys_http(service.get("endpoints")), "tls": _censys_tls(service),
        "certificate": _censys_normalize_cert(service.get("cert") or _dig(service, "tls.certificates.leaf_data")),
        "labels": _censys_list(service.get("labels")) if service.get("labels") else [],
        "threat_labels": [str(_flat(t.get("name") or t.get("id"))) for t in _censys_dicts(service.get("threats"))[:20]],
        "vulnerabilities": _censys_vulns(service.get("vulns")),
    })

def normalize_censys_host(resource: Any, query_ip: str = "") -> Dict[str, Any]:
    resource = _censys_dict(resource)
    asn, whois, dns = (_censys_dict(resource.get(k)) for k in ("autonomous_system", "whois", "dns"))
    network, organization, reverse = _censys_dict(whois.get("network")), _censys_dict(whois.get("organization")), _censys_dict(dns.get("reverse_dns"))
    forward = _censys_dict(dns.get("forward_dns"))
    reverse_names = _censys_list(reverse.get("names")) if reverse.get("names") else []
    names = list(dict.fromkeys((_censys_list(dns["names"]) if dns.get("names") else []) + reverse_names + [str(name) for name in forward]))
    services = [s for s in (_censys_normalize_service(s) for s in resource.get("services") or []) if "port" in s or s.get("software") or s.get("banner_hash")]
    return _present({
        "source": "Censys", "kind": "host", "ip": str(_flat(resource.get("ip"))) or query_ip,
        "location": _present({**{k: _flat(_dig(resource, f"location.{k}")) for k in ("city", "province", "country", "country_code", "continent", "postal_code", "timezone")},
                              "coordinates": {k: v for k, v in _censys_dict(_dig(resource, "location.coordinates")).items() if k in {"latitude", "longitude"} and isinstance(v, (int, float))}}),
        "autonomous_system": _present({"asn": _as_number(asn.get("asn")), **{k: _flat(asn.get(k)) for k in ("name", "description", "organization", "bgp_prefix", "country_code")}}),
        "whois": _present({"network": _present({k: _censys_list(network[k]) if k == "cidrs" else _flat(network[k]) for k in ("handle", "name", "cidrs", "created", "updated", "allocation_type") if network.get(k)}),
                           "organization": _present({k: _flat(organization.get(k)) for k in ("handle", "name", "city", "state", "country")})}),
        "dns": _present({"names": names[:_CENSYS_NAMES], "names_total": len(names) or None, "reverse": reverse_names[:_CENSYS_NAMES], "reverse_time": _flat(reverse.get("resolve_time")),
                         "forward": {name: _flat(_censys_dict(forward[name]).get("resolve_time")) for name in list(forward)[:_CENSYS_NAMES]}}),
        "service_count": _count(resource.get("service_count")), "services": services,
        "labels": _censys_list(resource.get("labels")) if resource.get("labels") else [],
        "last_observed": max([str(s.get("observed_at", "")) for s in services] or [""]),
    })

def normalize_censys_certificate(resource: Any, fingerprint: str = "") -> Dict[str, Any]:
    return {"source": "Censys", "kind": "certificate", "fingerprint_sha256": fingerprint, **_censys_normalize_cert(resource)}

def normalize_censys_webproperty(resource: Any, webproperty_id: str = "") -> Dict[str, Any]:
    web = _censys_dict(resource)
    web = web["web"] if isinstance(web.get("web"), dict) else web
    return _present({
        "source": "Censys", "kind": "web_property", "id": webproperty_id, "hostname": _flat(web.get("hostname")), "port": _count(web.get("port")), "observed_at": _flat(web.get("scan_time")),
        "labels": _censys_list(web.get("labels")) if web.get("labels") else [], "software": _censys_software_items(web.get("software")), "http": _censys_http(web.get("endpoints")),
        "tls": _censys_tls(web), "certificate": _censys_normalize_cert(web.get("cert")), "vulnerabilities": _censys_vulns(web.get("vulns")),
    })

def _censys_hit(hit: Dict[str, Any]) -> Dict[str, Any]:
    """Version 3 answers with {"host_v1": {"resource": {...}}}. Earlier answers held flat fields."""
    def asset(*names: str) -> Dict[str, Any]:
        found = next((hit[name] for name in names if isinstance(hit.get(name), dict)), {})
        resource = found.get("resource") if isinstance(found.get("resource"), dict) else found
        matched = found.get("matched_services") or resource.get("matched_services") or hit.get("matched_services")
        return {**resource, **({"services": matched} if matched and not resource.get("services") else {})}
    host, web, cert = asset("host_v1", "host"), asset("webproperty_v1", "web"), asset("certificate_v1", "cert")
    if host.get("ip") or hit.get("host.ip") or hit.get("ip"):
        flat = {k: hit.get(k) for k in ("location", "autonomous_system") if hit.get(k)}
        return {"asset_type": "host", "host": normalize_censys_host({**flat, **host}, str(hit.get("host.ip") or hit.get("ip") or ""))}
    if web.get("hostname"):
        return {"asset_type": "web_property", "web_property": normalize_censys_webproperty(web)}
    if cert.get("fingerprint_sha256"):
        return {"asset_type": "certificate", "certificate": normalize_censys_certificate(cert)}
    return {}

def normalize_censys_search(result: Any, query: str, page_token: str = "") -> Dict[str, Any]:
    result = _censys_dict(result)
    sent = result.get("hits") if isinstance(result.get("hits"), list) else []
    hits = [row for row in (_censys_hit(hit) for hit in sent[:100] if isinstance(hit, dict)) if row]
    total = result.get("total_hits")
    return {"source": "Censys", "kind": "search", "query": query, "total": int(total) if isinstance(total, (int, float)) and not isinstance(total, bool) else None,
            "page_token": page_token, "next_page_token": str(_flat(result.get("next_page_token"))), "hits": hits, "unread": len(sent) - len(hits)}

_CENSYS_EVENTS = {"service_scanned": "Service observed", "endpoint_scanned": "Web page observed", "forward_dns_resolved": "Forward DNS", "reverse_dns_resolved": "Reverse DNS",
                  "jarm_scanned": "JARM observed", "location_updated": "Location changed", "route_updated": "Route changed", "whois_updated": "Registration changed"}

def _censys_event(event: Any) -> Dict[str, Any]:
    """The documentation names the kinds of events but not all their fields, so only well-known fields are read."""
    event = _censys_dict(event)
    event = event["resource"] if isinstance(event.get("resource"), dict) else event
    kind = next((k for k in _CENSYS_EVENTS if isinstance(event.get(k), dict)), "")
    data = event[kind] if kind else event
    find = lambda *paths: next((v for v in (_flat(_dig(data, p)) for p in paths) if v != ""), "")
    names = next((_censys_list(v) for v in (_dig(data, p) for p in ("names", "name", "hostname", "reverse_dns.names")) if v), [])
    detail = {
        "location_updated": ", ".join(str(v) for v in (find("city", "location.city"), find("country", "location.country")) if v),
        "route_updated": " ".join(str(v) for v in (_as_number(find("asn", "autonomous_system.asn", "route.asn")), find("name", "autonomous_system.name", "organization"), find("bgp_prefix", "autonomous_system.bgp_prefix", "route.bgp_prefix")) if v),
        "whois_updated": ", ".join(str(v) for v in (find("network.name", "whois.network.name"), find("organization.name", "whois.organization.name")) if v),
        "jarm_scanned": find("fingerprint", "jarm.fingerprint", "scan.fingerprint"),
        "endpoint_scanned": " ".join(str(v) for v in (find("http.status_code", "endpoint.http.status_code", "scan.http.status_code"), find("path", "endpoint.path", "scan.path"), find("http.html_title", "endpoint.http.html_title", "scan.http.html_title")) if v != ""),
        "": find("description", "message"),
    }.get(kind, "")
    row = _present({"timestamp": _flat(event.get("event_time") or event.get("timestamp")) or find("scan_time", "scan.scan_time", "resolve_time"),
                    "kind": _CENSYS_EVENTS.get(kind) or str(_flat(event.get("event_type") or event.get("type"))),
                    "port": _count(find("port", "service.port", "scan.port")), "transport": find("transport_protocol", "service.transport_protocol", "scan.transport_protocol"),
                    "protocol": find("protocol", "service.protocol", "scan.protocol"), "names": names[:50] if "dns" in kind else [], "detail": str(detail)})
    return row if row.get("timestamp") and len(row) > 1 else {}

def normalize_censys_timeline(result: Any, ip: str = "") -> Dict[str, Any]:
    sent = result.get("events") if isinstance(result, dict) and isinstance(result.get("events"), list) else []
    events = sorted((row for row in map(_censys_event, sent) if row), key=lambda row: str(row["timestamp"]), reverse=True)
    return _present({"source": "Censys", "kind": "host_timeline", "ip": ip, "scanned_to": _flat(_censys_dict(result).get("scanned_to")), "events_total": len(sent), "unread": len(sent) - len(events)}) | {"events": events[:500]}

def _censys_quote(value: str) -> str:
    text = re.sub(r"[\r\n\t]", " ", str(value or "")).strip()[:300]
    if not text:
        return ""
    if re.match(r"^[A-Za-z][A-Za-z0-9._-]*$", text):
        return text
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

def _censys_raw_query_allowed(query: str) -> bool:
    text = (query or "").strip()
    return bool(text and len(text) <= 800 and "\n" not in text and "\r" not in text)

def build_censys_query(value: str, query_type: str = "auto") -> str:
    raw = (value or "").strip()
    qtype = (query_type or "auto").strip().lower()
    if not raw or "\n" in raw or "\r" in raw:
        return ""
    if qtype in {"censys_query", "cenql"}:
        return raw[:800] if _censys_raw_query_allowed(raw) else ""
    if qtype in {"auto", "infra", "keyword"}:
        if re.search(r"\b(host|web|cert)\.", raw) and _censys_raw_query_allowed(raw):
            return raw[:800]
        try:
            network = ipaddress.ip_network(raw, strict=False)
            if "/" in raw:
                return f'host.ip: "{network}"'
        except ValueError:
            pass
        ip_candidate = normalize_ip(raw)
        if is_ip(ip_candidate):
            return f'host.ip = "{ip_candidate}"'
        if raw.isdigit() and 0 < int(raw) <= 65535:
            return f"host.services.port = {int(raw)}"
        if re.match(r"^AS\d{1,10}$", raw, re.IGNORECASE):
            return f"host.autonomous_system.asn = {int(raw.upper().replace('AS', ''))}"
        domain = normalize_domain(raw)
        if is_domain(domain):
            quoted = _censys_quote(domain)
            return f'(web.hostname = {quoted} or host.dns.names: {quoted} or cert.names: {quoted})'
        return _censys_quote(raw)
    if qtype == "ip":
        ip_candidate = normalize_ip(raw)
        return f'host.ip = "{ip_candidate}"' if is_ip(ip_candidate) else ""
    if qtype in {"net", "cidr"}:
        try:
            return f'host.ip: "{ipaddress.ip_network(raw, strict=False)}"'
        except ValueError:
            return ""
    if qtype == "asn":
        return f"host.autonomous_system.asn = {int(raw.upper().replace('AS', ''))}" if re.match(r"^(?:AS)?\d{1,10}$", raw, re.IGNORECASE) else ""
    if qtype == "port":
        return f"host.services.port = {int(raw)}" if raw.isdigit() and 0 < int(raw) <= 65535 else ""
    if qtype == "protocol":
        return f"host.services.protocol = {_censys_quote(raw.upper())}"
    if qtype == "product":
        return f"product: {_censys_quote(raw)}"
    if qtype == "version":
        return f"host.services.software.version = {_censys_quote(raw)}"
    if qtype == "cpe":
        return f"cpe: {_censys_quote(raw)}"
    if qtype in {"hostname", "domain"}:
        domain = normalize_domain(raw)
        if not is_domain(domain):
            return ""
        quoted = _censys_quote(domain)
        return f'(web.hostname = {quoted} or host.dns.names: {quoted} or cert.names: {quoted})'
    if qtype == "country":
        return f'host.location.country_code = "{raw.upper()}"' if len(raw) == 2 and raw.isalpha() else f"host.location.country: {_censys_quote(raw)}"
    if qtype == "city":
        return f"host.location.city: {_censys_quote(raw)}"
    if qtype in {"org", "organization"}:
        return f"org: {_censys_quote(raw)}"
    if qtype == "bgp_prefix":
        try:
            return f'host.autonomous_system.bgp_prefix = "{ipaddress.ip_network(raw, strict=False)}"'
        except ValueError:
            return ""
    if qtype == "http_body":
        return f"web.endpoints.http.body: {_censys_quote(raw)}"
    if qtype == "http_title":
        return f"host.services: (endpoints.http.html_title = {_censys_quote(raw)})"
    if qtype == "http_server":
        return f'host.services.endpoints.http.headers: (key = "Server" and value = {_censys_quote(raw)})'
    if qtype == "favicon_hash":
        lower = raw.lower()
        if re.match(r"^[a-f0-9]{32}$", lower):
            return f'(host.services.endpoints.http.favicons.hash_md5 = "{lower}" or web.endpoints.http.favicons.hash_md5 = "{lower}")'
        if re.match(r"^[a-f0-9]{64}$", lower):
            return f'(host.services.endpoints.http.favicons.hash_sha256 = "{lower}" or web.endpoints.http.favicons.hash_sha256 = "{lower}")'
        return ""
    if qtype == "cert_subject":
        return f"(cert.parsed.subject_dn: {_censys_quote(raw)} or cert.parsed.subject.common_name: {_censys_quote(raw)})"
    if qtype == "cert_issuer":
        return f"cert.parsed.issuer_dn: {_censys_quote(raw)}"
    if qtype in {"cert_name", "cert_san"}:
        return f"cert.names: {_censys_quote(raw)}"
    if qtype == "cert_serial":
        return f"cert.parsed.serial_number = {_censys_quote(raw)}"
    if qtype in {"cert_fingerprint", "sha256"}:
        lower = raw.lower()
        return f'cert.fingerprint_sha256 = "{lower}"' if re.match(r"^[a-f0-9]{64}$", lower) else ""
    return ""

def query_censys_search(query: str, api_key: str = "", query_type: str = "censys_query",
                        page_token: str = "", page_size: int = 50) -> Dict[str, Any]:
    cenql = build_censys_query(query, query_type)
    if not cenql:
        return {"error": "Invalid Censys query", "error_code": "request"}
    try:
        page_size = max(1, min(int(page_size or 50), 100))
    except (TypeError, ValueError):
        page_size = 50
    page_token = str(page_token or "")[:500]

    def shape(result):
        if not isinstance(result.get("hits"), list):
            return _unexpected("Censys")
        normalized = normalize_censys_search(result, cenql, page_token)
        if normalized["unread"] and not normalized["hits"]:
            return _unexpected("Censys")
        return {"normalized": normalized, "empty": not normalized["hits"]}

    return _censys_result("search", _query_censys("/v3/global/search/query", api_key, "POST", {"query": cenql, "page_size": page_size, "fields": CENSYS_SEARCH_FIELDS,
                                                                                              **({"page_token": page_token} if page_token else {})}, shape=shape))

def query_censys_aggregate(query: str, field: str, api_key: str = "", query_type: str = "censys_query") -> Dict[str, Any]:
    cenql = build_censys_query(query, query_type)
    agg_field = CENSYS_AGGREGATE_FIELDS.get(field, field)
    if not cenql or agg_field not in CENSYS_AGGREGATE_FIELDS.values():
        return {"error": "Invalid Censys aggregate query", "error_code": "request"}

    def shape(result):
        if not isinstance(result.get("buckets"), list):
            return _unexpected("Censys")
        rows = [{"key": _flat(b.get("key")), "count": _count(b.get("count"))} for b in _censys_dicts(result["buckets"])[:50]]
        return {"normalized": {"source": "Censys", "kind": "aggregate", "field": agg_field, "buckets": rows, "total": _count(result.get("total_count"))}, "empty": not rows}

    return _censys_result("aggregate", _query_censys("/v3/global/search/aggregate", api_key, "POST", {"query": cenql, "field": agg_field, "number_of_buckets": 25, "filter_by_query": False},
                                                     ttl="aggregate", shape=shape))

def _censys_asset(kind: str, path: str, api_key: str, accept: str, normalize: Any, asset_id: str, proof: Any) -> Dict[str, Any]:
    def shape(result):
        resource = result.get("resource") if isinstance(result.get("resource"), dict) else result
        if not proof(resource):
            return _unexpected("Censys")
        return {"normalized": normalize(resource, asset_id)}
    return _censys_result(kind, _query_censys(path, api_key, accept=CENSYS_ACCEPT[accept], ttl="asset", shape=shape), normalize({}, asset_id))

def query_censys_host_lookup(ip: str, api_key: str = "") -> Dict[str, Any]:
    ip = normalize_ip(ip)
    if not is_ip(ip):
        return {"error": "Invalid Censys IP query", "error_code": "request"}
    return _censys_asset("host", f"/v3/global/asset/host/{urllib.parse.quote(ip, safe='')}", api_key, "host", normalize_censys_host, ip, lambda r: r.get("ip"))

def query_censys_host_timeline(ip: str, api_key: str = "", days: int = 31) -> Dict[str, Any]:
    ip = normalize_ip(ip)
    if not is_ip(ip):
        return {"error": "Invalid Censys IP query", "error_code": "request"}
    try:
        days = max(1, min(int(days or 31), 31))
    except (TypeError, ValueError):
        days = 31
    now = datetime.now(timezone.utc).replace(microsecond=0)
    oldest = (now - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Censys counts backwards: start_time is documented as the time closest to now, end_time as the one furthest from it.
    params = {"start_time": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "end_time": oldest}

    def shape(result):
        if not isinstance(result.get("events"), list):
            return _unexpected("Censys")
        normalized = {**normalize_censys_timeline(result, ip), "days": days, "requested_to": oldest}
        if normalized.get("unread") and not normalized["events"]:
            return _unexpected("Censys")
        normalized["partial"] = str(normalized.get("scanned_to", ""))[:19] > oldest[:19] or normalized.get("events_total", 0) > len(normalized["events"])
        return {"normalized": normalized, "empty": not normalized["events"] and not normalized["partial"]}

    # The current time is part of the request, so the name of the saved answer uses the number of days.
    return _censys_result("host_timeline", _query_censys(f"/v3/global/asset/host/{urllib.parse.quote(ip, safe='')}/timeline", api_key, params=params, accept=CENSYS_ACCEPT["host_timeline"],
                                                         ttl="timeline", shape=shape, request_id=json.dumps(["timeline", ip, days, _censys_org_id(api_key)])),
                          {"source": "Censys", "kind": "host_timeline", "ip": ip, "days": days, "events": []})

def query_censys_webproperty(webproperty_id: str, api_key: str = "") -> Dict[str, Any]:
    value = re.sub(r"[\r\n\t]", "", str(webproperty_id or "").strip())[:300]
    if not re.match(r"^[A-Za-z0-9_.:-]+$", value) or ":" not in value:
        return {"error": "Invalid Censys web property ID", "error_code": "request"}
    return _censys_asset("web_property", f"/v3/global/asset/webproperty/{urllib.parse.quote(value, safe='')}", api_key, "webproperty", normalize_censys_webproperty, value, lambda r: r.get("hostname"))

def query_censys_certificate(fingerprint: str, api_key: str = "") -> Dict[str, Any]:
    fp = str(fingerprint or "").strip().lower()
    if not re.match(r"^[a-f0-9]{64}$", fp):
        return {"error": "Invalid Censys certificate fingerprint", "error_code": "request"}
    return _censys_asset("certificate", f"/v3/global/asset/certificate/{fp}", api_key, "certificate", normalize_censys_certificate, fp, lambda r: r.get("fingerprint_sha256") or r.get("parsed"))

def _censys_account(api_key: str) -> Dict[str, Any]:
    """The credit balance. Censys documents one free request for an organization and one for users of the free plan."""
    org = _censys_org_id(api_key)

    def shape(result):
        balance = result.get("balance")
        if not isinstance(balance, (int, float)) or isinstance(balance, bool):
            return _unexpected("Censys")
        ends = sorted(str(row["expires_at"]) for row in _censys_dicts(result.get("credit_expirations")) if isinstance(row.get("expires_at"), str))
        return {"scope": "organization" if org else "user", "balance": balance, "resets_at": _flat(result.get("resets_at")), "next_expiry": ends[0] if ends else ""}

    answer = _query_censys(f"/v3/accounts/organizations/{org}/credits" if org else "/v3/accounts/users/credits", api_key, shape=shape)
    if answer.get("error_code") in {"no_records", "unclear"}:
        return {"error": "Censys has no balance for this account. Tokens of an organization need its organization ID, which is set on the server.", "error_code": "request"}
    return answer if answer.get("error") else {k: answer.get(k) for k in ("scope", "balance", "resets_at", "next_expiry")}

def query_censys(indicator: str, query_type: str, api_key: str) -> Dict[str, Any]:
    """One request for every type. Censys charges a page of 100 results like a page of 50."""
    qtype = (query_type or "auto").strip().lower()
    if qtype == "ip":
        return query_censys_host_lookup(indicator, api_key)
    if qtype in {"certificate", "cert_fingerprint", "sha256"}:
        return query_censys_certificate(indicator, api_key)
    if qtype == "web_property":
        return query_censys_webproperty(indicator, api_key)
    return query_censys_search(indicator, api_key, "domain" if qtype == "domain" else "censys_query" if qtype in {"keyword", "infra"} else qtype, page_size=100)

ETUGEN_API_BASE = "https://app.etugen.io/api"
# Reading only. File previews, downloads, SQL and alarms of https://app.etugen.io/api are not reachable from here.
ETUGEN_READ_PATHS = re.compile(r"^/(search|threats/(?!\.)[A-Za-z0-9._:-]{1,100}|trashpile/host/[0-9A-Fa-f.:]{3,45})$")
_ETUGEN_CACHE: Dict[str, Any] = {}
_ETUGEN_CACHE_TTL = {"hit": 21600, "empty": 1800}
_ETUGEN_INTERVAL = 0.0  # no limit per second is documented
# Etugen documents its addresses but not its field names. These are the names MANTIS reads. Everything else is counted by name and dropped.
_ETUGEN_LISTS = {"threats": "host", "threat": "host", "hosts": "host", "host": "host", "trashpile": "file", "files": "file", "exposed_files": "file",
                 "results": "", "data": "", "items": "", "hits": "", "result": ""}
_ETUGEN_ENVELOPE = {"total", "count", "page", "pages", "limit", "per_page", "offset", "next", "cursor", "next_cursor", "has_more", "query", "q", "took", "took_ms", "ok", "success", "status", "message", "total_files", "file_count"}
_ETUGEN_FILE = ("path", "filename", "file_name", "filepath", "file_path", "sha256", "sha1", "md5", "size", "content_type", "mime", "extension", "download_url")
_ETUGEN_HOST = {
    "score": ("risk_score", "threat_score", "score"), "asn": ("asn", "as_number", "asn.number", "asn.asn"), "organization": ("org", "organization", "as_org", "as_name", "asn_name", "asn.name", "asn.org", "isp", "provider"),
    "country": ("country_name", "country", "geo.country", "location.country"), "country_code": ("country_code", "geo.country_code", "location.country_code"), "city": ("city", "geo.city", "location.city"),
    "network": ("cidr", "network", "netblock", "prefix", "asn.prefix", "range"), "first_seen": ("first_seen", "firstSeen", "first_seen_at", "created_at"),
    "last_seen": ("last_seen", "lastSeen", "last_seen_at", "last_scan", "scanned_at", "updated_at"),
}
_ETUGEN_LABELS = {"classifications": ("classification", "classifications", "category", "categories", "threat_type", "threat_types"), "malware": ("malware", "malware_family", "malware_families", "family", "families"),
                  "tags": ("tags", "labels", "label"), "actors": ("actor", "actors", "threat_actor", "threat_actors"), "campaigns": ("campaign", "campaigns")}
_ETUGEN_LEVELS = {"severity": ("severity",), "confidence": ("confidence", "confidence_level")}
_ETUGEN_CVES = ("cve", "cves", "vulnerabilities", "vulns")
_ETUGEN_REFERENCES = ("references", "reference", "sources", "report_url", "reports")
_ETUGEN_OPENDIR = ("open_directory", "is_open_directory", "has_open_directory", "opendir")
_ETUGEN_ATTACK = ("techniques", "attack_techniques", "mitre", "mitre_techniques", "mitre_attack", "attack", "ttps")
_ETUGEN_NESTED = ("services", "ports", "open_ports", "whois", "whois_history", "whois_snapshots", "dns", "dns_records", "rdns", "reverse_dns", "ptr", "hostnames", "hostname", "domain", "domains", "technologies")
_ETUGEN_KNOWN = {"id", "uuid", "threat_id", "host_id", "ip", "address", "type", "kind", "source", *_ETUGEN_FILE, *_ETUGEN_ATTACK, *_ETUGEN_NESTED, *_ETUGEN_CVES, *_ETUGEN_REFERENCES, *_ETUGEN_OPENDIR, *_ETUGEN_LEVELS, "confidence_level", *(p.split(".")[0] for ps in (*_ETUGEN_HOST.values(), *_ETUGEN_LABELS.values()) for p in ps)}

def _etugen_get(path: str, api_key: str, params: Dict[str, Any], shape: Any) -> Dict[str, Any]:
    """One request to an allowed address. `shape(payload)` maps the answer before anything is stored."""
    if not ETUGEN_READ_PATHS.match(path):
        return {"error": "Etugen was not queried, because this address is not one of its passive lookups.", "error_code": "request"}
    key = _provider_key("etugen", api_key)

    def read(resp, payload):
        if resp.status_code == 404:
            return {"error": "Etugen answered with HTTP 404. It does not document whether this means that there is no record.", "error_code": "unclear", "http_status": 404}
        if resp.status_code != 200 or isinstance(payload, dict) and payload.get("error"):
            return _access_error("Etugen", resp.status_code, payload, key, _retry_after(resp))
        if not isinstance(payload, (dict, list)):
            return _unreadable("Etugen")

    return _provider_request("etugen", "Etugen", api_key, _ETUGEN_CACHE, json.dumps([path, params], sort_keys=True), _ETUGEN_INTERVAL,
                             lambda key: requests.get(f"{ETUGEN_API_BASE}{path}", headers={"Authorization": f"Bearer {key}", "Accept": "application/json"}, params=params, timeout=20),
                             read, lambda payload: _ETUGEN_CACHE_TTL["empty" if payload.get("empty") else "hit"], shape)

def _etugen_pick(record: Any, *paths: str) -> Any:
    return next((v for v in (_flat(_dig(record, p), 300) for p in paths) if v != ""), "")

def _etugen_words(record: Any, *paths: str) -> List[str]:
    """Labels of the provider. Text that looks like a path, an address or an account is not a label."""
    out = []
    for path in paths:
        value = _dig(record, path)
        for item in value if isinstance(value, list) else re.split(r"\s*,\s*", value) if isinstance(value, str) else [value] if value else []:
            text = str(_flat(item.get("name") or item.get("label") or item.get("family") if isinstance(item, dict) else item))
            if re.fullmatch(r"[^\W_][\w :+.()-]{0,59}", text) and not re.search(r"passw|secret=|token=", text, re.I):
                out.append(text)
    return list(dict.fromkeys(out))[:50]

def _etugen_names(record: Any, *paths: str) -> List[str]:
    values = [v for p in paths for v in ((_dig(record, p) if isinstance(_dig(record, p), list) else [_dig(record, p)]))]
    names = [normalize_domain(str(_flat(v.get("name") or v.get("hostname") or v.get("ptr") if isinstance(v, dict) else v))) for v in values if v]
    return list(dict.fromkeys(n for n in names if n and is_domain(n)))[:200]

def _etugen_cves(record: Any) -> List[str]:
    found = [v for p in _ETUGEN_CVES for v in (_dig(record, p) if isinstance(_dig(record, p), list) else [_dig(record, p)])]
    ids = [str(_flat(v.get("id") or v.get("cve") or v.get("cve_id") or v.get("name") if isinstance(v, dict) else v)).upper() for v in found if v]
    return list(dict.fromkeys(i for i in ids if re.fullmatch(r"CVE-\d{4}-\d{4,7}", i)))[:100]

def _etugen_references(record: Any, own: set) -> List[str]:
    """Links to reports. A link to the host itself, to a plain address or to Etugen can lead to an exposed file and is left out, and so is one with an account or a query."""
    out = []
    for path in _ETUGEN_REFERENCES:
        value = _dig(record, path)
        for item in value if isinstance(value, list) else [value] if value else []:
            url = str(_flat(item.get("url") or item.get("link") if isinstance(item, dict) else item, 500))
            try:
                parts = urllib.parse.urlsplit(url)
                host = (parts.hostname or "").lower()
            except ValueError:
                continue
            if parts.scheme != "https" or not is_domain(host) or parts.username or parts.query or host == "etugen.io" or host.endswith(".etugen.io") or any(host == name or host.endswith(f".{name}") for name in own):
                continue
            out.append(f"https://{parts.netloc}{parts.path}")
    return list(dict.fromkeys(out))[:20]

def _etugen_certificate(value: Any) -> Dict[str, Any]:
    cert = value if isinstance(value, dict) else {}
    cert = cert["certificate"] if isinstance(cert.get("certificate"), dict) else cert["cert"] if isinstance(cert.get("cert"), dict) else cert
    pick = lambda *paths: _etugen_pick(cert, *paths)
    return _present({"subject": pick("subject.cn", "subject.CN", "subject_cn", "subject.common_name", "subject", "cn"), "issuer": pick("issuer.cn", "issuer.CN", "issuer_cn", "issuer.common_name", "issuer.o", "issuer"),
                     "valid_from": pick("not_before", "valid_from"), "valid_to": pick("not_after", "valid_to", "expires"), "sha256": pick("fingerprint_sha256", "sha256", "fingerprint"),
                     "sans": _etugen_names(cert, "sans", "san", "alt_names", "subject_alt_names")})

def _etugen_service(value: Any, host: str) -> Dict[str, Any]:
    """The banner of a service is never read, because it can hold anything."""
    if isinstance(value, (int, str)):
        m = re.fullmatch(r"(\d{1,5})(?:/(\w{1,20}))?", str(value).strip())
        return _present({"host": host, "port": int(m[1]), "transport": m[2] or ""}) if m else {}
    if not isinstance(value, dict):
        return {}
    pick = lambda *paths: _etugen_pick(value, *paths)
    row = _present({"port": _count(value.get("port")), "transport": pick("transport", "proto"), "protocol": pick("protocol", "service", "service_name", "name"), "product": pick("product", "software", "software.name"),
                    "version": pick("version", "software.version"), "observed_at": pick(*_ETUGEN_HOST["last_seen"], "timestamp"), "first_seen": pick(*_ETUGEN_HOST["first_seen"]),
                    "status": _count(_etugen_pick(value, "http.status", "http.status_code", "status_code")), "title": pick("http.title", "title", "html_title"), "server": pick("http.server", "server"),
                    "jarm": pick("jarm", "tls.jarm", "ssl.jarm"), "technologies": _etugen_words(value, "technologies", "http.technologies", "tech"),
                    "certificate": next((c for c in (_etugen_certificate(value.get(k)) for k in ("tls", "ssl", "certificate", "cert")) if c), {})})
    return {"host": host, **row} if row else {}

def _etugen_registration(value: Any) -> List[Dict[str, Any]]:
    """Registrations without names, mail addresses, telephone numbers and addresses of people."""
    if isinstance(value, dict):
        nested = next((value[k] for k in ("snapshots", "history", "records", "results") if isinstance(value.get(k), list)), None)
        value = ([value] if nested is None else [value, *nested])
    rows = []
    for item in value if isinstance(value, list) else []:
        if not isinstance(item, dict):
            continue
        pick = lambda *paths: _etugen_pick(item, *paths)
        rows.append(_present({"domain": pick("domain", "domain_name"), "registrar": pick("registrar", "registrar.name"), "network_name": pick("netname", "net_name", "network_name"), "network": pick("cidr", "inetnum", "network", "range"),
                              "organization": pick("organization", "org", "registrant.organization", "registrant_organization"), "country": pick("country", "registrant.country", "registrant_country"),
                              "created": pick("created", "created_date", "creation_date", "created_at"), "updated": pick("updated", "updated_date", "last_updated"), "expires": pick("expires", "expiry_date", "expiration_date", "expires_at"),
                              "observed_at": pick("snapshot_date", "snapshot_at", "observed_at", "captured_at", "fetched_at"), "nameservers": _etugen_names(item, "nameservers", "name_servers")}))
    return _dt_unique([r for r in rows if set(r) - {"domain", "observed_at"}])[:100]

def _etugen_dns(value: Any) -> List[Dict[str, Any]]:
    pairs = [(kind, v) for kind, values in value.items() for v in (values if isinstance(values, list) else [values])] if isinstance(value, dict) else \
            [(v.get("type") or v.get("record_type"), v) for v in value if isinstance(v, dict)] if isinstance(value, list) else []
    rows = [_present({"type": str(_flat(kind)).upper(), "name": _etugen_pick(v, "name", "host", "hostname"), "value": _etugen_pick(v, "value", "data", "answer", "target") if isinstance(v, dict) else str(_flat(v)),
                      "observed_at": _etugen_pick(v, *_ETUGEN_HOST["last_seen"]) if isinstance(v, dict) else ""}) for kind, v in pairs]
    return _dt_unique([r for r in rows if r.get("value") and re.fullmatch(r"[A-Z]{1,10}\d?", r.get("type", ""))])[:500]

def _etugen_rows(payload: Any, kind: str = "", depth: int = 0) -> Tuple[List[Tuple[str, Dict[str, Any]]], set, int]:
    """The records of an answer with their kind, the names of fields that were not read, and a stated number of files.

    An object that only wraps a list, or only repeats the address that was asked, is not a record."""
    if isinstance(payload, list):
        parts = [_etugen_rows(item, kind, depth + 1) for item in payload[:1000] if isinstance(item, dict)]
        return [r for p in parts for r in p[0]], set().union(*(p[1] for p in parts)) if parts else set(), max([p[2] for p in parts], default=0)
    if not isinstance(payload, dict) or depth > 4:
        return [], set(), 0
    inner = [k for k in _ETUGEN_LISTS if isinstance(payload.get(k), (list, dict)) and not (k == "host" and depth > 1)]
    rows, unread, total = [], set(), 0
    for name in inner:
        more, missed, count = _etugen_rows(payload[name], _ETUGEN_LISTS[name] or kind, depth + 1)
        rows += more
        unread |= missed
        total = max(total, count)
    own = {k: v for k, v in payload.items() if k not in inner and k not in _ETUGEN_ENVELOPE and v not in (None, "", [], {}, 0, False)}
    unread |= {k for k in own if k not in _ETUGEN_KNOWN}
    is_file = any(own.get(k) for k in _ETUGEN_FILE) or str(own.get("type") or own.get("kind") or "").lower() in {"file", "trashpile"}
    numbers = [_count(payload.get(k)) or 0 for k in (("file_count", "total_files", "total", "count") if kind == "file" or "files" in payload else ("file_count", "total_files"))]
    if is_file:
        rows.append(("file", payload))
    elif set(own) - {"id", "uuid", "threat_id", "host_id", "ip", "address", "type", "kind", "source", "domain", "hostname"} & _ETUGEN_KNOWN:
        rows.append(("host", payload))
    return rows, unread, max([total, *numbers])

def _etugen_host(record: Dict[str, Any]) -> Dict[str, Any]:
    ip = str(_etugen_pick(record, "ip", "address", "host"))
    names = _etugen_names(record, "domain", "hostname", "domains", "hostnames", "host")
    score = _etugen_pick(record, *_ETUGEN_HOST["score"])
    fields = {name: _etugen_pick(record, *paths) for name, paths in _ETUGEN_HOST.items() if name != "score"}
    attack = {}
    for path in _ETUGEN_ATTACK:
        value = _dig(record, path)
        for item in value if isinstance(value, list) else [value] if value else []:
            m = re.search(r"\bT\d{4}(?:\.\d{3})?\b", str(_flat(item.get("id") or item.get("technique_id") or item.get("technique") if isinstance(item, dict) else item)))
            if m and not attack.get(m[0]):
                attack[m[0]] = str(_flat(item.get("name"), 120)) if isinstance(item, dict) else ""
    host = _present({**fields, "ip": ip if is_ip(ip) else "", "names": names, "asn": _as_number(fields["asn"]), "reverse_dns": _etugen_names(record, "rdns", "reverse_dns", "ptr"),
                     "score": score if isinstance(score, (int, float)) else _count(score), **{name: _etugen_words(record, *paths) for name, paths in _ETUGEN_LABELS.items()},
                     "techniques": [_present({"id": i, "name": n}) for i, n in attack.items()], **{name: str(_etugen_pick(record, *paths))[:40] for name, paths in _ETUGEN_LEVELS.items()},
                     "cves": _etugen_cves(record), "references": _etugen_references(record, set(names)),
                     "open_directory": True if any(_dig(record, p) is True for p in _ETUGEN_OPENDIR) else None})  # only the statement, never an address or a file name
    label = host.get("ip") or (names[0] if names else "")
    services = [s for k in ("services", "ports", "open_ports") for s in (_etugen_service(v, label) for v in (record.get(k) if isinstance(record.get(k), list) else [])) if s]
    return {"host": host, "services": services, "registrations": [r for k in ("whois", "whois_history", "whois_snapshots") for r in _etugen_registration(record.get(k))],
            "dns": [r for k in ("dns", "dns_records") for r in _etugen_dns(record.get(k))], "technologies": _etugen_words(record, "technologies")}

def _etugen_merge(rows: List[Dict[str, Any]], key: Any) -> List[Dict[str, Any]]:
    """Joins observations of the same thing. A value that is missing in one is filled from the other, a different value is kept apart."""
    out: List[Dict[str, Any]] = []
    for row in rows:
        same = next((o for o in out if key(o) == key(row) and all(isinstance(v, list) or name in ("first_seen", "last_seen", "observed_at") or o.get(name, v) == v for name, v in row.items())), None)
        if same is None:
            out.append(dict(row))
            continue
        for name, value in row.items():
            if isinstance(value, list):
                same[name] = same.get(name, []) + [v for v in value if v not in same.get(name, [])]
            elif name in same and name in ("first_seen", "last_seen", "observed_at"):
                same[name] = (min if name == "first_seen" else max)(str(same[name]), str(value))
            else:
                same.setdefault(name, value)
    return out

def normalize_etugen(*payloads: Any) -> Dict[str, Any]:
    """Threat hosts and exposed files apart. Names, paths, addresses and contents of exposed files are never kept, only what they were counted as."""
    rows, unread, total = [], set(), 0
    for payload in payloads:
        more, missed, count = _etugen_rows(payload)
        rows, unread, total = rows + more, unread | missed, max(total, count)
    parts = [_etugen_host(record) for kind, record in rows if kind == "host"]
    files = [record for kind, record in rows if kind == "file"]
    kinds, places, times = Counter(), Counter(), []
    for record in files:
        kinds.update(_etugen_words(record, *_ETUGEN_LABELS["classifications"], *_ETUGEN_LABELS["tags"]) or ["Not classified"])
        ip = str(_etugen_pick(record, "ip", "host", "address"))
        places.update([ip] if is_ip(ip) else [])
        times += [str(t) for t in (_etugen_pick(record, *_ETUGEN_HOST["first_seen"]), _etugen_pick(record, *_ETUGEN_HOST["last_seen"])) if t]
    services = _etugen_merge([s for p in parts for s in p["services"]], lambda s: (s.get("host"), s.get("port"), s.get("transport"), s.get("protocol")))
    exposure = _present({"total": total if total > len(files) else len(files) or None, "loaded": len(files) or None, "categories": [{"name": n, "count": c} for n, c in kinds.most_common(40)],
                         "hosts": [{"ip": ip, "count": c} for ip, c in places.most_common(200)], "first_seen": min(times, default=""), "last_seen": max(times, default="")})
    return _present({
        "source": "Etugen", "hosts": _etugen_merge([p["host"] for p in parts if set(p["host"]) - {"ip", "names"}], lambda h: h.get("ip") or tuple(h.get("names", [])))[:500],
        "services": services[:2000], "dns": _dt_unique([r for p in parts for r in p["dns"]])[:1000], "registrations": _dt_unique([r for p in parts for r in p["registrations"]])[:100],
        "technologies": list(dict.fromkeys(t for p in parts for t in p["technologies"])), "exposure": exposure,
        "unread": sorted(k for k in unread if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,30}", str(k)))[:20],
    })

def _etugen_part(path: str, api_key: str, params: Dict[str, Any], target: str) -> Dict[str, Any]:
    def shape(payload):
        normalized = normalize_etugen(payload)
        found = set(normalized) - {"source", "unread"}
        if not found and normalized.get("unread"):
            return {"error": f"Etugen sent an answer that MANTIS cannot read. Unknown fields: {', '.join(normalized['unread'])}.", "error_code": "provider"}
        if not found and isinstance(payload, dict) and payload and not set(payload) & (set(_ETUGEN_LISTS) | _ETUGEN_ENVELOPE | _ETUGEN_KNOWN):
            return _unexpected("Etugen")
        hosts = [record for kind, record in _etugen_rows(payload)[0] if kind == "host"]  # only a threat host has a page under /threats, a file has not
        ids = [(str(record.get("id") or record.get("threat_id") or ""), target in (str(record.get("ip") or ""), str(record.get("domain") or ""), str(record.get("hostname") or ""))) for record in hosts]
        ids = [i for i, own in sorted(ids, key=lambda pair: not pair[1]) if i and (own or not is_ip(target))]
        return {"normalized": normalized, "empty": not found, "threat_id": ids[0] if ids else ""}
    return _etugen_get(path, api_key, params, shape)

def _etugen_result(indicator: str, kind: str, parts: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    base = {"source": "Etugen", "kind": kind, "indicator": indicator}
    failed = {name: part for name, part in parts.items() if part.get("error")}
    good = {name: part for name, part in parts.items() if name not in failed}
    filled = [part["normalized"] for part in good.values() if not part.get("empty")]
    if failed and not filled:  # what the failed part would have said is unknown, so this is not a lookup without records
        return {**base, **next(iter(failed.values())), "section": next(iter(failed)), "sections_without_records": list(good)}
    normalized: Dict[str, Any] = {"source": "Etugen"}
    for part in filled:
        for name, value in part.items():
            normalized[name] = normalized.get(name, []) + value if isinstance(value, list) else value
    if len(filled) > 1:
        for name, key in (("hosts", lambda h: h.get("ip") or tuple(h.get("names", []))), ("services", lambda s: (s.get("host"), s.get("port"), s.get("transport"), s.get("protocol")))):
            normalized.update({name: _etugen_merge(normalized[name], key)} if normalized.get(name) else {})
        for name in ("dns", "registrations"):
            normalized.update({name: _dt_unique(normalized[name])} if normalized.get(name) else {})
        for name in ("technologies", "unread"):
            normalized.update({name: list(dict.fromkeys(normalized[name]))} if normalized.get(name) else {})
    result = {**base, "normalized": normalized, "collected_at": min(p["_collected_at"] for p in good.values()), "cached": all(p.get("_cached") for p in good.values()),
              "provider_errors": [{"section": name, "message": p["error"], **_present({k: p.get(k) for k in ("error_code", "detail", "http_status", "retry_after")})} for name, p in failed.items()], "sections_answered": list(good)}
    if not filled:
        result.update(lookup_status="no_records", message="Etugen answered without findings. An answer that only repeats the indicator is not a finding.")
    return result

def query_etugen(indicator: str, api_key: str) -> Dict[str, Any]:
    """At most two requests. The second reads the threat host that the search found. For an address without one it reads the list of exposed files.

    WHOIS for domains is not requested: https://app.etugen.io/api does not state the name of its parameter."""
    target = normalize_ip(indicator or "") if is_ip(normalize_ip(indicator or "")) else normalize_domain(indicator or "")
    if not target or not (is_ip(target) or is_domain(target)):
        return {"error": "Etugen needs a domain or an IP address.", "error_code": "request"}
    parts = {"search": _etugen_part("/search", api_key, {"q": target}, target)}
    if parts["search"].get("error"):
        return _etugen_result(target, "ip" if is_ip(target) else "domain", parts)
    threat = parts["search"].get("threat_id")
    if threat:
        parts["threat host"] = _etugen_part(f"/threats/{urllib.parse.quote(threat, safe=':')}", api_key, {}, target)
    elif is_ip(target):
        parts["exposure"] = _etugen_part(f"/trashpile/host/{target}", api_key, {}, target)
    return _etugen_result(target, "ip" if is_ip(target) else "domain", parts)

def query_etugen_keyword(keyword: str, api_key: str) -> Dict[str, Any]:
    """One request. The filters of /threats are not documented, and the search covers threat hosts and exposed files."""
    keyword = (keyword or "").strip()[:300]
    return _etugen_result(keyword, "keyword", {"search": _etugen_part("/search", api_key, {"q": keyword}, keyword)}) if keyword else {"error": "Etugen needs a search term.", "error_code": "request"}

def query_etugen_open_dir(target: str, api_key: str) -> Dict[str, Any]:
    """For Infrastructure Hunting: the search, and for an address the list of exposed files."""
    target = (target or "").strip()[:300]
    if not is_ip(target):
        return query_etugen_keyword(target, api_key)
    parts = {"search": _etugen_part("/search", api_key, {"q": target}, target)}
    if not parts["search"].get("error"):
        parts["exposure"] = _etugen_part(f"/trashpile/host/{target}", api_key, {}, target)
    return _etugen_result(target, "ip", parts)


TRIAGE_API_BASE = "https://tria.ge/api/v0"
_TRIAGE_CACHE: Dict[str, Any] = {}
_TRIAGE_TTL = {"search": 3600, "miss": 1800, "report": 43200}
TRIAGE_PRELOAD = 3  # reports that a lookup loads by itself; the others load when the analyst asks

def _triage_headers(api_key: str) -> Dict[str, str]:
    return {"Authorization": f"Bearer {api_key}"}

def _triage_get(path: str, api_key: str, params: Dict[str, Any] = None, timeout: int = 20, label: str = "Triage request") -> Dict[str, Any]:
    try:
        resp = requests.get(f"{TRIAGE_API_BASE}{path}", headers=_triage_headers(api_key), params=params or {}, timeout=timeout)
    except requests.exceptions.Timeout:
        return {"error": f"{label} timeout"}
    except requests.exceptions.RequestException as exc:
        logger.warning("%s failed: %s", label, type(exc).__name__)
        return {"error": "Triage could not be reached (connection failed)"}
    if resp.status_code == 200:
        try:
            body = resp.json()
        except ValueError:
            body = None
        return body if isinstance(body, dict) else {"error": "Triage returned an unexpected response"}
    messages = {400: "Triage rejected the request as invalid (HTTP 400)", 401: "Triage did not accept the API key (HTTP 401)",
                403: "Triage denied access: the account does not cover this request (HTTP 403)",
                404: f"{label} is not available. The analysis can be unfinished, failed or not visible to this account (HTTP 404)", 429: "Triage rate limit reached (HTTP 429)"}
    return {"error": messages.get(resp.status_code, f"Triage provider error (HTTP {resp.status_code})"), "http_status": resp.status_code}

def query_triage_summary(sample_id: str, api_key: str) -> Dict[str, Any]:
    """Fetch the rich summary report for a single Triage sample ID."""
    if not api_key:
        return {"error": "No API Key provided"}
    if not (sample_id or "").strip():
        return {"error": "Missing sample ID"}
    return _triage_get(f"/samples/{urllib.parse.quote(sample_id.strip(), safe='')}/summary", api_key, label="Triage summary")

def query_triage_overview(sample_id: str, api_key: str) -> Dict[str, Any]:
    """Fetch the Overview report (default compact report with config/signatures)."""
    if not api_key:
        return {"error": "No API Key provided"}
    if not (sample_id or "").strip():
        return {"error": "Missing sample ID"}
    return _triage_get(f"/samples/{urllib.parse.quote(sample_id.strip(), safe='')}/overview.json", api_key, label="Triage overview")

def query_triage_static(sample_id: str, api_key: str) -> Dict[str, Any]:
    """Lazy: fetch the static report for a sample."""
    if not api_key:
        return {"error": "No API Key provided"}
    if not (sample_id or "").strip():
        return {"error": "Missing sample ID"}
    return _triage_get(f"/samples/{urllib.parse.quote(sample_id.strip(), safe='')}/reports/static", api_key, timeout=30, label="Triage static report")

def query_triage_behavioral(sample_id: str, task_id: str, api_key: str) -> Dict[str, Any]:
    """Lazy: fetch the full behavioral (triage) report for a single task."""
    if not api_key:
        return {"error": "No API Key provided"}
    if not (sample_id or "").strip():
        return {"error": "Missing sample ID"}
    if not (task_id or "").strip():
        return {"error": "Missing task ID"}
    return _triage_get(
        f"/samples/{urllib.parse.quote(sample_id.strip(), safe='')}/{urllib.parse.quote(task_id.strip(), safe='')}/report_triage.json",
        api_key, timeout=30, label="Triage behavioral report")

def _triage_str_list(values: Any) -> List[str]:
    if not values:
        return []
    if isinstance(values, str):
        return [values] if values.strip() else []
    if isinstance(values, list):
        out = []
        for v in values:
            if isinstance(v, str) and v.strip():
                out.append(v.strip())
            elif isinstance(v, dict):
                for key in ("display_name", "name", "value", "ioc", "url", "domain", "ip"):
                    val = v.get(key)
                    if isinstance(val, str) and val.strip():
                        out.append(val.strip())
                        break
        return list(dict.fromkeys(out))
    return []

_TRIAGE_WITHHELD = re.compile(r"(?i)credential|passw")

def _triage_config(config: Dict[str, Any], withheld: set) -> Dict[str, Any]:
    """Extracted configuration without credentials, which can belong to victims."""
    clean = {}
    for key, value in config.items():
        if _TRIAGE_WITHHELD.search(str(key)):
            if value:
                withheld.add(str(key))
        else:
            clean[key] = value
    return clean

def _triage_tasks(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Tasks as a list with the ID that report addresses need. The documentation shows a list and an object."""
    raw = report.get("tasks")
    pairs = list(raw.items()) if isinstance(raw, dict) else [("", t) for t in raw] if isinstance(raw, list) else []
    sample = report.get("sample") if isinstance(report.get("sample"), dict) else {}
    prefix = str(sample.get("id") or (report.get("sample") if isinstance(report.get("sample"), str) else "") or report.get("_sample_id") or "")
    tasks = []
    for key, task in pairs:
        if isinstance(task, dict):
            name = str(task.get("name") or key or task.get("task_name") or "")
            tasks.append({**task, "id": name[len(prefix) + 1:] if prefix and name.startswith(prefix + "-") else name})
    return tasks

def _triage_number(value: Any) -> Optional[int]:
    return int(value) if isinstance(value, (int, float)) and not isinstance(value, bool) else None

def _triage_signature(sig: Dict[str, Any]) -> Dict[str, Any]:
    indicators = [{k: str(i[k])[:500] for k in ("ioc", "description", "yara_rule", "resource") if i.get(k)} for i in (sig.get("indicators") if isinstance(sig.get("indicators"), list) else [])[:20] if isinstance(i, dict)]
    return {"name": str(sig.get("name") or sig.get("label") or ""), "label": str(sig.get("label") or ""), "score": _triage_number(sig.get("score")), "ttp": _triage_str_list(sig.get("ttp") or sig.get("ttps")),
            "tags": _triage_str_list(sig.get("tags")), "desc": str(sig.get("desc") or "")[:2000], "url": str(sig.get("url") or "")[:500], "yara_rule": str(sig.get("yara_rule") or ""), "indicators": [i for i in indicators if i]}

_UNSAFE_TEXT = re.compile("[\\x00-\\x08\\x0b-\\x1f\\x7f-\\x9f\\u200b-\\u200f\\u202a-\\u202e\\u2060-\\u2069\\ufeff]")

def _triage_ransom_notes(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Ransom notes that Triage extracted. Plain text without control characters; repeated notes are listed once."""
    def clean(value: Any, size: int) -> str:
        return _UNSAFE_TEXT.sub("", value.replace("\r\n", "\n")).strip()[:size] if isinstance(value, str) else ""
    notes: Dict[str, Dict[str, Any]] = {}
    for entry in report.get("extracted") if isinstance(report.get("extracted"), list) else []:
        raw = entry.get("ransom_note") if isinstance(entry, dict) else None
        if not isinstance(raw, dict):
            continue
        text = clean(raw.get("note"), 20000)
        note: Dict[str, Any] = {"family": clean(raw.get("family"), 200), "text": text, "shortened": isinstance(raw.get("note"), str) and len(raw["note"]) > 20000,
                                "path": clean(entry.get("path"), 500) or clean(entry.get("resource"), 500), "tasks": _triage_str_list(entry.get("tasks"))[:20]}
        for name in ("emails", "wallets", "urls", "contact"):
            note[name] = list(dict.fromkeys(filter(None, (clean(v, 500) for v in _triage_str_list(raw.get(name))))))[:50]
        if any(note[k] for k in ("family", "text", "emails", "wallets", "urls", "contact")):
            key = json.dumps([note[k] for k in ("family", "text", "emails", "wallets", "urls", "contact")])
            if key in notes:
                notes[key]["tasks"] = list(dict.fromkeys(notes[key]["tasks"] + note["tasks"]))
            else:
                notes[key] = note
    return list(notes.values())[:20]

def _triage_errors(report: Dict[str, Any]) -> List[Dict[str, str]]:
    return [{"task": str(e.get("task") or ""), "reason": str(e.get("reason") or "")[:500]} if isinstance(e, dict) else {"task": "", "reason": str(e)[:500]}
            for e in (report.get("errors") if isinstance(report.get("errors"), list) else [])[:50] if e]

def normalize_triage_static(report: Dict[str, Any]) -> Dict[str, Any]:
    """The parts of a static report that the details view shows. Archive passwords are left out."""
    if report.get("error"):
        return report
    files = [f for f in (report.get("files") if isinstance(report.get("files"), list) else []) if isinstance(f, dict)]
    names = ("filename", "relpath", "filetype", "mime", "md5", "sha1", "sha256", "sha512", "error")
    analysis = report.get("analysis") if isinstance(report.get("analysis"), dict) else {}
    return {"score": _triage_number(analysis.get("score")), "tags": _triage_str_list(analysis.get("tags")), "reported": str(analysis.get("reported") or ""), "file_count": len(files), "unpack_count": _triage_number(report.get("unpack_count")),
            "files": [{**{n: str(f.get(n) or "")[:500] for n in names}, "size": _triage_number(f.get("filesize")), "tags": _triage_str_list(f.get("tags"))} for f in files[:100]],
            "signatures": [_triage_signature(x) for x in _triage_collect_signatures(report)[:200]], "errors": _triage_errors(report)}

def normalize_triage_behavioral(report: Dict[str, Any]) -> Dict[str, Any]:
    """The parts of a behavioral report that the details view shows."""
    if report.get("error"):
        return report
    analysis = report.get("analysis") if isinstance(report.get("analysis"), dict) else {}
    network = report.get("network") if isinstance(report.get("network"), dict) else {}
    rows = lambda value: [x for x in (value if isinstance(value, list) else []) if isinstance(x, dict)]
    processes, flows, requests_, dumped = rows(report.get("processes")), rows(network.get("flows")), rows(network.get("requests")), rows(report.get("dumped"))
    asked = []
    for item in requests_:
        for kind in ("dns_request", "http_request"):
            part = item.get(kind)
            if isinstance(part, dict):
                value = part.get("url") or part.get("domain") or ", ".join(_triage_str_list(part.get("domains") or part.get("questions")))
                if value:
                    asked.append({"kind": "DNS" if kind == "dns_request" else "HTTP", "method": str(part.get("method") or ""), "value": str(value)[:1000]})
    def command(value: Any) -> str:
        return (" ".join(map(str, value)) if isinstance(value, list) else str(value or ""))[:1000]
    return {**{k: str(analysis.get(k) or "") for k in ("platform", "resource", "backend", "submitted", "reported")}, "score": _triage_number(analysis.get("score")), "tags": _triage_str_list(analysis.get("tags")), "ttps": _triage_str_list(analysis.get("ttp")),
            "process_count": len(processes), "processes": [{"pid": p.get("pid"), "ppid": p.get("ppid"), "image": str(p.get("image") or "")[:500], "cmd": command(p.get("cmd"))} for p in processes[:100]],
            "flow_count": len(flows), "flows": [{k: str(f.get(k) or "")[:300] for k in ("dst", "proto", "domain", "tls_sni", "country", "as_org")} for f in flows[:100]],
            "request_count": len(asked), "requests": asked[:100], "dumped_count": len(dumped), "dumped": [{k: str(d.get(k) or "")[:500] for k in ("name", "path", "kind", "sha256", "md5")} for d in dumped[:100]],
            "signatures": [_triage_signature(x) for x in _triage_collect_signatures(report)[:200]], "errors": _triage_errors(report)}

def _triage_collect_configs(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    configs: List[Dict[str, Any]] = []
    if not isinstance(report, dict):
        return configs
    for section in ("extracted", "targets"):
        items = report.get(section)
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, dict) and isinstance(entry.get("config"), dict):
                    configs.append(entry["config"])
    # summary-shape fallback: tasks[].extracted[].config
    for task in (report.get("tasks") if isinstance(report.get("tasks"), list) else []):
        if not isinstance(task, dict):
            continue
        for ext in (task.get("extracted") if isinstance(task.get("extracted"), list) else []):
            if isinstance(ext, dict) and isinstance(ext.get("config"), dict):
                configs.append(ext["config"])
    return configs

def _triage_collect_signatures(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    sigs: List[Dict[str, Any]] = []
    if not isinstance(report, dict):
        return sigs
    for key in ("signatures",):
        if isinstance(report.get(key), list):
            sigs.extend([s for s in report[key] if isinstance(s, dict)])
    for target in (report.get("targets") if isinstance(report.get("targets"), list) else []):
        if isinstance(target, dict) and isinstance(target.get("signatures"), list):
            sigs.extend([s for s in target["signatures"] if isinstance(s, dict)])
    for task in (report.get("tasks") if isinstance(report.get("tasks"), list) else []):
        if isinstance(task, dict) and isinstance(task.get("signatures"), list):
            sigs.extend([s for s in task["signatures"] if isinstance(s, dict)])
    # de-dupe by name
    seen = set()
    uniq = []
    for s in sigs:
        name = str(s.get("name") or s.get("label") or "")
        if name and name in seen:
            continue
        if name:
            seen.add(name)
        uniq.append(s)
    return uniq

def _triage_collect_ttps(report: Dict[str, Any], signatures: List[Dict[str, Any]]) -> List[str]:
    ttps: List[str] = []
    for sig in signatures:
        for t in (sig.get("ttp") or sig.get("ttps") or []):
            if isinstance(t, str) and t.strip():
                ttps.append(t.strip())
    if isinstance(report, dict):
        for task in (report.get("tasks") if isinstance(report.get("tasks"), list) else []):
            if isinstance(task, dict):
                for t in (task.get("ttp") or []):
                    if isinstance(t, str) and t.strip():
                        ttps.append(t.strip())
    return list(dict.fromkeys(ttps))

def normalize_triage_sample(report: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(report, dict):
        return {}
    report = {**report, "tasks": _triage_tasks(report)}
    withheld: set = set()
    sample = report.get("sample") if isinstance(report.get("sample"), dict) else {}
    analysis = report.get("analysis") if isinstance(report.get("analysis"), dict) else {}
    tasks = report["tasks"]
    targets = [t for t in (report.get("targets") if isinstance(report.get("targets"), list) else []) if isinstance(t, dict)]
    for entry in report.get("extracted") if isinstance(report.get("extracted"), list) else []:
        if isinstance(entry, dict) and entry.get("credentials"):
            withheld.add("credentials")
    configs = [_triage_config(c, withheld) for c in _triage_collect_configs(report)]
    signatures = _triage_collect_signatures(report)
    ttps = _triage_collect_ttps(report, signatures)

    families = _triage_str_list(analysis.get("family"))
    for task in tasks:
        families.extend(_triage_str_list(task.get("families") if isinstance(task, dict) else None))
    for target in (report.get("targets") if isinstance(report.get("targets"), list) else []):
        families.extend(_triage_str_list(target.get("family") if isinstance(target, dict) else None))
    families = list(dict.fromkeys([f for f in families if f]))

    tags = _triage_str_list(analysis.get("tags"))
    for task in tasks:
        if isinstance(task, dict):
            tags.extend(_triage_str_list(task.get("tags")))
    tags = list(dict.fromkeys([t for t in tags if t]))

    scores = [_triage_number(v) for v in [analysis.get("score"), report.get("score"), sample.get("score")] + [t.get("score") for t in tasks]]
    score = max((v for v in scores if v is not None), default=None)  # None: Triage gave no score, for example for an unfinished analysis

    merged_config: Dict[str, Any] = {}
    for cfg in configs:
        for key, val in cfg.items():
            if val in (None, "", [], {}):
                continue
            if key not in merged_config:
                merged_config[key] = val
            elif isinstance(merged_config[key], list) and isinstance(val, list):
                merged_config[key] = list(dict.fromkeys(merged_config[key] + [v for v in val if v not in merged_config[key]]))

    c2_ips, c2_domains, c2_urls = [], [], []
    for cfg in configs:
        for c in (cfg.get("c2") or []):
            if isinstance(c, str) and c.strip():
                c = c.strip()
                if c.startswith("http"):
                    c2_urls.append(c)
                elif is_ip(c.split(":")[0].strip("[]")):
                    c2_ips.append(c)
                else:
                    c2_domains.append(c)
        for u in (cfg.get("urls") or cfg.get("url") or []):
            if isinstance(u, str) and u.strip():
                c2_urls.append(u.strip())
    sample_iocs = sample.get("iocs") if isinstance(sample.get("iocs"), dict) else {}
    c2_ips.extend([x for x in _triage_str_list(sample_iocs.get("ips")) if x not in c2_ips])
    c2_domains.extend([x for x in _triage_str_list(sample_iocs.get("domains")) if x not in c2_domains])
    c2_urls.extend([x for x in _triage_str_list(sample_iocs.get("urls")) if x not in c2_urls])

    extracted_files = []
    for entry in (report.get("extracted") if isinstance(report.get("extracted"), list) else []):
        if not isinstance(entry, dict):
            continue
        extracted_files.append({
            "name": entry.get("dumped_file") or entry.get("path") or entry.get("resource") or "",
            "path": entry.get("path") or "",
            "tasks": entry.get("tasks") or [],
            "md5": entry.get("md5") or "",
            "sha1": entry.get("sha1") or "",
            "sha256": entry.get("sha256") or "",
            "sha512": entry.get("sha512") or "",
            "config_family": (entry.get("config") or {}).get("family", "") if isinstance(entry.get("config"), dict) else "",
        })

    network = {"dns": [], "http": [], "connections": [], "tls": []}
    net = report.get("network") if isinstance(report.get("network"), dict) else {}
    for req in (net.get("requests") if isinstance(net.get("requests"), list) else []):
        if isinstance(req, dict) and (req.get("url") or req.get("domain") or req.get("ip")):
            network["connections"].append(req)

    relationships: List[Dict[str, Any]] = []
    sample_hash = sample.get("sha256") or sample.get("sha1") or sample.get("md5") or sample.get("id") or ""
    for fam in families:
        relationships.append({"source": sample_hash, "relation": "analyzed_as", "target": fam, "target_type": "malware_family"})
    for d in c2_domains:
        relationships.append({"source": sample_hash, "relation": "communicates_with", "target": d, "target_type": "domain"})
    for ip in c2_ips:
        relationships.append({"source": sample_hash, "relation": "communicates_with", "target": ip, "target_type": "ip"})
    for u in c2_urls:
        relationships.append({"source": sample_hash, "relation": "communicates_with", "target": u, "target_type": "url"})
    for f in extracted_files:
        child = f.get("sha256") or f.get("sha1") or f.get("md5") or ""
        if child:
            relationships.append({"source": sample_hash, "relation": "drops", "target": child, "target_type": "hash"})
            relationships.append({"source": sample_hash, "relation": "contains", "target": child, "target_type": "hash"})
    for cfg in configs:
        if isinstance(cfg.get("botnet"), str) and cfg["botnet"].strip():
            relationships.append({"source": sample_hash, "relation": "uses_botnet", "target": cfg["botnet"].strip(), "target_type": "botnet"})
        if isinstance(cfg.get("campaign"), str) and cfg["campaign"].strip():
            relationships.append({"source": sample_hash, "relation": "belongs_to_campaign", "target": cfg["campaign"].strip(), "target_type": "campaign"})
        for w in _triage_str_list(cfg.get("wallet")):
            relationships.append({"source": sample_hash, "relation": "uses_wallet", "target": w, "target_type": "wallet"})
        for m in _triage_str_list(cfg.get("mutex")):
            relationships.append({"source": sample_hash, "relation": "uses_mutex", "target": m, "target_type": "mutex"})
    for t in ttps:
        relationships.append({"source": sample_hash, "relation": "uses_technique", "target": t, "target_type": "attack_id"})

    return {
        "source": "Triage",
        "sample": {
            "id": sample.get("id") or report.get("id") or "",
            "filename": sample.get("target") or sample.get("name") or report.get("target") or "",
            "score": score,
            "status": sample.get("status") or report.get("status") or "",
            "platform": (tasks[0].get("platform") if tasks and isinstance(tasks[0], dict) else "") or sample.get("platform") or "",
            "created": sample.get("created") or sample.get("submitted") or report.get("submitted") or "",
            "completed": sample.get("completed") or "",
            "kind": sample.get("kind") or "",
            "size": _triage_number(sample.get("size")),
            "filetype": str(sample.get("filetype") or ""),
        },
        "hashes": {
            "md5": sample.get("md5") or "",
            "sha1": sample.get("sha1") or "",
            "sha256": sample.get("sha256") or "",
            "sha512": sample.get("sha512") or "",
        },
        "malware": {
            "families": families,
            "tags": tags,
            "botnet": next((c.get("botnet", "") for c in configs if isinstance(c.get("botnet"), str) and c.get("botnet").strip()), ""),
            "campaign": next((c.get("campaign", "") for c in configs if isinstance(c.get("campaign"), str) and c.get("campaign").strip()), ""),
            "version": next((c.get("version", "") for c in configs if c.get("version")), ""),
        },
        "configuration": merged_config,
        "c2": {"ips": list(dict.fromkeys(c2_ips)), "domains": list(dict.fromkeys(c2_domains)), "urls": list(dict.fromkeys(c2_urls))},
        "signatures": [_triage_signature(x) for x in signatures[:200]],
        "signature_count": len(signatures),
        "ttps": ttps,
        "extracted_files": extracted_files,
        "network": network,
        "task_ids": [t["id"] for t in tasks if t["id"]],
        "tasks": [{**{k: str(t.get(k) or "") for k in ("id", "kind", "status", "target", "platform", "resource", "backend", "failure")}, "score": _triage_number(t.get("score")), "tags": _triage_str_list(t.get("tags")), "ttp": _triage_str_list(t.get("ttp"))} for t in tasks[:50]],
        "targets": [{**{k: str(t.get(k) or "") for k in ("target", "filetype", "md5", "sha1", "sha256", "sha512")}, "size": _triage_number(t.get("size")), "score": _triage_number(t.get("score")), "families": _triage_str_list(t.get("family")), "tags": _triage_str_list(t.get("tags")), "tasks": _triage_str_list(t.get("tasks"))} for t in targets[:50]],
        "errors": _triage_errors(report),
        "withheld": sorted(withheld),
        "ransom_notes": _triage_ransom_notes(report),
        "relationships": relationships,
    }

_TRIAGE_ROW = ("id", "status", "kind", "filename", "url", "private", "submitted", "completed")

def query_triage_report(sample_id: str, api_key: str, query: str = "", row: Dict[str, Any] = None) -> Dict[str, Any]:
    """The overview report of one analysis in the normalized form, from the saved answers when possible."""
    row = row or {}
    cache_key = f"triage:v3:{_account(api_key)}:overview:{sample_id}"
    report = _sandbox_saved(_TRIAGE_CACHE, cache_key)
    if not report:
        raw = query_triage_overview(sample_id, api_key)
        if raw.get("error"):
            return raw
        normalized = normalize_triage_sample({**raw, "_sample_id": sample_id})
        if not normalized.get("tasks") and not normalized["hashes"]["sha256"] and normalized["sample"]["score"] is None:
            return {"error": "Triage returned an unexpected response"}
        finished = all(t["status"] in {"", "reported", "failed"} for t in normalized["tasks"])
        report = _sandbox_keep(_TRIAGE_CACHE, cache_key, normalized, _TRIAGE_TTL["report"], private=row.get("private") is not False) if finished else {**normalized, "collected_at": _utc_now()}
    sample = {**report["sample"], "id": sample_id}
    for ours, theirs in (("status", "status"), ("filename", "filename"), ("filename", "url"), ("created", "submitted"), ("completed", "completed"), ("kind", "kind")):
        sample[ours] = sample.get(ours) or row.get(theirs) or ""
    return {**report, "sample": sample, "match": _triage_match(report, query)}

def _triage_match(report: Dict[str, Any], query: str) -> str:
    """Where the searched value is in the report. Empty when the report does not show it."""
    field, _, value = (query or "").partition(":")
    value = value.strip().lower()
    if field in {"md5", "sha1", "sha256", "sha512"} and value:
        if report["hashes"].get(field, "").lower() == value:
            return "submitted file"
        return "file inside the submission" if any(t.get(field, "").lower() == value for t in report["targets"]) else ""
    if field in {"ip", "domain", "url"} and value:
        found = [str(v).lower() for v in report["c2"][field + "s"]]
        return "network indicators of the report" if any(v == value or field == "ip" and v.rsplit(":", 1)[0].strip("[]") == value or field == "domain" and v.split(":")[0] == value for v in found) else ""
    return "malware family" if field == "family" and value in [f.lower() for f in report["malware"]["families"]] else ""

def query_triage(query: str, api_key: str, max_overviews: int = TRIAGE_PRELOAD, offset: str = "") -> Dict[str, Any]:
    """Existing analyses that match a query. The list has no scores, so the first reports are loaded with it."""
    if not (api_key or "").strip():
        return {"error": "No API Key provided"}
    query = (query or "").strip()
    if not query:
        return {"error": "Empty Triage query"}
    cache_key = f"triage:v3:{_account(api_key)}:search:{offset}:{query}"
    cached = _sandbox_saved(_TRIAGE_CACHE, cache_key)
    if cached:
        return cached
    found = _triage_get("/search", api_key, {"query": query, "limit": 50, **({"offset": offset} if offset else {})}, label="Triage search")
    if found.get("error"):
        return found
    if not isinstance(found.get("data"), list) and found.get("data") is not None:
        return {"error": "Triage returned an unexpected response"}
    rows = list({r["id"]: {k: r[k] for k in _TRIAGE_ROW if r.get(k) is not None} for r in found.get("data") or [] if isinstance(r, dict) and r.get("id")}.values())
    if not rows:
        return _sandbox_keep(_TRIAGE_CACHE, cache_key, {"source": "Triage", "lookup_status": "no_records", "note": "Triage has no matching analysis that this account can see.", "query": query, "data": []}, _TRIAGE_TTL["miss"])
    first = [r for r in rows if r.get("status") in {None, "reported"}][:max(0, min(max_overviews, 10))]
    normalized, problem = [], ""
    if first:
        with ThreadPoolExecutor(max_workers=3) as executor:
            for row, report in zip(first, executor.map(lambda r: query_triage_report(r["id"], api_key, query, r), first)):
                if report.get("error"):
                    problem = report["error"]
                    continue
                normalized.append(report)
                row.update({"score": report["sample"]["score"], "family": next(iter(report["malware"]["families"]), "")})
    result: Dict[str, Any] = {"source": "Triage", "query": query, "data": rows, "normalized": normalized, "next": str(found.get("next") or "")}
    if problem:
        result["partial"] = problem
    return _sandbox_keep(_TRIAGE_CACHE, cache_key, result, _TRIAGE_TTL["miss" if problem else "search"], private=any(r.get("private") is not False for r in rows))

def query_triage_ioc(indicator: str, i_type: str, api_key: str) -> Dict[str, Any]:
    """Reverse search: find Triage samples whose config contains a domain/IP/URL."""
    if not api_key:
        return {"error": "No API Key provided"}
    indicator = (indicator or "").strip()
    if not indicator:
        return {"error": "Empty indicator"}
    if i_type == "domain":
        triage_query = f"domain:{normalize_domain(indicator)}"
    elif i_type == "ip":
        triage_query = f"ip:{normalize_ip(indicator)}"
    elif i_type == "url":
        triage_query = indicator.strip()
        if not triage_query.startswith("http"):
            return {"error": "URL must start with http(s)://"}
        triage_query = f"url:{triage_query}"
    else:
        return {"error": f"Unsupported Triage IOC type: {i_type}"}
    return query_triage(triage_query, api_key)

def _refang_raw_ioc(val: str) -> str:
    s = str(val or "").strip()
    s = re.sub(r"\[:\]\s*//|(?:\(:|\{:)\s*//", "://", s)
    s = re.sub(r"\[:\]\s*/|(?:\(:|\{:)\s*/", "/", s)
    s = re.sub(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", ".", s, flags=re.I)
    s = re.sub(r"\[:\]|\(:\)", ":", s)
    s = re.sub(r"\[/\]|\(/\)", "/", s)
    s = re.sub(r"\bhxxps?(?=://)", lambda m: "https" if m.group(0).lower().endswith("s") else "http", s, flags=re.I)
    return s.strip()

def normalize_ip(indicator: str) -> str:
    value = _refang_raw_ioc(indicator)
    if not value:
        return ""
    candidates = [value.strip("[]")]
    try:
        parsed = urllib.parse.urlsplit(value if "://" in value else f"//{value}")
        if parsed.hostname:
            candidates.append(parsed.hostname)
    except ValueError:  # such as an address with an open bracket
        pass
    for candidate in candidates:
        candidate = candidate.strip().strip("[]")
        if "%" in candidate:
            candidate = candidate.split("%", 1)[0]
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
    return ""

def get_ip_version(indicator: str) -> int:
    normalized = normalize_ip(indicator)
    if not normalized:
        return 0
    return ipaddress.ip_address(normalized).version

def get_ip_scope(indicator: str) -> str:
    normalized = normalize_ip(indicator)
    if not normalized:
        return "invalid"
    addr = ipaddress.ip_address(normalized)
    if addr.is_loopback:
        return "loopback"
    if addr.is_link_local:
        return "link_local"
    if addr.is_multicast:
        return "multicast"
    if addr.is_private:
        return "private"
    if addr.is_reserved:
        return "reserved"
    if addr.is_unspecified:
        return "unspecified"
    if addr.is_global:
        return "public"
    return "special"

def is_ip(indicator: str) -> bool:
    try:
        return bool(normalize_ip(indicator))
    except ValueError:
        return False

def is_hash(indicator: str) -> bool:
    return bool(get_hash_type(indicator))

def get_hash_type(indicator: str) -> str:
    indicator = indicator.strip()
    if re.match(r"^[a-fA-F0-9]{32}$", indicator):
        return "md5"
    if re.match(r"^[a-fA-F0-9]{40}$", indicator):
        return "sha1"
    if re.match(r"^[a-fA-F0-9]{64}$", indicator):
        return "sha256"
    if re.match(r"^[a-fA-F0-9]{96}$", indicator):
        return "sha3_384"
    if re.match(r"^[a-fA-F0-9]{128}$", indicator):
        return "sha512"
    return ""

def triage_hash_field(file_hash: str) -> str:
    algo = get_hash_type(file_hash)
    if algo in {"md5", "sha1", "sha256", "sha512"}:
        return algo
    lowered = file_hash.strip().lower()
    if len(lowered) == 32:
        return "md5"
    if len(lowered) == 40:
        return "sha1"
    if len(lowered) == 128:
        return "sha512"
    return "sha256"

def normalize_domain(indicator: str) -> str:
    value = _refang_raw_ioc(indicator).lower().rstrip(".")
    if not value:
        return ""
    try:
        parsed = urllib.parse.urlsplit(value if "://" in value else f"//{value}")
        host = parsed.hostname or value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    except ValueError:
        host = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    
    host = host.strip().lower().rstrip(".")
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host

def normalize_url(indicator: str) -> str:
    value = _refang_raw_ioc(indicator)
    if not value:
        return ""
    try:
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return ""
        hostname = parsed.hostname.rstrip(".")
    except ValueError:
        return ""
        
    try:
        hostname = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        hostname = hostname.lower()
        
    netloc = hostname
    try:
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
    except ValueError:
        return ""
        
    path = parsed.path or "/"
    try:
        return urllib.parse.urlunsplit((parsed.scheme.lower(), netloc, path, parsed.query, parsed.fragment))
    except ValueError:
        return ""

def is_url(indicator: str) -> bool:
    return bool(normalize_url(indicator))

def is_domain(indicator: str) -> bool:
    domain = normalize_domain(indicator)
    if len(domain) > 253 or domain.startswith("-") or domain.endswith("-"):
        return False
    labels = domain.split(".")
    if len(labels) < 2:
        return False
    valid_labels = all(re.match(r"^(?!-)[a-zA-Z0-9-]{1,63}(?<!-)$", label) for label in labels)
    valid_tld = bool(re.match(r"^(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$", labels[-1]))
    return valid_labels and valid_tld

def query_tip_api(path: str, api_key: str, method="GET", json_data=None) -> Dict[str, Any]:
    if not api_key: return {"error": "No API Key provided"}
    url = f"https://tip.kaspersky.com/api{path}"
    headers = {"Authorization": f"Bearer {api_key}"}
    try:
        if method.upper() == "POST":
            resp = requests.post(url, headers=headers, json=json_data, timeout=15)
        else:
            resp = requests.get(url, headers=headers, timeout=15)
        if resp.status_code == 200:
            return resp.json()
        return {"error": f"Status {resp.status_code}"}
    except Exception as e:
        return {"error": _failure(e, "Kaspersky TIP")}

def query_tip(indicator_type: str, indicator: str, api_key: str) -> Dict[str, Any]:
    import ktip_features
    return ktip_features.lookup(indicator_type, indicator, api_key)

def query_tip_actors(api_key: str) -> Dict[str, Any]:
    return query_tip_api("/v2/actor-profiles?count=1000", api_key)

def query_tip_actor_profile(actor_id: str, api_key: str) -> Dict[str, Any]:
    return query_tip_api(f"/v2/actor-profiles/{actor_id}", api_key)

def query_tip_actor_samples(actor_id: str, api_key: str) -> Dict[str, Any]:
    return query_tip_api(f"/v2/actor-profiles/{actor_id}/related-samples?count=100", api_key)

DNSDUMPSTER_API_BASE = "https://api.dnsdumpster.com"
# Stored records only (https://dnsdumpster.com/developer/). The scanners of the operator are not reachable from here.
DNSDUMPSTER_READ_PATHS = re.compile(r"^/(domain/[a-z0-9._-]{1,253}|banners/[0-9a-f.:]{3,45}/\d{1,3})$", re.I)
_DNSDUMPSTER_CACHE: Dict[str, Any] = {}
_DNSDUMPSTER_MAPS: Dict[str, Any] = {}
_DNSDUMPSTER_CACHE_TTL = {"hit": 21600, "empty": 3600, "map": 21600}
_DNSDUMPSTER_INTERVAL = 2.0  # documented: one request in 2 seconds
_DNSDUMPSTER_MAP_BYTES = 4 * 1024 * 1024
_DNSDUMPSTER_IMAGES = ((b"\x89PNG\r\n\x1a\n", "image/png"), (b"\xff\xd8\xff", "image/jpeg"), (b"GIF87a", "image/gif"), (b"GIF89a", "image/gif"))

def _dnsdumpster_get(path: str, api_key: str, params: Dict[str, Any], shape: Any, store: Dict[str, Any] = None, ttl: str = "hit") -> Dict[str, Any]:
    """One request to an allowed address. `shape(payload)` maps the answer before anything is stored."""
    if not DNSDUMPSTER_READ_PATHS.match(path):
        return {"error": "DNSDumpster was not queried, because this address is not one of its stored records.", "error_code": "request"}
    key = _provider_key("dnsdumpster", api_key)

    def read(resp, payload):
        if resp.status_code == 404:
            return {"error": "DNSDumpster answered with HTTP 404. It does not document whether this means that there is no record.", "error_code": "unclear", "http_status": 404}
        if resp.status_code != 200 or isinstance(payload, dict) and payload.get("error"):
            return _access_error("DNSDumpster", resp.status_code, payload, key, _retry_after(resp))
        if not isinstance(payload, (dict, list)):
            return _unreadable("DNSDumpster")

    return _provider_request("dnsdumpster", "DNSDumpster", api_key, _DNSDUMPSTER_CACHE if store is None else store, json.dumps([path, params], sort_keys=True), _DNSDUMPSTER_INTERVAL,
                             lambda key: requests.get(f"{DNSDUMPSTER_API_BASE}{path}", headers={"X-API-Key": key, "Accept": "application/json"}, params=params, timeout=25),
                             read, lambda payload: _DNSDUMPSTER_CACHE_TTL["empty" if payload.get("empty") else ttl], shape)

def _dnsdumpster_texts(value: Any, most: int) -> List[str]:
    return list(dict.fromkeys(str(t) for t in (_flat(v) for v in (value if isinstance(value, list) else [value])) if t != ""))[:most]

def _dnsdumpster_banner(entry: Dict[str, Any]) -> Dict[str, Any]:
    """What DNSDumpster collected earlier from the web servers of an address."""
    banners = entry["banners"] if isinstance(entry.get("banners"), dict) else entry
    out = {}
    for name in ("http", "https"):
        page = banners.get(name) if isinstance(banners.get(name), dict) else {}
        out[name] = _present({"server": str(_flat(page.get("server"))), "title": str(_flat(page.get("title"))), "apps": _dnsdumpster_texts(page.get("apps"), 20),
                              "cn": str(_flat(page.get("cn"))), "issuer": str(_flat(page.get("o") or page.get("issuer"))) if name == "https" else "",
                              "sans": _dnsdumpster_texts(page.get("alt_n") or page.get("sans"), 200)})
    return _present(out)

def _dnsdumpster_address(entry: Any) -> Dict[str, Any]:
    entry = entry if isinstance(entry, dict) else {}
    nested = entry.get("banners") if isinstance(entry.get("banners"), dict) else {}
    ip = str(_flat(entry.get("ip") or nested.get("ip") or entry.get("address")))
    if not is_ip(ip):
        return {}
    return _present({"ip": ip, "ptr": str(_flat(entry.get("ptr"))), "asn": _as_number(entry.get("asn")), "asn_name": str(_flat(entry.get("asn_name"))),
                     "asn_range": str(_flat(entry.get("asn_range"))), "country": str(_flat(entry.get("country"))), "country_code": str(_flat(entry.get("country_code"))),
                     "banner": _dnsdumpster_banner(entry)})

def normalize_dnsdumpster_domain(raw: Dict[str, Any], domain: str, page: int = 1) -> Dict[str, Any]:
    """Records and addresses apart, so that the network of an address is kept once. Values that differ are all kept."""
    records: Dict[Any, Dict[str, Any]] = {}
    addresses: Dict[str, Dict[str, Any]] = {}
    unread = 0
    for name in ("a", "aaaa", "cname", "mx", "ns"):
        for entry in raw.get(name) if isinstance(raw.get(name), list) else []:
            entry = entry if isinstance(entry, dict) else {}
            host = str(_flat(entry.get("host") or entry.get("hostname")))
            priority = _count(next((entry[k] for k in ("priority", "preference") if entry.get(k) is not None), None))
            if name == "mx" and (m := re.fullmatch(r"(\d{1,5})\s+(\S+)", host)):
                priority, host = int(m[1]), m[2]
            host, target = host.rstrip("."), str(_flat(entry.get("target") or entry.get("cname") or entry.get("alias") or entry.get("value"))).rstrip(".")
            found = [a for a in (_dnsdumpster_address(x) for x in (entry.get("ips") if isinstance(entry.get("ips"), list) else [])) if a]
            if not host and not found:
                unread += 1
                continue
            record = records.setdefault((name, host, target, priority), {"type": name.upper(), "hostname": host, "ips": [], **_present({"target": target, "priority": priority})})
            for item in found:
                banner = item.pop("banner", None)
                if item["ip"] not in record["ips"]:
                    record["ips"].append(item["ip"])
                kept = addresses.setdefault(item["ip"], {"ip": item["ip"], "hostnames": [], "banners": []})
                if host and host not in kept["hostnames"]:
                    kept["hostnames"].append(host)
                for key, value in item.items():
                    if kept.setdefault(key, value) != value and value not in kept.setdefault("other", {}).setdefault(key, []):
                        kept["other"][key].append(value)
                if banner:
                    same = next((b for b in kept["banners"] if {k: v for k, v in b.items() if k != "hostnames"} == banner), None)
                    if same is None:
                        same = {**banner, "hostnames": []}
                        kept["banners"].append(same)
                    if host and host not in same["hostnames"]:
                        same["hostnames"].append(host)
    texts = [str(_flat(item if not isinstance(item, dict) else item.get("txt") or item.get("text") or item.get("value"), 8000)) for item in (raw.get("txt") if isinstance(raw.get("txt"), list) else [])]
    total = _count(raw.get("total_a_recs"))
    loaded = len(raw["a"]) if isinstance(raw.get("a"), list) else 0
    # DNSDumpster states a total for A records only.
    return {"source": "DNSDumpster", "kind": "domain", "domain": domain, "page": page, "records": list(records.values()), "addresses": [_present(a) for a in addresses.values()],
            "txt": list(dict.fromkeys(t for t in texts if t))[:500], "loaded_a": loaded, "total_a": total, "unread": unread}

def query_dnsdumpster(domain: str, api_key: str, page: int = 1) -> Dict[str, Any]:
    """Exactly one request. Later pages are never loaded on their own."""
    domain = normalize_domain(domain or "")
    if not domain or not is_domain(domain):
        return {"error": "DNSDumpster requires a valid domain (not an IP/URL/hash).", "error_code": "request"}
    try:
        page = max(1, min(int(page or 1), 50))
    except (TypeError, ValueError):
        page = 1

    def shape(payload):
        if not isinstance(payload, dict) or not any(isinstance(payload.get(k), list) for k in ("a", "aaaa", "cname", "mx", "ns", "txt")):
            return _unexpected("DNSDumpster")
        normalized = normalize_dnsdumpster_domain(payload, domain, page)
        if normalized["unread"] and not normalized["records"]:
            return _unexpected("DNSDumpster")
        return {"normalized": normalized, "empty": not normalized["records"] and not normalized["txt"]}

    answer = _dnsdumpster_get(f"/domain/{domain}", api_key, {"page": page} if page > 1 else {}, shape)
    if answer.get("error"):
        return answer
    normalized = answer["normalized"]
    return {"source": "DNSDumpster", "kind": "domain", "domain": domain, "page": page, "normalized": normalized,
            "limited": normalized["total_a"] is not None and normalized["loaded_a"] < normalized["total_a"], "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached")),
            **({"lookup_status": "no_records"} if answer.get("empty") else {})}

def query_dnsdumpster_map(domain: str, api_key: str) -> Dict[str, Any]:
    """The domain map as an image. Loaded on request only, and only a real image of a limited size is passed on."""
    domain = normalize_domain(domain or "")
    if not domain or not is_domain(domain):
        return {"error": "DNSDumpster requires a valid domain (not an IP/URL/hash).", "error_code": "request"}

    def shape(payload):
        blob = payload.get("map") if isinstance(payload, dict) else None
        if not isinstance(blob, str) or not blob:
            return {"error": "DNSDumpster sent no domain map. The map needs a Plus membership.", "error_code": "plan"}
        blob = re.sub(r"\s+", "", blob.split(",", 1)[1] if blob.startswith("data:") and "," in blob else blob)
        if len(blob) > _DNSDUMPSTER_MAP_BYTES * 4 // 3 + 4:
            return {"error": "The domain map of DNSDumpster is larger than 4 MB and was not loaded.", "error_code": "provider"}
        try:
            data = base64.b64decode(blob, validate=True)
        except ValueError:
            return _unreadable("DNSDumpster")
        kind = next((mime for magic, mime in _DNSDUMPSTER_IMAGES if data.startswith(magic)), "image/webp" if data[:4] == b"RIFF" and data[8:12] == b"WEBP" else "")
        return {"map": blob, "mime": kind} if kind else {"error": "DNSDumpster sent a domain map that is not a known image. It was not shown.", "error_code": "provider"}

    answer = _dnsdumpster_get(f"/domain/{domain}", api_key, {"map": 1}, shape, _DNSDUMPSTER_MAPS, "map")
    with _PROVIDER_CACHE_LOCK:  # maps are large, so only a few stay in memory
        for name in [n for n in _DNSDUMPSTER_MAPS if not n.endswith(":pause")][:-8]:
            del _DNSDUMPSTER_MAPS[name]
    if answer.get("error"):
        return answer
    return {"source": "DNSDumpster", "domain": domain, "map": answer["map"], "mime": answer["mime"], "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached"))}

def query_dnsdumpster_banners(cidr: str, api_key: str) -> Dict[str, Any]:
    """Saved banners of a network for Infra Search. A network that is too large is refused and never split."""
    try:
        network = ipaddress.ip_network((cidr or "").strip(), strict=False)
    except ValueError:
        return {"error": "DNSDumpster banners require valid CIDR notation (e.g. 192.0.2.0/24).", "error_code": "request"}
    if network.num_addresses > 256:
        return {"error": "CIDR too large for DNSDumpster (max ~256 hosts per query); narrow the range instead of splitting it.", "error_code": "request"}

    def shape(payload):
        rows = payload if isinstance(payload, list) else payload.get("data")
        if not isinstance(rows, list):
            return _unexpected("DNSDumpster")
        hosts = []
        for entry in rows:
            entry = entry if isinstance(entry, dict) else {}
            address = _dnsdumpster_address({"ip": entry.get("host"), **{k: v for k, v in entry.items() if v}})
            if address:
                name = str(_flat(entry.get("hostname") or entry.get("host")))
                hosts.append({**address, **_present({"port": _count(entry.get("port")), "protocol": str(_flat(entry.get("protocol") or entry.get("scheme"))), "hostname": "" if is_ip(name) else name,
                                                     "server": str(_flat(entry.get("server"))), "title": str(_flat(entry.get("title")))})})
        hosts = _dt_unique(hosts)
        return {"normalized": {"source": "DNSDumpster", "kind": "banners", "cidr": str(network), "hosts": hosts}, "empty": not hosts} if hosts or not rows else _unexpected("DNSDumpster")

    answer = _dnsdumpster_get(f"/banners/{network}", api_key, {}, shape)
    if answer.get("error"):
        return answer
    return {"source": "DNSDumpster", "kind": "banners", "cidr": str(network), "normalized": answer["normalized"], "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached")),
            **({"lookup_status": "no_records"} if answer.get("empty") else {})}


def _query_reputation_feeds(value: str, kind: str, tip_key: str = "") -> Dict[str, Any]:
    """Local copies of the reputation feeds. Nothing is requested from the feed publishers."""
    try:
        import feed_intel
        return feed_intel.lookup(value, kind, tip_key=tip_key)
    except Exception:
        logging.getLogger("mantis.feeds").exception("Reputation feed lookup failed")
        return {"error": "The local reputation feed database could not be read."}


def _query_c2_exposure(value: str, value_type: str) -> Dict[str, Any]:
    import exposure_monitor
    return _local("C2 & Attack Tool Exposure", {"matches": []}, lambda: exposure_monitor.lookup(value, value_type))


def query_offensive_ai_intel(value: str, value_type: str = "") -> Dict[str, Any]:
    """Targeted lookup in the synchronized Offensive AI Intelligence cache."""
    import offensive_ai_intel
    return _local("AOF Intelligence", {"matches": []}, lambda: offensive_ai_intel.lookup(value, value_type))


def query_netapi_ip(ip: str, api_key: str = "") -> Dict[str, Any]:
    import netapi_service
    return netapi_service.enrich_ip(ip, token=api_key)


def query_netapi_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    import netapi_service
    return netapi_service.enrich_domain(domain, token=api_key)


def query_netapi_url(url: str, api_key: str = "") -> Dict[str, Any]:
    import netapi_service
    return netapi_service.enrich_url(url, token=api_key)


def query_netapi_keyword(keyword: str, api_key: str = "", days: int = 7, match: str = "contains", tld: str = "", limit: int = 50) -> Dict[str, Any]:
    import netapi_service
    return netapi_service.search_new_domains(keyword, days=days, match=match, tld=tld, limit=limit, token=api_key)


def do_domain_intel(domain: str, vt_key: str = "", abusech_key: str = "", otx_key: str = "", tip_key: str = "", rwlive_key: str = "", triage_key: str = "", ha_key: str = "", silentpush_key: str = "", driftnet_key: str = "", urlscan_key: str = "", shodan_key: str = "", censys_key: str = "", etugen_key: str = "", pulsedive_key: str = "", fofa_key: str = "", validin_key: str = "", netlas_key: str = "", zoomeye_key: str = "", github_key: str = "", dnsdumpster_key: str = "", leakix_key: str = "", phishstats_key: str = "", misp_url: str = "", misp_key: str = "", misp_verify_ssl: Any = None, sources: list = None, threatcluster_key: str = "", netapi_key: str = "") -> Dict[str, Any]:
    requested_sources = [s for s in (sources or []) if s]
    provider_keys = {name: value for name, value in locals().items() if name.endswith("_key")}
    sources = _allowed_sources("domain", sources)
    inc = (lambda s: s in sources)
    domain = normalize_domain(domain)
    started_at = time.perf_counter()
    res = {"indicator": domain, "type": "domain"}

    with ThreadPoolExecutor(max_workers=24) as executor:
        futures = {}
        if inc("tip"): futures["tip"] = executor.submit(query_tip, 'domain', domain, tip_key)
        if inc("virustotal"): futures["virustotal"] = executor.submit(query_vt, domain, 'domain', vt_key)
        if inc("threatcluster") and threatcluster_key: futures["threatcluster"] = executor.submit(query_threatcluster, domain, threatcluster_key, "domain")
        if inc("threatfox"): futures["threatfox"] = executor.submit(query_threatfox, domain, abusech_key)
        if inc("alienvault"): futures["alienvault"] = executor.submit(query_otx, domain, 'domain', otx_key)
        if inc("silentpush"): futures["silentpush"] = executor.submit(_for_caller(query_silent_push), domain, 'domain', silentpush_key)
        if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet), domain, 'domain', driftnet_key)
        if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan), domain, 'domain', urlscan_key)
        if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), domain, 'domain', censys_key)
        if inc("etugen"): futures["etugen"] = executor.submit(_for_caller(query_etugen), domain, etugen_key)
        if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive, domain, pulsedive_key)
        if inc("validin"): futures["validin"] = executor.submit(_for_caller(query_validin_domain), domain, validin_key)
        if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), domain, "domain", netlas_key)
        if inc("zoomeye"): futures["zoomeye"] = executor.submit(_for_caller(query_zoomeye_domain), domain, zoomeye_key)
        if inc("archive"): futures["archive"] = executor.submit(_for_caller(query_archive_cdx), domain, "domain")
        if inc("rss_intel"): futures["rss_intel"] = executor.submit(query_local_rss, domain)
        if inc("reputation_feeds"): futures["reputation_feeds"] = executor.submit(_query_reputation_feeds, domain, "domain", tip_key)
        if inc("offensive_ai_intel"): futures["offensive_ai_intel"] = executor.submit(query_offensive_ai_intel, domain, "domain")
        if inc("c2_exposure"): futures["c2_exposure"] = executor.submit(_query_c2_exposure, domain, "domain")
        if inc("cti_articles"): futures["cti_mentions"] = executor.submit(_query_cti_mentions, "domain", domain)
        if inc("x_monitor"): futures["x_monitor"] = executor.submit(_query_x_monitor_keyword, domain)
        if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, domain)
        if inc("crtsh"): futures["crtsh"] = executor.submit(query_crtsh, domain)
        if inc("leakix"): futures["leakix"] = executor.submit(_for_caller(query_leakix_domain), domain, leakix_key)
        if inc("phishstats"): futures["phishstats"] = executor.submit(_for_caller(query_phishstats_domain), domain, phishstats_key)
        if inc("misp"): futures["misp"] = executor.submit(query_misp_ioc, domain, "domain", misp_url, misp_key, misp_verify_ssl)
        if inc("openphish"): futures["openphish"] = executor.submit(_query_openphish_domain, domain)
        if inc("commoncrawl"): futures["commoncrawl"] = executor.submit(_for_caller(query_commoncrawl), domain)
        if inc("tweetfeed"): futures["tweetfeed"] = executor.submit(query_tweetfeed_ioc, domain)
        if inc("sans"): futures["sans"] = executor.submit(query_sans_domain, domain)
        if inc("dnsdumpster"): futures["dnsdumpster"] = executor.submit(_for_caller(query_dnsdumpster), domain, dnsdumpster_key)
        if inc("orkl"): futures["orkl"] = executor.submit(query_orkl_exact, domain)
        if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_ha_domain, domain, ha_key)
        if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_victims, domain, rwlive_key)
        if inc("triage"): futures["triage"] = executor.submit(query_triage_ioc, domain, "domain", triage_key)
        if inc("netapi"): futures["netapi"] = executor.submit(query_netapi_domain, domain, netapi_key)
        res.update(_collect_futures(futures))

    res["sources_queried"] = [key for key in res.keys() if key not in {"indicator", "type", "sources_queried", "duration_ms"}]
    _note_unqueried(res, "domain", requested_sources, futures, provider_keys)
    res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
    return res

def query_threatcluster(value: str, api_key: str, indicator_type: str = "") -> Dict[str, Any]:
    """Clusters of ThreatCluster that mention one IP address, domain or hash. Each analyst uses an own key (see threatcluster_client)."""
    from threatcluster_client import lookup_ioc
    return lookup_ioc(value, api_key, indicator_type)

def _threatcluster_account(api_key: str = "") -> Dict[str, Any]:
    from threatcluster_client import key_status
    return key_status(api_key)

def do_ip_intel(ip: str, vt_key: str = "", abusech_key: str = "", otx_key: str = "", tip_key: str = "", threatbook_key: str = "", triage_key: str = "", ha_key: str = "", silentpush_key: str = "", driftnet_key: str = "", urlscan_key: str = "", shodan_key: str = "", censys_key: str = "", etugen_key: str = "", pulsedive_key: str = "", fofa_key: str = "", validin_key: str = "", netlas_key: str = "", zoomeye_key: str = "", github_key: str = "", abuseipdb_key: str = "", greynoise_key: str = "", leakix_key: str = "", phishstats_key: str = "", misp_url: str = "", misp_key: str = "", misp_verify_ssl: Any = None, sources: list = None, threatcluster_key: str = "", netapi_key: str = "") -> Dict[str, Any]:
    requested_sources = [s for s in (sources or []) if s]
    provider_keys = {name: value for name, value in locals().items() if name.endswith("_key")}
    sources = _allowed_sources("ip", sources)
    inc = (lambda s: s in sources)
    ip = normalize_ip(ip)
    ip_version = get_ip_version(ip)
    started_at = time.perf_counter()
    res = {"indicator": ip, "type": "ip", "ip_version": ip_version, "ip_scope": get_ip_scope(ip)}

    with ThreadPoolExecutor(max_workers=24) as executor:
        futures = {}
        if inc("tip"): futures["tip"] = executor.submit(query_tip, 'ip', ip, tip_key)
        if inc("virustotal"): futures["virustotal"] = executor.submit(query_vt, ip, 'ip', vt_key)
        if inc("threatfox"): futures["threatfox"] = executor.submit(query_threatfox, ip, abusech_key)
        if inc("alienvault"): futures["alienvault"] = executor.submit(query_otx, ip, 'IPv6' if ip_version == 6 else 'IPv4', otx_key)
        if inc("threatbook"): futures["threatbook"] = executor.submit(query_threatbook_ip, ip, threatbook_key)
        if inc("silentpush"): futures["silentpush"] = executor.submit(_for_caller(query_silent_push), ip, 'ip', silentpush_key)
        if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet), ip, 'ip', driftnet_key)
        if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan), ip, 'ip', urlscan_key)
        if inc("shodan"): futures["shodan"] = executor.submit(_for_caller(query_shodan), ip, shodan_key)
        if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), ip, 'ip', censys_key)
        if inc("etugen"): futures["etugen"] = executor.submit(_for_caller(query_etugen), ip, etugen_key)
        if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive, ip, pulsedive_key)
        if inc("validin"): futures["validin"] = executor.submit(_for_caller(query_validin_ip), ip, validin_key)
        if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), ip, "ip", netlas_key)
        if inc("zoomeye"): futures["zoomeye"] = executor.submit(_for_caller(query_zoomeye_ip), ip, zoomeye_key)
        if inc("rss_intel"): futures["rss_intel"] = executor.submit(query_local_rss, ip)
        if inc("reputation_feeds"): futures["reputation_feeds"] = executor.submit(_query_reputation_feeds, ip, "ip", tip_key)
        if inc("offensive_ai_intel"): futures["offensive_ai_intel"] = executor.submit(query_offensive_ai_intel, ip, "ip")
        if inc("c2_exposure"): futures["c2_exposure"] = executor.submit(_query_c2_exposure, ip, "ip")
        if inc("cti_articles"): futures["cti_mentions"] = executor.submit(_query_cti_mentions, "ip", ip)
        if inc("x_monitor"): futures["x_monitor"] = executor.submit(_query_x_monitor_keyword, ip)
        if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, ip)
        if inc("greynoise"): futures["greynoise"] = executor.submit(query_greynoise, ip, greynoise_key)
        if inc("ripe"): futures["ripe"] = executor.submit(query_ripe_network, ip)
        if inc("leakix"): futures["leakix"] = executor.submit(_for_caller(query_leakix_host), ip, leakix_key)
        if inc("phishstats"): futures["phishstats"] = executor.submit(_for_caller(query_phishstats_ip), ip, phishstats_key)
        if inc("misp"): futures["misp"] = executor.submit(query_misp_ioc, ip, "ip", misp_url, misp_key, misp_verify_ssl)
        if inc("sans"): futures["sans"] = executor.submit(query_sans_ip, ip)
        if inc("tweetfeed"): futures["tweetfeed"] = executor.submit(query_tweetfeed_ioc, ip)
        if inc("abuseipdb") and abuseipdb_key: futures["abuseipdb"] = executor.submit(query_abuseipdb, ip, abuseipdb_key)
        if inc("threatcluster") and threatcluster_key: futures["threatcluster"] = executor.submit(query_threatcluster, ip, threatcluster_key, "ip")
        if inc("orkl"): futures["orkl"] = executor.submit(query_orkl_exact, ip)
        if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_ha_ip, ip, ha_key)
        if inc("triage"): futures["triage"] = executor.submit(query_triage_ioc, ip, "ip", triage_key)
        if inc("netapi") and ip_version == 4: futures["netapi"] = executor.submit(query_netapi_ip, ip, netapi_key)
        res.update(_collect_futures(futures))
        # CIRCL SSL rides along with the PDNS card (one UI card per provider).
        if isinstance(res.get("circl_ssl"), dict) and "error" not in res["circl_ssl"]:
            base = res.get("circl") if isinstance(res.get("circl"), dict) else {}
            if "error" not in base:
                base = dict(base)
                base["ssl_certificates"] = res["circl_ssl"].get("certificates", [])
                res["circl"] = base
        if "circl_ssl" in res:
            del res["circl_ssl"]

    res["sources_queried"] = [key for key in res.keys() if key not in {"indicator", "type", "ip_version", "ip_scope", "sources_queried", "duration_ms"}]
    _note_unqueried(res, "ip", requested_sources, futures, provider_keys)
    res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
    return res

def do_url_intel(url: str, vt_key: str = "", abusech_key: str = "", otx_key: str = "", tip_key: str = "", triage_key: str = "", ha_key: str = "", silentpush_key: str = "", urlscan_key: str = "", pulsedive_key: str = "", github_key: str = "", phishstats_key: str = "", misp_url: str = "", misp_key: str = "", misp_verify_ssl: Any = None, sources: list = None, netapi_key: str = "") -> Dict[str, Any]:
    requested_sources = [s for s in (sources or []) if s]
    provider_keys = {name: value for name, value in locals().items() if name.endswith("_key")}
    sources = _allowed_sources("url", sources)
    inc = (lambda s: s in sources)
    url = normalize_url(url)
    started_at = time.perf_counter()
    res = {"indicator": url, "type": "url"}

    with ThreadPoolExecutor(max_workers=16) as executor:
        futures = {}
        if inc("offensive_ai_intel"): futures["offensive_ai_intel"] = executor.submit(query_offensive_ai_intel, url, "url")
        if inc("reputation_feeds"): futures["reputation_feeds"] = executor.submit(_query_reputation_feeds, url, "url", tip_key)
        if inc("virustotal"): futures["virustotal"] = executor.submit(query_vt, url, "url", vt_key)
        if inc("threatfox"): futures["threatfox"] = executor.submit(query_threatfox, url, abusech_key)
        if inc("alienvault"): futures["alienvault"] = executor.submit(query_otx, url, "url", otx_key)
        if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan), url, "url", urlscan_key)
        if inc("tip"): futures["tip"] = executor.submit(query_tip, "url", url, tip_key)
        if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_ha_url, url, ha_key)
        if inc("triage"): futures["triage"] = executor.submit(query_triage_ioc, url, "url", triage_key)
        if inc("orkl"): futures["orkl"] = executor.submit(query_orkl_exact, url)
        if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive, url, pulsedive_key)
        if inc("archive"): futures["archive"] = executor.submit(_for_caller(query_archive_cdx), url, "url")
        if inc("github"): futures["github"] = executor.submit(query_github_search, url, "url", github_key)
        if inc("rss_intel"): futures["rss_intel"] = executor.submit(query_local_rss, url)
        if inc("cti_articles"): futures["cti_mentions"] = executor.submit(_query_cti_mentions, "url", url)
        if inc("x_monitor"): futures["x_monitor"] = executor.submit(_query_x_monitor_keyword, url)
        if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, url)
        if inc("urlhaus") and abusech_key: futures["urlhaus"] = executor.submit(_for_caller(query_urlhaus_url), url, abusech_key)
        if inc("phishstats"): futures["phishstats"] = executor.submit(_for_caller(query_phishstats_url), url, phishstats_key)
        if inc("misp"): futures["misp"] = executor.submit(query_misp_ioc, url, "url", misp_url, misp_key, misp_verify_ssl)
        if inc("openphish"): futures["openphish"] = executor.submit(_query_openphish_url, url)
        if inc("tweetfeed"): futures["tweetfeed"] = executor.submit(query_tweetfeed_ioc, url)
        if inc("netapi"): futures["netapi"] = executor.submit(query_netapi_url, url, netapi_key)
        res.update(_collect_futures(futures))

    res["sources_queried"] = [key for key in res.keys() if key not in {"indicator", "type", "sources_queried", "duration_ms"}]
    _note_unqueried(res, "url", requested_sources, futures, provider_keys)
    res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
    return res

def do_infra_intel(indicator: str, silentpush_key: str = "", driftnet_key: str = "", shodan_key: str = "", censys_key: str = "", etugen_key: str = "", pulsedive_key: str = "", fofa_key: str = "", validin_key: str = "", ha_key: str = "", abuseipdb_key: str = "", urlscan_key: str = "", dnsdumpster_key: str = "", greynoise_key: str = "", netlas_key: str = "", vt_key: str = "", sources: list = None, netapi_key: str = "", compact: bool = False) -> Dict[str, Any]:
    """`compact` leaves out requests whose answers Infra Search does not use."""
    slim = {"compact": True} if compact else {}
    requested_sources = [s for s in (sources or []) if s]
    provider_keys = {name: value for name, value in locals().items() if name.endswith("_key")}
    sources = _allowed_sources("infra", sources)
    inc = (lambda s: s in sources)
    raw_indicator = (indicator or "").strip()
    domain_candidate = normalize_domain(raw_indicator)
    ip_candidate = normalize_ip(raw_indicator)
    cidr_candidate = ""
    try:
        parsed = ipaddress.ip_network(raw_indicator, strict=False)
        # Only explicit CIDR notation (not bare IPs) takes the block path.
        if "/" in raw_indicator:
            cidr_candidate = str(parsed)
    except ValueError:
        cidr_candidate = ""
    if cidr_candidate:
        query_type = "cidr"
        query_value = cidr_candidate
    elif re.fullmatch(r"(?i)AS\d{1,10}", raw_indicator):
        query_type = "asn"
        query_value = raw_indicator.upper()
        if not query_value.startswith("AS"):
            query_value = "AS" + query_value
    elif is_ip(ip_candidate):
        query_type = "ip"
        query_value = ip_candidate
    elif ":" not in raw_indicator and is_domain(domain_candidate):
        query_type = "domain"
        query_value = domain_candidate
    else:
        query_type = "keyword"
        query_value = raw_indicator

    started_at = time.perf_counter()
    res = {"indicator": query_value, "type": "infra", "infra_query_type": query_type}

    with ThreadPoolExecutor(max_workers=16) as executor:
        futures = {}
        if inc("offensive_ai_intel"): futures["offensive_ai_intel"] = executor.submit(query_offensive_ai_intel, query_value, query_type)
        if query_type == "cidr":
            if inc("abuseipdb") and abuseipdb_key: futures["abuseipdb"] = executor.submit(_for_caller(query_abuseipdb_check_block), query_value, abuseipdb_key)
            if inc("dnsdumpster"): futures["dnsdumpster"] = executor.submit(_for_caller(query_dnsdumpster_banners), query_value, dnsdumpster_key)
            if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet), query_value, "ip", driftnet_key)
            if inc("shodan"): futures["shodan"] = executor.submit(_for_caller(query_shodan_search), query_value, shodan_key, query_type="cidr")
            if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), query_value, "cidr", censys_key)
            if inc("fofa"): futures["fofa"] = executor.submit(_for_caller(query_fofa), query_value, fofa_key, query_type="cidr")
            if inc("validin"): futures["validin"] = executor.submit(_for_caller(query_validin_cidr), query_value, validin_key)
            if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), query_value, "cidr", netlas_key)
        elif query_type == "ip":
            if inc("silentpush"): futures["silentpush"] = executor.submit(_for_caller(query_silent_push), query_value, "ip", silentpush_key)
            if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet), query_value, "ip", driftnet_key)
            if inc("shodan"): futures["shodan"] = executor.submit(_for_caller(query_shodan_ip), query_value, shodan_key)
            if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), query_value, "ip", censys_key)
            if inc("etugen"): futures["etugen"] = executor.submit(_for_caller(query_etugen), query_value, etugen_key)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(_for_caller(query_pulsedive), query_value, pulsedive_key)
            if inc("fofa"): futures["fofa"] = executor.submit(_for_caller(query_fofa_ip), query_value, fofa_key)
            if inc("validin"): futures["validin"] = executor.submit(_for_caller(query_validin_ip), query_value, validin_key)
            if inc("abuseipdb") and abuseipdb_key: futures["abuseipdb"] = executor.submit(_for_caller(query_abuseipdb), query_value, abuseipdb_key)
            if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan), query_value, "ip", urlscan_key)
            if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(_for_caller(query_ha_ip), query_value, ha_key)
            if inc("greynoise"): futures["greynoise"] = executor.submit(_for_caller(query_greynoise), query_value, greynoise_key)
            if inc("ripe"): futures["ripe"] = executor.submit(query_ripe_network, query_value, **slim)
            if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), query_value, "ip", netlas_key)
            if (inc("virustotal") or inc("vt")) and vt_key: futures["virustotal"] = executor.submit(_for_caller(query_vt), query_value, "ip", vt_key, **slim)
            if inc("netapi") and get_ip_version(query_value) == 4: futures["netapi"] = executor.submit(_for_caller(query_netapi_ip), query_value, netapi_key)

        elif query_type == "domain":
            if inc("silentpush"): futures["silentpush"] = executor.submit(_for_caller(query_silent_push), query_value, "domain", silentpush_key)
            if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet), query_value, "domain", driftnet_key)
            if inc("shodan"): futures["shodan"] = executor.submit(_for_caller(query_shodan_domain), query_value, shodan_key)
            if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), query_value, "domain", censys_key)
            if inc("etugen"): futures["etugen"] = executor.submit(_for_caller(query_etugen), query_value, etugen_key)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(_for_caller(query_pulsedive), query_value, pulsedive_key)
            if inc("fofa"): futures["fofa"] = executor.submit(_for_caller(query_fofa_domain), query_value, fofa_key)
            if inc("validin"): futures["validin"] = executor.submit(_for_caller(query_validin_domain), query_value, validin_key)
            if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan), query_value, "domain", urlscan_key)
            if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(_for_caller(query_ha_domain), query_value, ha_key)

            if inc("crtsh"): futures["crtsh"] = executor.submit(query_crtsh, query_value)
            if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), query_value, "domain", netlas_key)
            if (inc("virustotal") or inc("vt")) and vt_key: futures["virustotal"] = executor.submit(_for_caller(query_vt), query_value, "domain", vt_key, **slim)
            if inc("netapi"): futures["netapi"] = executor.submit(_for_caller(query_netapi_domain), query_value, netapi_key)
        elif query_type == "asn":
            if inc("shodan"): futures["shodan"] = executor.submit(_for_caller(query_shodan_search), query_value, shodan_key, query_type="asn")
            if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), query_value, "asn", censys_key)
            if inc("fofa"): futures["fofa"] = executor.submit(_for_caller(query_fofa), query_value, fofa_key, query_type="asn")
            if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan_infra), query_value, urlscan_key)
            if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet_keyword), query_value, driftnet_key)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(_for_caller(query_pulsedive_keyword), query_value, pulsedive_key)
            if inc("etugen"): futures["etugen"] = executor.submit(_for_caller(query_etugen_keyword), query_value, etugen_key)
            if inc("ripe"): futures["ripe"] = executor.submit(query_ripe_asn, query_value)
            if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), query_value, "asn", netlas_key)

        else:
            if inc("silentpush"): futures["silentpush"] = executor.submit(_for_caller(query_silent_push), query_value, "keyword", silentpush_key)
            if inc("driftnet"): futures["driftnet"] = executor.submit(_for_caller(query_driftnet_keyword), query_value, driftnet_key)
            if inc("shodan"): futures["shodan"] = executor.submit(_for_caller(query_shodan_keyword), query_value, shodan_key)
            if inc("censys"): futures["censys"] = executor.submit(_for_caller(query_censys), query_value, "keyword", censys_key)
            if inc("etugen"): futures["etugen"] = executor.submit(_for_caller(query_etugen_keyword), query_value, etugen_key)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(_for_caller(query_pulsedive_keyword), query_value, pulsedive_key)
            if inc("fofa"): futures["fofa"] = executor.submit(_for_caller(query_fofa), query_value, fofa_key)
            # NOTE: no Validin advanced-query call for free-text infra keywords
            # (Enterprise-only, quota-sensitive). Typed fingerprint pivots are
            # explicit below; the advanced endpoint stays available via the
            # dedicated lazy lookup only.
            if inc("validin"):
                fp_kind = _detect_validin_fingerprint_kind(query_value)
                if fp_kind:
                    futures["validin"] = executor.submit(_for_caller(query_validin_fingerprint), query_value, fp_kind, validin_key)
            if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan_infra), query_value, urlscan_key)
            if inc("netlas"): futures["netlas"] = executor.submit(_for_caller(query_netlas), query_value, "infra", netlas_key)
        res.update(_collect_futures(futures))


    res["sources_queried"] = [key for key in res.keys() if key not in {"indicator", "type", "infra_query_type", "sources_queried", "duration_ms"}]
    _note_unqueried(res, "infra", requested_sources, futures, provider_keys)
    res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
    return res

def do_hash_intel(file_hash: str, vt_key: str = "", abusech_key: str = "", otx_key: str = "", triage_key: str = "", tip_key: str = "", ha_key: str = "", malshare_key: str = "", silentpush_key: str = "", driftnet_key: str = "", pulsedive_key: str = "", fofa_key: str = "", validin_key: str = "", urlscan_key: str = "", github_key: str = "", misp_url: str = "", misp_key: str = "", misp_verify_ssl: Any = None, sources: list = None, github_repos: list = None, threatcluster_key: str = "") -> Dict[str, Any]:
    requested_sources = [s for s in (sources or []) if s]
    provider_keys = {name: value for name, value in locals().items() if name.endswith("_key")}
    sources = _allowed_sources("hash", sources)
    inc = (lambda s: s in sources)
    file_hash = file_hash.lower()
    hash_algorithm = get_hash_type(file_hash)
    triage_op = triage_hash_field(file_hash)
    started_at = time.perf_counter()
    res = {
        "indicator": file_hash,
        "type": "hash",
        "hash_algorithm": hash_algorithm,
    }
    if requested_sources and not sources:
        # Every selected source is hash-incapable: say so instead of returning an empty success.
        res["error"] = "None of the selected sources support hash lookups: " + ", ".join(requested_sources)
        res["sources_queried"] = []
        res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
        return res

    with ThreadPoolExecutor(max_workers=24) as executor:
        futures = {}
        if inc("tip"): futures["tip"] = executor.submit(query_tip, 'hash', file_hash, tip_key)
        if inc("virustotal") or inc("vt"): futures["virustotal"] = executor.submit(query_vt, file_hash, 'hash', vt_key)
        if inc("threatcluster") and threatcluster_key: futures["threatcluster"] = executor.submit(query_threatcluster, file_hash, threatcluster_key, "hash")
        if inc("threatfox"): futures["threatfox"] = executor.submit(query_threatfox, file_hash, abusech_key)
        if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_malwarebazaar, file_hash, abusech_key)
        if inc("yaraify"): futures["yaraify"] = executor.submit(yaraify_with_local_rules, file_hash, abusech_key)
        if inc("alienvault"): futures["alienvault"] = executor.submit(query_otx, file_hash, 'file', otx_key)
        if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_hybrid_analysis, file_hash, ha_key)
        # Triage only indexes md5/sha1/sha256/sha512; triage_hash_field() would mislabel SHA3-384 as sha256.
        if inc("triage") and hash_algorithm in {"md5", "sha1", "sha256", "sha512"}: futures["triage"] = executor.submit(query_triage, f"{triage_op}:{file_hash}", triage_key)
        if inc("malshare") and malshare_key: futures["malshare"] = executor.submit(query_malshare_hash, file_hash, malshare_key)
        if inc("github"): futures["github"] = executor.submit(query_github_search, file_hash, 'hash', github_key)
        if inc("github_repos"): futures["github_repos"] = executor.submit(query_github_specific_repos, file_hash, github_key, github_repos)
        if inc("rss_intel"): futures["rss_intel"] = executor.submit(query_local_rss, file_hash)
        if inc("cti_articles"): futures["cti_mentions"] = executor.submit(_query_cti_mentions, "hash", file_hash)
        if inc("x_monitor"): futures["x_monitor"] = executor.submit(_query_x_monitor_keyword, file_hash)
        if inc("yara_forge"): futures["yara_forge"] = executor.submit(query_local_yara_rules, file_hash, tip_key)
        if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, file_hash)
        if inc("urlhaus") and abusech_key and get_hash_type(file_hash) == "sha256": futures["urlhaus"] = executor.submit(_for_caller(query_urlhaus_payload), file_hash, abusech_key)
        if inc("tweetfeed"): futures["tweetfeed"] = executor.submit(query_tweetfeed_ioc, file_hash)
        if inc("reputation_feeds"): futures["reputation_feeds"] = executor.submit(_query_reputation_feeds, file_hash, "hash", tip_key)
        if inc("misp"): futures["misp"] = executor.submit(query_misp_ioc, file_hash, "hash", misp_url, misp_key, misp_verify_ssl)

        res.update(_collect_futures(futures))

    res["sources_queried"] = [key for key in res.keys() if key not in {"indicator", "type", "hash_algorithm", "sources_queried", "duration_ms"}]
    _note_unqueried(res, "hash", requested_sources, futures, provider_keys)
    res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
    return res

def _query_cti_articles(keyword: str) -> Dict[str, Any]:
    """Local CTI article search (deferred import: cti_query imports this module)."""
    import cti_query
    return _local("CTI Articles", {"total": 0, "results": []}, lambda: {**cti_query.query_cti_articles(keyword, limit=100), "dataset": cti_query.article_dataset()})


def _query_cti_mentions(kind: str, value: str) -> Dict[str, Any]:
    """Local CTI article mentions for IOC lookups.

    Local-only, instant, no key, no network. Mentions are context, never a verdict.
    """
    import cti_query
    return _local("CTI Articles", {"total": 0, "articles": []}, lambda: cti_query.article_mentions(kind, value))


def _query_galaxy_scope(scope: str, keyword: str, source: str) -> Dict[str, Any]:
    """Scoped MISP Galaxy search used by keyword sources. It never downloads a catalog."""
    import misp_galaxy
    return {**_local(source, {"total": 0, "results": []}, lambda: misp_galaxy.lookup_scope(scope, keyword)), "source": source}


def _query_threat_actor_knowledge(keyword: str) -> Dict[str, Any]:
    return _query_galaxy_scope("all-threat-actors", keyword, "Threat Actor")


def _query_malware_tools_knowledge(keyword: str) -> Dict[str, Any]:
    return _query_galaxy_scope("all-malware-tools", keyword, "Malware & Tools")


def _query_misp_galaxy(keyword: str, excluded_files: set) -> Dict[str, Any]:
    return _local("MISP Galaxy", {"results": []}, lambda: query_misp_galaxy(keyword, excluded_files))


def _query_vulnerability_intel(keyword: str) -> Dict[str, Any]:
    import pocindex_mod
    return {**_local("Vulnerability Intelligence", {"total": 0, "results": []}, lambda: pocindex_mod.lookup(keyword)), "source": "Vulnerability Intelligence"}


def _query_x_monitor_keyword(keyword: str) -> Dict[str, Any]:
    import x_monitor
    return _local("X Monitor", {"posts": [], "pagination": {"total": 0}}, lambda: x_monitor.lookup(keyword))


def query_tweetfeed_ioc(indicator: str) -> Dict[str, Any]:
    return tweetfeed_service.ioc_lookup(indicator)


_USERNAMES_CACHE: Dict[str, Any] = {}
_USERNAMES_INTERVAL = 1.0  # the provider limits requests but publishes no number
_USERNAMES_LABEL = "ThreatActorUsernames"
_USERNAMES_MOST = 2000


def _read_usernames(payload: Any, keyword: str) -> Dict[str, Any]:
    """Name and source label of each record. The provider does not document its answer, so a form that contradicts itself is an error and no empty result."""
    if not isinstance(payload, dict) or not isinstance(payload.get("found"), bool):
        return _unexpected(_USERNAMES_LABEL)
    rows, count = payload.get("results"), _count(payload.get("count"))
    if rows is not None and not isinstance(rows, list) or bool(rows) != payload["found"] or not payload["found"] and count:
        return _unexpected(_USERNAMES_LABEL)
    asked, seen, records = keyword.casefold(), set(), []
    for row in (rows or [])[:_USERNAMES_MOST]:
        name, label = ((_flat(row.get("username") or row.get("name") or row.get("user"), 200), _flat(row.get("source") or row.get("forum") or row.get("platform"), 120)) if isinstance(row, dict) else (_flat(row, 200) if isinstance(row, str) else "", ""))
        name, label = str(name or ""), str(label or "")
        if re.match(r"https?://", label, re.I):
            label = urllib.parse.urlsplit(label).hostname or ""  # never the address of a profile
        if name and (name, label) not in seen:
            seen.add((name, label))
            records.append({"username": name, **({"source": label} if label else {}), "match": "exact" if name.casefold() == asked else "partial" if asked in name.casefold() else "other"})
    if rows and not records:
        return _unexpected(_USERNAMES_LABEL)
    return {"results": records, "summary": _present({"loaded": len(records), "reported": count, "exact": sum(r["match"] == "exact" for r in records), "partial": sum(r["match"] == "partial" for r in records), "duplicates": min(len(rows or []), _USERNAMES_MOST) - len(records), "cut": len(rows or []) > _USERNAMES_MOST})}


def query_threatactorusernames(keyword: str) -> Dict[str, Any]:
    """User names from the public search of ThreatActorUsernames. One request, without a key."""
    keyword = re.sub(r"\s+", " ", keyword or "").strip()
    about = {"source": _USERNAMES_LABEL, "keyword": keyword}
    if not 2 <= len(keyword) <= 100 or re.search(r"[\x00-\x1f]", keyword):
        text = f"{_USERNAMES_LABEL} is searched for keywords of 2 to 100 characters."
        return {**about, "error": f"{text} This one was not sent.", "error_code": "request", "lookup_status": "not_applicable", "note": text}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code != 200:
            return _provider_error(_USERNAMES_LABEL, resp.status_code, "", retry_after=_retry_after(resp))
        return _unreadable(_USERNAMES_LABEL) if payload is None else None
    answer = _provider_request("threatactorusernames", _USERNAMES_LABEL, "no-key-needed", _USERNAMES_CACHE, keyword.casefold(), _USERNAMES_INTERVAL,
                               lambda _: _bounded_get("https://threatactorusernames.com/api/search", 2 * 1024 * 1024, 15, headers={"User-Agent": MALWARE_NEWS_UA, "Accept": "application/json"}, params={"q": keyword}),
                               read, lambda payload: 6 * 3600 if payload.get("results") else 1800, lambda payload: _read_usernames(payload, keyword))
    if answer.get("error"):
        return {**about, **answer}
    out = {**about, "collected_at": answer.pop("_collected_at", ""), "cached": bool(answer.pop("_cached", False)), **answer}
    if not out["results"]:
        out.update(lookup_status="no_records", note="No matching username records were returned for this keyword. The dataset does not show whether a threat actor or a person with this name exists.")
    return out


def do_keyword_intel(keyword: str, query_type: str, abusech_key: str, otx_key: str = "", triage_key: str = "", tip_key: str = "", malshare_key: str = "", rwlive_key: str = "", ha_key: str = "", urlscan_key: str = "", silentpush_key: str = "", driftnet_key: str = "", shodan_key: str = "", censys_key: str = "", etugen_key: str = "", pulsedive_key: str = "", fofa_key: str = "", validin_key: str = "", github_key: str = "", dnsdumpster_key: str = "", sources: list = None, github_repos: list = None, selected_sources: Optional[List[str]] = None, netapi_key: str = "") -> Dict[str, Any]:
    requested_sources = [s for s in (sources or []) if s]
    provider_keys = {name: value for name, value in locals().items() if name.endswith("_key")}
    sources = _allowed_sources("keyword", sources)
    query_type = (query_type or "all").strip() or "all"
    inc = (lambda s: s in sources and offers(s, "keyword", query_type))
    started_at = time.perf_counter()
    res = {
        "indicator": keyword,
        "type": "keyword",
        "query_type": query_type
    }

    with ThreadPoolExecutor(max_workers=24) as executor:
        futures = {}
        if query_type == "all":
            if inc("threatfox"): futures["threatfox"] = executor.submit(query_tf_keyword, keyword, "taginfo", abusech_key)
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_taginfo", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "clamav", abusech_key)
            if inc("alienvault"): futures["alienvault"] = executor.submit(query_otx_pulse, keyword, otx_key)
            if inc("triage"): futures["triage"] = executor.submit(query_triage, keyword, triage_key)
            if inc("ransomlook"): futures["ransomlook"] = executor.submit(query_ransomlook, keyword)
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live, keyword, rwlive_key)
            if inc("malshare") and malshare_key: futures["malshare"] = executor.submit(query_malshare_search, keyword, malshare_key)
            if inc("orkl"): futures["orkl"] = executor.submit(query_orkl, keyword)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive_keyword, keyword, pulsedive_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, 'keyword', github_key)
            if inc("github_repos"): futures["github_repos"] = executor.submit(query_github_specific_repos, keyword, github_key, github_repos)
            import ktip_features
            if inc("tip") and tip_key: futures["tip"] = executor.submit(ktip_features.keyword_search, keyword, tip_key)
            if inc("urlscan") and (urlscan_key or has_server_key("urlscan")): futures["urlscan"] = executor.submit(_for_caller(query_urlscan_keyword), keyword, urlscan_key)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, "all")
            if inc("cti_articles"): futures["cti_articles"] = executor.submit(_query_cti_articles, keyword)
            if inc("threatactorusernames"): futures["threatactorusernames"] = executor.submit(query_threatactorusernames, keyword)
            if inc("netapi"): futures["netapi"] = executor.submit(query_netapi_keyword, keyword, netapi_key)
        elif query_type == "tag":
            if inc("threatfox"): futures["threatfox"] = executor.submit(query_tf_keyword, keyword, "taginfo", abusech_key)
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_taginfo", abusech_key)
            if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_ha_terms, "tag", keyword, ha_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "keyword", github_key)
        elif query_type == "signature":
            if inc("threatfox"): futures["threatfox"] = executor.submit(query_tf_keyword, keyword, "malwareinfo", abusech_key)
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_siginfo", abusech_key)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive_keyword, keyword, pulsedive_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "malware_family", github_key)
        elif query_type == "malware_family":
            if inc("threatfox"): futures["threatfox"] = executor.submit(query_tf_keyword, keyword, "malwareinfo", abusech_key)
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_siginfo", abusech_key)
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive_keyword, keyword, pulsedive_key)
            if inc("orkl"): futures["orkl"] = executor.submit(query_orkl, keyword)
            if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_ha_terms, "vx_family", keyword, ha_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, 'malware_family', github_key)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, "malware_family")
        elif query_type == "threat_actor":
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive_keyword, keyword, pulsedive_key)
            if inc("ransomlook"): futures["ransomlook"] = executor.submit(query_ransomlook_actor_or_search, keyword)
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_group, keyword, rwlive_key)
            if inc("orkl"): futures["orkl"] = executor.submit(query_orkl, keyword)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "threat_actor", github_key)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, "threat_actor")
            if inc("threatactorusernames"): futures["threatactorusernames"] = executor.submit(query_threatactorusernames, keyword)
        elif query_type == "ransomware_group":
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive_keyword, keyword, pulsedive_key)
            if inc("ransomlook"): futures["ransomlook"] = executor.submit(query_ransomlook_group_or_search, keyword)
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_group, keyword, rwlive_key)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, "ransomware_group")
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "malware_family", github_key)
        elif query_type == "ransomware_victim":
            if inc("ransomlook"): futures["ransomlook"] = executor.submit(_query_ransomlook_victim, keyword)
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_victims, keyword, rwlive_key)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, "ransomware_victim")
        elif query_type == "ransomware_country":
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_country, keyword, rwlive_key)
        elif query_type == "ransomware_sector":
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_sector, keyword, rwlive_key)
        elif query_type == "cve":
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, 'cve', github_key)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, "cve")
            if inc("orkl"): futures["orkl"] = executor.submit(query_orkl_exact, keyword)
            if inc("cti_articles"): futures["cti_mentions"] = executor.submit(_query_cti_mentions, "cve", keyword)
        elif query_type == "yara":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_yarainfo", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "yara", abusech_key)
            if inc("rwlive"): futures["rwlive"] = executor.submit(_rwlive_ioc, query_ransomware_live_yara, keyword, rwlive_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "yara", github_key)
        elif query_type == "sigma":
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "sigma", github_key)
        elif query_type == "clamav":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_clamavinfo", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "clamav", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "clamav", github_key)
        elif query_type == "imphash":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_imphash", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "imphash", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "hash", github_key)
        elif query_type == "tlsh":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_tlsh", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "tlsh", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "hash", github_key)
        elif query_type == "telfhash":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_telfhash", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "telfhash", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "hash", github_key)
        elif query_type == "gimphash":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_gimphash", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "gimphash", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "hash", github_key)
        elif query_type == "icon_dhash":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_dhash_icon", abusech_key)
            if inc("yaraify"): futures["yaraify"] = executor.submit(query_yaraify_keyword, keyword, "icon_dhash", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "hash", github_key)
        elif query_type == "file_type":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_file_type", abusech_key)
            if inc("hybrid-analysis") or inc("hybrid_analysis"): futures["hybrid-analysis"] = executor.submit(query_ha_terms, "filetype", keyword, ha_key)
            if inc("malshare") and malshare_key: futures["malshare"] = executor.submit(query_malshare_type, keyword, malshare_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "keyword", github_key)
        elif query_type == "filename":
            if inc("malshare") and malshare_key: futures["malshare"] = executor.submit(query_malshare_search, keyword, malshare_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "filename", github_key)
        elif query_type == "malshare_search":
            if inc("malshare") and malshare_key: futures["malshare"] = executor.submit(query_malshare_search, keyword, malshare_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "keyword", github_key)
        elif query_type == "cert_subject":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_subjectinfo", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "certificate", github_key)
        elif query_type == "cert_issuer":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_issuerinfo", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "certificate", github_key)
        elif query_type == "cert_serial":
            if inc("malwarebazaar"): futures["malwarebazaar"] = executor.submit(query_mb_keyword, keyword, "get_certificate", abusech_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "certificate", github_key)
        elif query_type in {"campaign", "tool", "certificate"}:
            if inc("pulsedive"): futures["pulsedive"] = executor.submit(query_pulsedive_keyword, keyword, pulsedive_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, query_type, github_key)
            if inc("github_repos"): futures["github_repos"] = executor.submit(query_github_specific_repos, keyword, github_key, github_repos)
            if inc("orkl"): futures["orkl"] = executor.submit(query_orkl, keyword)
        elif query_type in {"domain", "ip", "url", "hash"}:
            if inc("pulsedive") and query_type in {"domain", "ip", "url"}: futures["pulsedive"] = executor.submit(query_pulsedive, keyword, pulsedive_key)
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, query_type, github_key)
            if inc("github_repos"): futures["github_repos"] = executor.submit(query_github_specific_repos, keyword, github_key, github_repos)
            if inc("orkl"): futures["orkl"] = executor.submit(query_orkl_exact, keyword)
            if inc("malware_news"): futures["malware_news"] = executor.submit(query_malware_news, keyword, query_type)
            if inc("cti_articles"): futures["cti_mentions"] = executor.submit(_query_cti_mentions, query_type, keyword)
        elif query_type == "repository":
            if inc("github"): futures["github"] = executor.submit(query_github_search, keyword, "repository", github_key)
        elif query_type == "github_user":
            if inc("github"): futures["github"] = executor.submit(query_github_user, keyword, github_key)
        elif query_type == "github_org":
            if inc("github"): futures["github"] = executor.submit(query_github_org, keyword, github_key)
        elif query_type == "otx_pulse":
            if inc("alienvault"): futures["alienvault"] = executor.submit(query_otx_pulse, keyword, otx_key)
        elif query_type == "triage_family":
            if inc("triage"): futures["triage"] = executor.submit(query_triage, f"family:{keyword}", triage_key)
        elif query_type == "triage_tag":
            if inc("triage"): futures["triage"] = executor.submit(query_triage, f"tag:{keyword}", triage_key)
        elif query_type == "triage_botnet":
            if inc("triage"): futures["triage"] = executor.submit(query_triage, f"botnet:{keyword}", triage_key)
        elif query_type == "triage_wallet":
            if inc("triage"): futures["triage"] = executor.submit(query_triage, f"wallet:{keyword}", triage_key)
        elif query_type == "triage_domain":
            if inc("triage"):
                domain = normalize_domain(keyword)
                if not is_domain(domain):
                    futures["triage"] = executor.submit(lambda: {"error": "Triage domain search requires a valid domain"})
                else:
                    futures["triage"] = executor.submit(query_triage, f"domain:{domain}", triage_key)
        elif query_type == "triage_ip":
            if inc("triage"):
                ip = normalize_ip(keyword)
                if not is_ip(ip):
                    futures["triage"] = executor.submit(lambda: {"error": "Triage IP search requires a valid IPv4 or IPv6 address"})
                else:
                    futures["triage"] = executor.submit(query_triage, f"ip:{ip}", triage_key)
        elif query_type == "triage_url":
            if inc("triage"):
                url_value = keyword.strip()
                if not url_value.lower().startswith(("http://", "https://")):
                    futures["triage"] = executor.submit(lambda: {"error": "Triage URL search requires a full URL starting with http(s)://"})
                else:
                    futures["triage"] = executor.submit(query_triage, f"url:{url_value}", triage_key)
        elif query_type == "triage_hash":
            if inc("triage"):
                if not is_hash(keyword):
                    futures["triage"] = executor.submit(lambda: {"error": "Triage hash search requires an MD5, SHA-1, SHA-256, SHA-512 or SHA3-384 hex digest"})
                else:
                    futures["triage"] = executor.submit(query_triage, f"{triage_hash_field(keyword)}:{keyword.strip().lower()}", triage_key)
        elif query_type == "triage_c2":
            if inc("triage"):
                lowered = keyword.strip().lower()
                if lowered.startswith(("http://", "https://")):
                    triage_query = f"url:{keyword.strip()}"
                elif is_ip(normalize_ip(keyword)):
                    triage_query = f"ip:{normalize_ip(keyword)}"
                elif is_domain(normalize_domain(keyword)):
                    triage_query = f"domain:{normalize_domain(keyword)}"
                else:
                    triage_query = ""
                if not triage_query:
                    futures["triage"] = executor.submit(lambda: {"error": "Triage C2 search requires a URL, IP address or domain"})
                else:
                    futures["triage"] = executor.submit(query_triage, triage_query, triage_key)
        else:
            res["error"] = f"Invalid keyword query type: {query_type}"

        # Local CTI articles apply to every keyword query type (local-only,
        # fast) unless that branch already queued them.
        if inc("cti_articles") and "cti_articles" not in futures and "cti_mentions" not in futures:
            futures["cti_articles"] = executor.submit(_query_cti_articles, keyword)
        if inc("misp_galaxy"):
            # The two knowledge bases show their own catalogs, so these are left out here when they were selected too.
            from misp_galaxy import MISP_GALAXY_CATEGORIES, categories_for_scope
            selected = sources if selected_sources is None else sources | (_allowed_sources("keyword", selected_sources) if selected_sources else set())
            scopes = {"threat_actor_knowledge": "all-threat-actors", "malware_tools_knowledge": "all-malware-tools"}
            excluded_files = {MISP_GALAXY_CATEGORIES[category]["file"] for source, scope in scopes.items() if source in selected and offers(source, "keyword", query_type) for category in categories_for_scope(scope)}
            futures["misp_galaxy"] = executor.submit(_query_misp_galaxy, keyword, excluded_files)

        local_keyword_sources = {
            "threat_actor_knowledge": (_query_threat_actor_knowledge, (keyword,)),
            "malware_tools_knowledge": (_query_malware_tools_knowledge, (keyword,)),
            "vulnerability_intel": (_query_vulnerability_intel, (keyword,)),
            "x_monitor": (_query_x_monitor_keyword, (keyword,)),
            "offensive_ai_intel": (query_offensive_ai_intel, (keyword, "keyword")),
            "rss_intel": (query_local_rss, (keyword,)),
            "yara_forge": (query_local_yara_rules, (keyword,)),
        }
        for source_id, (func, args) in local_keyword_sources.items():
            if inc(source_id) and source_id not in futures:
                futures[source_id] = executor.submit(func, *args)

        res.update(_collect_futures(futures))
            
    res["sources_queried"] = [key for key in res.keys() if key not in {"indicator", "type", "query_type", "sources_queried", "duration_ms", "error"}]
    _note_unqueried(res, "keyword", requested_sources, futures, provider_keys)
    res["duration_ms"] = int((time.perf_counter() - started_at) * 1000)
    return res

RL_API_BASE = "https://www.ransomlook.io/api"
_RL_CACHE: Dict[str, Any] = {}
_RL_INTERVAL = 0.3  # RansomLook documents no rate limit, so MANTIS keeps a pause of its own
_RL_LIMIT_BYTES = 12 * 1024 * 1024
RL_CACHE_TTL = {"group": 1800, "actor": 1800, "crypto": 1800, "search": 600, "posts": 600}
# Documented export database IDs (verified against ransomlook.io/doc).
RL_EXPORT_DBS = {0: "groups", 2: "posts", 3: "markets", 4: "leaks", 5: "actors"}
RL_CACHE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "ransomlook")
_CLAIMS_MOST = 500  # claims of one lookup


# ---- Shared by RansomLook and Ransomware.live ----
def _claim_text(value: Any, limit: int = 300) -> str:
    """Text of a provider without markup, web addresses, mail addresses and phone numbers. Posts of the groups can hold all of them."""
    text = html.unescape(re.sub(r"<[^>]{0,500}>", " ", str(_flat(value, 20000) or "")))
    text = re.sub(r"(?i)\b(?:https?|hxxps?|ftp|tox|magnet)\s*:\S+|\b[a-z2-7]{16,56}\.onion\S*", "[link removed]", text)
    text = re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "[address removed]", text)
    text = re.sub(r"(?<![\w.])\+?\d[\d ()/-]{8,}\d(?![\w.])", lambda m: m.group(0) if re.fullmatch(r"\d{4}-\d\d-\d\d.*", m.group(0)) else "[number removed]", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[:limit].rstrip() + "..."


def _claim_time(value: Any) -> str:
    """A date as the provider states it. Both providers write UTC without saying so."""
    found = re.match(r"((?:19|20)\d\d-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?)?", str(value or "").strip())
    if not found:
        return ""
    day, clock, zone = found.groups()
    return day if not clock or clock.startswith("00:00") else f"{day}T{clock}{':00' if len(clock) == 5 else ''}{zone or 'Z'}"


def _claim_host(value: Any) -> str:
    """The host of a victim's website. Addresses of leak sites are never kept."""
    text = re.sub(r"^[a-z]+://", "", str(_flat(value, 500) or "").lower()).split("/")[0].split("?")[0].split("@")[-1].split(":")[0].strip(".")
    return text if is_domain(text) and not text.endswith(".onion") else ""


def _join_claims(rows: List[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], int]:
    """Equal claims of one provider become one: the same record ID, or the same victim, group and day. Different groups stay apart, they can both claim a victim."""
    ids: Dict[str, Dict[str, Any]] = {}
    known: Dict[Any, Dict[str, Any]] = {}
    out: List[Dict[str, Any]] = []
    for row in rows:
        if not row.get("name"):
            continue
        same = (row["name"].casefold(), row.get("group", "").casefold(), (row.get("discovered") or row.get("published") or row.get("attack_date") or "")[:10])
        first = ids.get(row.get("id") or "") or known.get(same)
        if first is None:
            out.append(row)
            first = row
        else:
            first.update({k: v for k, v in row.items() if v and not first.get(k)})
        known.setdefault(same, first)
        if row.get("id"):
            ids.setdefault(row["id"], first)
    out.sort(key=lambda r: r.get("discovered") or r.get("published") or r.get("attack_date") or "", reverse=True)
    return out, len([r for r in rows if r.get("name")]) - len(out)


def _claim_summary(claims: List[Dict[str, Any]], joined: int = 0) -> Dict[str, Any]:
    """Counts of the loaded records, not of the whole dataset of the provider."""
    top = lambda key: [[k, n] for k, n in Counter(c.get(key) for c in claims if c.get(key)).most_common(20)]
    days = sorted(filter(None, ((c.get("discovered") or "")[:10] for c in claims)))
    return _present({"claims": len(claims), "joined": joined, "groups": top("group"), "countries": top("country"), "sectors": top("sector"), "first_discovered": days[0] if days else "", "last_discovered": days[-1] if days else ""})


def _claim_answer(out: Dict[str, Any], filled: bool, errors: List[Dict[str, Any]], empty: str) -> Dict[str, Any]:
    """An empty answer counts as "no records" only when every request succeeded."""
    if errors:
        out["errors"] = errors
    if not filled:
        if errors:
            return {**{k: v for k, v in out.items() if k in ("source", "query", "api")}, **{k: v for k, v in errors[0].items() if k != "section"}}
        out.update(lookup_status="no_records", note=empty)
    return out


# ---- RansomLook ----
def _rl_get(path: str, params: Dict[str, Any], shape: Any, ttl: int) -> Dict[str, Any]:
    """One request to the public API. The answer is {"data": ...}, or an error. HTTP 404 means that RansomLook has no such record."""
    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code == 404:
            return None
        if resp.status_code != 200:
            return _provider_error("RansomLook", resp.status_code, "", retry_after=_retry_after(resp))
        return _unreadable("RansomLook") if payload is None else None if isinstance(payload, (list, dict)) else _unexpected("RansomLook")
    found: Dict[str, Any] = {}

    def send(_: str) -> Any:
        found["resp"] = resp = _bounded_get(f"{RL_API_BASE}{path}", _RL_LIMIT_BYTES, 20, headers={"User-Agent": MALWARE_NEWS_UA, "Accept": "application/json"}, params=params or {})
        return resp
    return _provider_request("ransomlook", "RansomLook", "no-key-needed", _RL_CACHE, f"{path}?{urllib.parse.urlencode(sorted((params or {}).items()))}", _RL_INTERVAL,
                             send, read, lambda _: ttl, lambda payload: {"data": [] if found["resp"].status_code == 404 else shape(payload)})


def _rl_claim(item: Any, group: str = "") -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    return _present({"name": _claim_text(item.get("post_title") or item.get("victim") or item.get("title"), 200), "group": _claim_text(item.get("group_name") or item.get("group") or group, 100),
                     "description": _claim_text(item.get("description") or item.get("post_description")), "discovered": _claim_time(item.get("discovered")), "published": _claim_time(item.get("published") or item.get("post_date")),
                     "country": _claim_text(item.get("country"), 60), "sector": _claim_text(item.get("sector") or item.get("activity"), 100), "website": _claim_host(item.get("website") or item.get("post_website"))})


def _rl_claims(payload: Any, group: str = "") -> Dict[str, Any]:
    rows = payload if isinstance(payload, list) else [r for v in payload.values() if isinstance(v, list) for r in v]
    claims, joined = _join_claims([_rl_claim(r, group) for r in rows])
    return {"claims": claims[:_CLAIMS_MOST], "total": len(claims), "joined": joined}


def _rl_group(payload: Any) -> Dict[str, Any]:
    """The answer holds the group and then its posts. Sites of the group are only counted."""
    parts = payload if isinstance(payload, list) else [payload]
    group = parts[0] if parts and isinstance(parts[0], dict) else {}
    posts = next((p for p in parts[1:] if isinstance(p, list)), [])
    if not group and not posts:
        return {}
    sites = [s for s in group.get("locations") or [] if isinstance(s, dict)]
    name = _claim_text(group.get("name"), 100)
    return {"group": _present({"name": name, "description": _claim_text(group.get("meta") or group.get("description"), 2000), "aliases": [a for a in (_claim_text(x, 100) for x in _orkl_list(group.get("aliases"))) if a][:40], "status": _claim_text(group.get("status"), 40),
                               "raas": group.get("raas") if isinstance(group.get("raas"), bool) else None, "sites": len(sites), "sites_online": sum(s.get("available") is True for s in sites) if any(isinstance(s.get("available"), bool) for s in sites) else None}), **_rl_claims(posts, name)}


def _rl_actor(payload: Any) -> Dict[str, Any]:
    item = payload[0] if isinstance(payload, list) and payload else payload
    if not isinstance(item, dict) or not (item.get("name") or item.get("aliases")):
        return {}
    relations = item.get("relations") if isinstance(item.get("relations"), dict) else {}
    names = lambda value: [t for t in (_claim_text(v, 100) for v in _orkl_list(value)) if t][:60]
    return _present({"name": _claim_text(item.get("name"), 100), "aliases": names(item.get("aliases")), "description": _claim_text(item.get("description"), 2000), "role": _claim_text(item.get("role"), 100), "groups": names(relations.get("groups"))})


def _rl_wallets(payload: Any) -> List[Dict[str, Any]]:
    chains = payload.get("by_chain") if isinstance(payload, dict) and isinstance(payload.get("by_chain"), dict) else {}
    rows = [_present({"address": str(a["address"])[:200], "blockchain": str(chain)[:40], "transactions": _count(a.get("tx_count", a.get("transactions")))}) for chain, items in chains.items() if isinstance(items, list) for a in items if isinstance(a, dict) and a.get("address")]
    return list({(r["blockchain"], r["address"]): r for r in rows}.values())[:200]


_RL_PARTS = {"group": ("Group", "/group/{}", _rl_group), "actor": ("Actor", "/actor/{}", _rl_actor), "crypto": ("Wallets", "/crypto/{}", _rl_wallets), "search": ("Search", "/search", _rl_claims)}


def _rl_part(name: str, keyword: str) -> Dict[str, Any]:
    label, path, shape = _RL_PARTS[name]
    answer = _rl_get(path.format(urllib.parse.quote(keyword, safe="")), {"query": keyword} if name == "search" else {}, shape, RL_CACHE_TTL[name])
    return {**answer, "section": label} if answer.get("error") else answer


def _rl_lookup(keyword: str, first: Tuple[str, ...], later: Any = ()) -> Dict[str, Any]:
    """The requests of `first` run together. `later(answers)` names one more that depends on them."""
    keyword = re.sub(r"\s+", " ", keyword or "").strip()
    if not keyword or len(keyword) > 200:
        return {"source": "RansomLook", "error": "RansomLook is searched for names of up to 200 characters.", "error_code": "request", "lookup_status": "not_applicable"}
    with ThreadPoolExecutor(max_workers=3) as executor:
        answers = dict(zip(first, executor.map(lambda name: _rl_part(name, keyword), first)))
    for name in (later(answers) if callable(later) else ()):
        answers[name] = _rl_part(name, keyword)
    data = {name: answer.get("data") for name, answer in answers.items()}
    group, search = data.get("group") or {}, data.get("search") or {}
    claims, joined = _join_claims([dict(c) for part in (group, search) for c in part.get("claims") or []])
    out = {"source": "RansomLook", "query": keyword, "group": group.get("group") or {}, "actor": data.get("actor") or {}, "victims": claims[:_CLAIMS_MOST], "wallets": data.get("crypto") or [],
           "summary": _claim_summary(claims[:_CLAIMS_MOST], joined + sum(p.get("joined") or 0 for p in (group, search))),
           "coverage": {"loaded": min(len(claims), _CLAIMS_MOST), "total": max(len(claims), group.get("total") or 0, search.get("total") or 0), "requested": [_RL_PARTS[n][0] for n in answers]},
           "collected_at": min(filter(None, (a.get("_collected_at") for a in answers.values())), default=""), "cached": all(a.get("_cached") for a in answers.values()), "attribution": "RansomLook (https://www.ransomlook.io/), CC BY 4.0"}
    errors = [{"section": a["section"], **{k: a[k] for k in ("error", "error_code", "retry_after") if k in a}} for a in answers.values() if a.get("error")]
    return _claim_answer(out, bool(out["group"] or out["actor"] or claims or out["wallets"]), errors, "RansomLook has no group, actor or victim claim for this name. It lists only what it saw on leak sites.")


def query_ransomlook_search(keyword: str) -> Dict[str, Any]:
    """Claims whose text matches. One request."""
    return _rl_lookup(keyword, ("search",))


_query_ransomlook_victim = query_ransomlook_search


def query_ransomlook_group_or_search(keyword: str) -> Dict[str, Any]:
    """A group with its posts, and the claims that name the keyword. Wallets only for a group that exists."""
    return _rl_lookup(keyword, ("group", "search"), lambda found: ("crypto",) if (found["group"].get("data") or {}).get("group") else ())


def query_ransomlook_actor_or_search(keyword: str) -> Dict[str, Any]:
    return _rl_lookup(keyword, ("actor", "search"))


def query_ransomlook(keyword: str) -> Dict[str, Any]:
    """The lookup of a keyword of any kind: the wallets of a group, or else an actor of that name."""
    return _rl_lookup(keyword, ("group", "search"), lambda found: ("crypto",) if (found["group"].get("data") or {}).get("group") else ("actor",))


def query_ransomlook_posts(days: int = 7) -> Dict[str, Any]:
    """Recent claims of all groups. Only an analyst starts this."""
    days = max(1, min(_count(days) or 7, 90))
    answer = _rl_get("/posts", {"days": days}, _rl_claims, RL_CACHE_TTL["posts"])
    if answer.get("error"):
        return {"source": "RansomLook", **answer}
    data = answer["data"] or {}
    claims = data.get("claims") or []
    return {"source": "RansomLook", "query": f"last {days} days", "victims": claims, "summary": _claim_summary(claims, data.get("joined") or 0), "coverage": {"loaded": len(claims), "total": data.get("total") or 0}, "collected_at": answer.get("_collected_at", ""), "cached": bool(answer.get("_cached"))}


def query_ransomlook_export(db: int, api_key: str = "") -> Dict[str, Any]:
    """Saves one dataset for the whole server. The name of the file comes from a fixed list. A failed download leaves the old file."""
    name = RL_EXPORT_DBS.get(_count(db) if _count(db) is not None else -1)
    if not name:
        return {"error": "RansomLook has no such export dataset.", "error_code": "request"}
    if not (api_key or "").strip():
        return {"error": "The RansomLook export needs an API key.", "error_code": "missing_key", "missing_key": True}
    try:
        resp = _bounded_get(f"{RL_API_BASE}/export/{int(db)}", 200 * 1024 * 1024, 180, headers={"User-Agent": MALWARE_NEWS_UA, "Authorization": api_key.strip()})
        if resp.status_code != 200:
            return _provider_error("RansomLook", resp.status_code, "", api_key, _retry_after(resp))
        data = resp.json()
        if not isinstance(data, (list, dict)):
            return _unexpected("RansomLook")
        os.makedirs(RL_CACHE_DIR, exist_ok=True)
        temporary = os.path.join(RL_CACHE_DIR, f"{name}.{uuid.uuid4().hex}.tmp")
        try:
            with open(temporary, "w", encoding="utf-8") as file:
                json.dump(data, file)
            os.replace(temporary, os.path.join(RL_CACHE_DIR, f"{name}.json"))
        finally:
            with contextlib.suppress(OSError):
                os.remove(temporary)
    except requests.exceptions.Timeout:
        return {"error": "RansomLook request timed out. The saved dataset was not changed.", "error_code": "timeout"}
    except Exception as exc:
        logger.warning("RansomLook export failed: %s", type(exc).__name__)
        return {"error": "The RansomLook dataset could not be downloaded or saved. The saved dataset was not changed.", "error_code": "provider"}
    return {"db": int(db), "dataset": name, "count": len(data)}


RANSOMWARE_LIVE_BASE_URL = os.environ.get("RANSOMWARE_LIVE_BASE_URL", "https://api.ransomware.live/v2").rstrip("/")
RANSOMWARE_LIVE_PRO_BASE_URL = os.environ.get("RANSOMWARE_LIVE_PRO_BASE_URL", "https://api-pro.ransomware.live").rstrip("/")
_RWLIVE_CACHE: Dict[str, Any] = {}
_RWLIVE_INTERVAL = 0.3
_RWLIVE_LIMIT_BYTES = 16 * 1024 * 1024
_RWLIVE_MOST = 500  # records of one answer


def _rwlive_cache_ttl(endpoint: str) -> int:
    """Ransomware.live asks not to repeat a request within 30 minutes."""
    return 3600 if endpoint.startswith("group") else 21600 if endpoint.startswith(("yara/", "iocs/", "ransomnotes/", "negotiations/")) else 1800


def _rwlive_has_pro_key(api_key: str = "") -> bool:
    return bool(_provider_key("rwlive", api_key))


def _rwlive_get(endpoint: str, params: Dict[str, Any] = None, api_key: str = "", text: bool = False, timeout: int = 20, pro: bool = False, shape: Any = None) -> Dict[str, Any]:
    """One request to API-PRO or to the public API v2, which takes no key. The answer is {"data": ...} or an error. `shape` reduces it before it is kept."""
    endpoint, params, found = endpoint.lstrip("/"), params or {}, {}
    label = "Ransomware.live PRO" if pro else "Ransomware.live"

    def send(key: str) -> Any:
        found["resp"] = resp = _bounded_get(f"{RANSOMWARE_LIVE_PRO_BASE_URL if pro else RANSOMWARE_LIVE_BASE_URL}/{endpoint}", _RWLIVE_LIMIT_BYTES, timeout, params=params,
                                            headers={"User-Agent": MALWARE_NEWS_UA, "Accept": "text/plain" if text else "application/json", **({"X-API-KEY": key} if pro else {})})
        return resp

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code == 404:
            return {"error": f"{label} has no such record.", "error_code": "not_found"}
        if resp.status_code != 200:
            said = payload.get("message") or payload.get("error") if isinstance(payload, dict) else ""
            return _access_error(label, resp.status_code, {"message": _claim_text(said)} if said else {}, api_key, _retry_after(resp))
        if text:
            return None
        if payload is None:
            return _unreadable(label)
        return _provider_error(label, 200, "", api_key, kind="provider") if isinstance(payload, dict) and payload.get("error") and len(payload) < 4 else None
    answer = _provider_request("rwlive", label, api_key if pro else "no-key-needed", _RWLIVE_CACHE, f"{pro}|{text}|{endpoint}?{urllib.parse.urlencode(sorted(params.items()))}|{getattr(shape, '__name__', '')}", _RWLIVE_INTERVAL,
                               send, read, lambda _: _rwlive_cache_ttl(endpoint), lambda payload: {"data": (shape or (lambda d: d))(found["resp"].text if text else payload)})
    flag = {"auth": "auth_error", "denied": "auth_error", "plan": "auth_error", "not_found": "not_found", "rate_limit": "rate_limited", "credits": "rate_limited", "timeout": "timeout", "provider": "provider_unavailable", "network": "provider_unavailable"}.get(answer.get("error_code"))
    return {**answer, flag: True} if flag else answer  # Ransomware Intelligence reads these flags


def _rwlive_is_error(data: Any) -> bool:
    return isinstance(data, dict) and bool(data.get("error"))


def _rwlive_not_found(data: Any) -> bool:
    return isinstance(data, dict) and data.get("not_found") is True


def _rwlive_paginate(items: List[Any], limit: int = 50, offset: int = 0) -> tuple:
    limit, offset = max(1, min(_count(limit) or 50, _RWLIVE_MOST)), max(0, _count(offset) or 0)
    return items[offset:offset + limit], {"limit": limit, "offset": offset, "total": len(items), "next_offset": offset + limit if len(items) > offset + limit else None}


def _rwlive_list(data: Any) -> List[Any]:
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        for key in ("victims", "results", "data", "items", "cyberattacks", "groups", "iocs", "rules", "notes", "negotiations"):
            if isinstance(data.get(key), list):
                return data[key]
        if not data.get("error"):
            return [data]
    return []


def _rwlive_text(value: Any) -> str:
    if value is None or value is False:
        return ""
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, dict):
        for key in ("name", "victim", "post_title", "title", "domain", "website", "url", "slug", "fqdn", "value"):
            text = _rwlive_text(value.get(key))
            if text:
                return text
        return ""
    if isinstance(value, list):
        return ", ".join([text for text in (_rwlive_text(v) for v in value) if text])
    return str(value).strip()


def _rwlive_str_list(value: Any) -> List[str]:
    out: List[str] = []
    if isinstance(value, str):
        if value.strip():
            out.append(value.strip())
    elif isinstance(value, list):
        for entry in value:
            if isinstance(entry, str) and entry.strip():
                out.append(entry.strip())
            elif isinstance(entry, dict):
                name = entry.get("name") or entry.get("value") or entry.get("title")
                if isinstance(name, str) and name.strip():
                    out.append(name.strip())
    return list(dict.fromkeys(out))


def _rwlive_infra_type(value: str) -> str:
    v = (value or "").lower()
    if ".onion" in v:
        return "onion"
    if re.match(r"^https?://", v):
        return "url"
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", v):
        return "ip"
    if re.match(r"^[a-z0-9.-]+\.[a-z]{2,}$", v):
        return "domain"
    return "other"


def _rwlive_infra_role(location: Dict[str, Any]) -> str:
    kind = _rwlive_text(location.get("type")).lower()
    title = _rwlive_text(location.get("title")).lower()
    if kind == "dls" or "blog" in title or "leak" in title:
        return "leak_site"
    if "admin" in kind or "admin" in title or "login" in title:
        return "communication"
    if "mirror" in kind or "mirror" in title:
        return "mirror"
    return "other"



def normalize_rwlive_victim(item: Any, group: str = "") -> Dict[str, Any]:
    """A claim. The address of the leak site, screenshots and data on infected staff are never kept."""
    if not isinstance(item, dict):
        return {}
    page = _safe_url(item.get("permalink") or item.get("url"))
    press = item.get("press") if isinstance(item.get("press"), dict) else {}
    link = _safe_url(press.get("link") or press.get("url") or press.get("source_url"))
    return _present({"id": _claim_text(item.get("id") or item.get("victim_id"), 200), "name": _claim_text(item.get("victim") or item.get("post_title") or item.get("title") or item.get("name"), 200),
                     "group": _claim_text(item.get("group") or item.get("group_name") or item.get("gang") or group, 100), "website": _claim_host(item.get("domain") or item.get("website")),
                     "country": _claim_text(item.get("country") or item.get("country_code"), 60), "sector": _claim_text(item.get("activity") or item.get("sector"), 100),
                     "discovered": _claim_time(item.get("discovered")), "published": _claim_time(item.get("published")), "attack_date": _claim_time(item.get("attackdate") or item.get("attack_date")),
                     "description": _claim_text(item.get("description")), "source_url": page if re.match(r"https://(www\.)?ransomware\.live/", page) else "",
                     "press_url": link if link.startswith("https://") and ".onion" not in link else "", "press_title": _claim_text(press.get("title") or press.get("source"), 200) if link else ""})


def _rwlive_claims(payload: Any, group: str = "") -> Dict[str, Any]:
    claims, joined = _join_claims([normalize_rwlive_victim(v, group) for v in _rwlive_list(payload)])
    return {"claims": claims, "joined": joined}


def normalize_rwlive_group(item: Any) -> Dict[str, Any]:
    """The group with its sites, which only Ransomware Intelligence shows. IOC Search counts them, see _rwlive_permitted."""
    if not isinstance(item, dict):
        return {}
    name = _rwlive_text(item.get("name") or item.get("group"))
    sites = []
    for loc in item.get("locations") if isinstance(item.get("locations"), list) else []:
        value = _rwlive_text(loc.get("slug") or loc.get("url") or loc.get("fqdn")) if isinstance(loc, dict) else ""
        if value:
            sites.append({"value": value, "type": _rwlive_infra_type(value), "role": _rwlive_infra_role(loc), "status": "online" if loc.get("available") is True else "offline" if loc.get("available") is False else "", "group": name, "source": "ransomware.live"})
    lists = lambda key: item.get(key) if isinstance(item.get(key), list) else []
    count = _count(item.get("victim_count"))
    return {"name": name, "aliases": list(dict.fromkeys(a for key in ("aliases", "altname", "aka", "other_names") for a in _rwlive_str_list(item.get(key)))), "description": _rwlive_text(item.get("description")), "status": _rwlive_text(item.get("status")),
            "victim_count": count if count is not None else _count(item.get("victims")), "infrastructure": sites, "first_seen": _rwlive_text(item.get("firstseen") or item.get("first_seen")), "last_seen": _rwlive_text(item.get("lastseen") or item.get("last_seen")),
            "ttps": lists("ttps"), "tools": _rwlive_str_list(item.get("tools")), "malware": _rwlive_str_list(item.get("malware") or item.get("malwares") or item.get("malware_families")), "vulnerabilities": lists("vulnerabilities"),
            "negotiation_count": _count(item.get("negotiation_count")), "ransomnotes_count": _count(item.get("ransomnotes_count"))}


def normalize_rwlive_cyberattack(item: Any) -> Dict[str, Any]:
    if not isinstance(item, dict):
        return {}
    link = _safe_url(item.get("source_url") or item.get("url") or item.get("link"))
    return _present({"title": _claim_text(item.get("title") or item.get("organization") or item.get("domain"), 200), "organization": _claim_text(item.get("organization") or item.get("victim") or item.get("domain"), 200), "country": _claim_text(item.get("country"), 60),
                     "sector": _claim_text(item.get("sector") or item.get("activity"), 100), "date": _claim_time(item.get("date") or item.get("added")), "description": _claim_text(item.get("summary") or item.get("description")), "source_url": link if link.startswith("https://") and ".onion" not in link else ""})


def normalize_rwlive_ioc(item: Any, group_name: str = "") -> Dict[str, Any]:
    raw = item if isinstance(item, dict) else {"value": item}
    value = _rwlive_text(raw.get("value") or raw.get("ioc") or raw.get("indicator") or raw.get("artifact"))
    if not value:
        return {}
    kind = "hash" if re.fullmatch(r"(?i)[a-f0-9]{32,128}", value) else _rwlive_text(raw.get("type")).lower() or _rwlive_infra_type(value)
    return {"value": value[:2000], "type": kind, "group": _claim_text(raw.get("group") or raw.get("group_name") or group_name, 100), "context": _claim_text(raw.get("context") or raw.get("description")), "first_seen": _claim_time(raw.get("first_seen") or raw.get("firstseen") or raw.get("date"))}


def _yara_outline(text: Any) -> List[Dict[str, Any]]:
    """Name and metadata of each rule. The rule text itself is not kept."""
    text = text if isinstance(text, str) else ""
    heads = list(re.finditer(r"(?m)^[ \t]*(?:(?:private|global)[ \t]+)*rule[ \t]+([A-Za-z_]\w{0,127})[ \t]*(?::[ \t]*([\w \t]+?))?\s*\{", text))[:200]
    rules = []
    for at, head in enumerate(heads):
        body = text[head.end():heads[at + 1].start() if at + 1 < len(heads) else len(text)]
        meta = re.search(r"(?s)\bmeta\s*:(.*?)(?=^\s*(?:strings|condition|variables)\s*:|\Z)", body, re.M)
        facts: Dict[str, List[str]] = {}
        for name, quoted, bare in re.findall(r'(?<!\S)(\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([\w.-]+))', meta.group(1)[:20000] if meta else ""):
            facts.setdefault(name.lower(), []).append(quoted or bare)
        get = lambda *names: next((facts[n][0] for n in names if facts.get(n)), "")
        links = [_safe_url(v) for n, vs in facts.items() if re.match(r"(reference|ref|url|source|link)", n) for v in vs]
        rules.append(_present({"name": head.group(1), "tags": (head.group(2) or "").split()[:20], "author": _claim_text(get("author", "authors"), 200), "description": _claim_text(get("description", "desc"), 500), "date": _claim_text(get("date", "created", "creation_date", "last_modified", "modified"), 40),
                               "references": list(dict.fromkeys(u for u in links if u.startswith("https://") and ".onion" not in u))[:10]}))
    return rules


def _rwlive_yara(payload: Any) -> List[Dict[str, Any]]:
    """Rules as text, or as records with a file name."""
    rules = []
    for item in [payload] if isinstance(payload, str) else _rwlive_list(payload):
        raw = item if isinstance(item, dict) else {"content": item}
        file = _claim_text(raw.get("filename") or raw.get("name") or raw.get("rule_name"), 200)
        found = _yara_outline(raw.get("content") or raw.get("rule") or raw.get("yara"))
        rules += [_present({**r, "file": file}) for r in found] or ([{"name": file, "file": file}] if file else [])
    return list({(r["name"], r.get("file", "")): r for r in rules}.values())[:_RWLIVE_MOST]


def normalize_rwlive_negotiation(item: Any, group_name: str = "") -> Dict[str, Any]:
    """With its messages, which only Ransomware Intelligence reads."""
    if not isinstance(item, dict):
        return {}
    messages = item.get("messages") if isinstance(item.get("messages"), list) else []
    group = _rwlive_text(item.get("group") or item.get("group_name") or item.get("name") or group_name)
    message_count = item.get("message_count") or item.get("messages_count") or item.get("count") or item.get("chats") or item.get("negotiation_count") or len(messages)
    return {"id": _rwlive_text(item.get("id") or item.get("chat_id")) or (group if message_count and not messages else ""), "group": group, "victim": _rwlive_text(item.get("victim") or item.get("organization")), "started": _rwlive_text(item.get("started") or item.get("start") or item.get("created_at")),
            "ended": _rwlive_text(item.get("ended") or item.get("end") or item.get("updated_at")), "initial_demand": item.get("initialransom") or item.get("initial_demand"), "final_demand": item.get("negotiatedransom") or item.get("final_demand"), "paid": item.get("paid"), "message_count": message_count, "messages": messages, "source": "ransomware.live"}


def _rwlive_result(query: str, api: str, answers: List[Tuple[str, Dict[str, Any]]], victims: Any = (), joined: int = 0, limit: int = _RWLIVE_MOST, offset: int = 0, total: Any = None, empty: str = "", **more: Any) -> Dict[str, Any]:
    """`answers` are the requests by section. A record that does not exist is no failure."""
    errors = [{"section": section, **{k: a[k] for k in ("error", "error_code", "retry_after", "missing_key", "auth_error", "rate_limited", "timeout", "provider_unavailable") if k in a}} for section, a in answers if a.get("error") and not a.get("not_found")]
    page, pagination = _rwlive_paginate(list(victims), limit, offset)
    good = [a for _, a in answers if not a.get("error")]
    out = {"source": "Ransomware.live", "api": api, "query": query, "victims": page, "summary": _claim_summary(page, joined), "pagination": pagination, "coverage": {"loaded": len(page), "total": max(pagination["total"], _count(total) or 0), "requested": [section for section, _ in answers]},
           "collected_at": min(filter(None, (a.get("_collected_at") for a in good)), default=""), "cached": bool(good) and all(a.get("_cached") for a in good), "attribution": "Source: Ransomware.live (https://www.ransomware.live/)", **{k: v for k, v in more.items() if v not in (None, [], {})}}
    return _claim_answer(out, bool(page or offset or any(v not in (None, [], {}) for v in more.values())), errors, empty or "Ransomware.live has no group or victim claim for this name. It lists only what it saw on leak sites.")


def _rwlive_permitted(result: Any) -> Any:
    """What IOC Search shows, saves and sends: no addresses of leak sites, texts of ransom notes, or messages and demands of negotiations."""
    if not isinstance(result, dict):
        return result
    out = dict(result)
    if out.get("groups"):
        def group(g: Dict[str, Any]) -> Dict[str, Any]:
            sites = g.get("infrastructure") or []
            codes = lambda value, pattern: list(dict.fromkeys(re.findall(pattern, json.dumps(value, default=str))))[:80]
            return _present({"name": _claim_text(g.get("name"), 100), "aliases": [_claim_text(a, 100) for a in g.get("aliases") or []][:40], "description": _claim_text(g.get("description"), 2000), "status": _claim_text(g.get("status"), 40), "victim_count": g.get("victim_count"), "first_seen": _claim_time(g.get("first_seen")), "last_seen": _claim_time(g.get("last_seen")),
                             "techniques": codes(g.get("ttps"), r"\bT\d{4}(?:\.\d{3})?\b"), "vulnerabilities": codes(g.get("vulnerabilities"), r"\bCVE-\d{4}-\d{4,7}\b"), "tools": [_claim_text(t, 100) for t in g.get("tools") or []][:60], "malware": [_claim_text(t, 100) for t in g.get("malware") or []][:60],
                             "sites": len(sites), "sites_online": sum(s.get("status") == "online" for s in sites) if any(s.get("status") for s in sites) else None, "negotiation_count": g.get("negotiation_count"), "ransomnotes_count": g.get("ransomnotes_count")})
        out["groups"] = [group(g) for g in out["groups"]]
    if out.get("negotiations"):
        out["negotiations"] = [_present({"group": _claim_text(n.get("group"), 100), "started": _claim_time(n.get("started")), "ended": _claim_time(n.get("ended")), "message_count": _count(n.get("message_count"))}) for n in out["negotiations"]]
    return out


def _rwlive_ioc(query: Any, value: str, api_key: str = "") -> Dict[str, Any]:
    """A Ransomware.live lookup of IOC Search."""
    return _rwlive_permitted(query(value, api_key))


def _rwlive_victims(query: str, api_key: str, pro_path: str, pro_params: Dict[str, Any], public_path: str, limit: int, offset: int, group: str = "", timeout: int = 25, empty: str = "") -> Dict[str, Any]:
    pro = _rwlive_has_pro_key(api_key)
    shape = functools.partial(_rwlive_claims, group=group)
    answer = _rwlive_get(pro_path, {k: str(v).strip() for k, v in pro_params.items() if v}, api_key, timeout=timeout, pro=True, shape=shape) if pro else _rwlive_get(public_path, timeout=timeout, shape=shape)
    data = answer.get("data") or {}
    return _rwlive_result(query, "pro" if pro else "public", [("Victims", answer)], data.get("claims") or [], data.get("joined") or 0, limit, offset, empty=empty)


def query_ransomware_live_victims(keyword: str, api_key: str = "", limit: int = _RWLIVE_MOST, offset: int = 0) -> Dict[str, Any]:
    keyword = (keyword or "").strip()
    if not keyword:
        return {"error": "Ransomware.live needs a name to search for.", "error_code": "request"}
    return _rwlive_victims(keyword, api_key, "victims/search", {"q": keyword}, f"searchvictims/{urllib.parse.quote(keyword, safe='')}", limit, offset, timeout=20, empty="Ransomware.live has no victim claim that matches this value. It lists only what it saw on leak sites.")


def query_ransomware_live_group(group_name: str, api_key: str = "") -> Dict[str, Any]:
    """One group with everything the provider sends. IOC Search reads it through _rwlive_permitted."""
    group_name = (group_name or "").strip()
    if not group_name:
        return {"error": "Ransomware.live needs the name of a group.", "error_code": "request"}
    pro, slug = _rwlive_has_pro_key(api_key), urllib.parse.quote(group_name, safe="")

    def shape(payload: Any) -> Dict[str, Any]:
        item = payload[0] if isinstance(payload, list) and payload else payload
        group = normalize_rwlive_group(item)
        return {"group": group if group.get("name") else {}, **(_rwlive_claims(item["victims"], _claim_text(group["name"], 100)) if isinstance(item, dict) and isinstance(item.get("victims"), list) else {})}
    answer = _rwlive_get(f"groups/{slug}" if pro else f"group/{slug}", api_key=api_key, pro=pro, shape=shape)
    data = answer.get("data") or {}
    return _rwlive_result(group_name, "pro" if pro else "public", [("Group", answer)], data.get("claims") or [], data.get("joined") or 0, total=(data.get("group") or {}).get("victim_count"), groups=[data["group"]] if data.get("group") else [], empty="Ransomware.live has no group with this name.")


def query_ransomware_live_group_victims(group_name: str, api_key: str = "", limit: int = 50, offset: int = 0, year: str = "", month: str = "", date: str = "") -> Dict[str, Any]:
    group_name = (group_name or "").strip()
    if not group_name:
        return {"error": "Ransomware.live needs the name of a group.", "error_code": "request"}
    return _rwlive_victims(group_name, api_key, "victims/", {"group": group_name, "year": year, "month": month, "date": date}, f"groupvictims/{urllib.parse.quote(group_name, safe='')}", limit, offset, group=group_name, timeout=30)


def query_ransomware_live_recent_victims(api_key: str = "", limit: int = 50, offset: int = 0, order: str = "discovered") -> Dict[str, Any]:
    return _rwlive_victims("recent victims", api_key, "victims/recent", {"order": order if order in ("discovered", "attacked") else "discovered"}, "recentvictims", limit, offset)


def query_ransomware_live_country(country_code: str, api_key: str = "", limit: int = _RWLIVE_MOST, offset: int = 0, year: str = "", month: str = "", date: str = "") -> Dict[str, Any]:
    code = (country_code or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", code):
        text = "Ransomware.live needs a country code of two letters, such as DE."
        return {"error": text, "error_code": "request", "lookup_status": "not_applicable", "note": text}
    return _rwlive_victims(code, api_key, "victims/", {"country": code, "year": year, "month": month, "date": date}, f"countryvictims/{code}", limit, offset, empty="Ransomware.live has no victim claim for this country.")


def query_ransomware_live_sector(sector: str, api_key: str = "", country_code: str = "", limit: int = _RWLIVE_MOST, offset: int = 0, year: str = "", month: str = "", date: str = "") -> Dict[str, Any]:
    sector, code = (sector or "").strip(), (country_code or "").strip().upper()
    if not sector:
        return {"error": "Ransomware.live needs the name of a sector.", "error_code": "request"}
    return _rwlive_victims(sector, api_key, "victims/", {"sector": sector, "country": code, "year": year, "month": month, "date": date}, "/".join(urllib.parse.quote(p, safe="") for p in ("sectorvictims", sector, code) if p), limit, offset, timeout=30, empty="Ransomware.live has no victim claim for this sector.")


def query_ransomware_live_cyberattacks(api_key: str = "", recent: bool = True, limit: int = 50, offset: int = 0, country: str = "", year: str = "", month: str = "") -> Dict[str, Any]:
    pro = _rwlive_has_pro_key(api_key)
    shape = lambda payload: [a for a in map(normalize_rwlive_cyberattack, _rwlive_list(payload)) if a]
    params = {k: str(v).strip() for k, v in {"country": country.upper(), **({} if recent else {"year": year, "month": month})}.items() if v}
    answer = _rwlive_get(("press/recent" if recent else "press/all") if pro else "recentcyberattacks" if recent else "allcyberattacks", params if pro else {}, api_key, timeout=25, pro=pro, shape=shape)
    page, pagination = _rwlive_paginate(answer.get("data") or [], limit, offset)
    return {**_rwlive_result("reported attacks", "pro" if pro else "public", [("Reported attacks", answer)], cyberattacks=page), "pagination": pagination}


def query_ransomware_live_yara(group_name: str, api_key: str = "") -> Dict[str, Any]:
    """The rules that Ransomware.live lists for a group. One request."""
    group_name = (group_name or "").strip()
    if not group_name:
        return {"error": "Ransomware.live needs the name of a group.", "error_code": "request"}
    pro = _rwlive_has_pro_key(api_key)
    answer = _rwlive_get(f"yara/{urllib.parse.quote(group_name, safe='')}", api_key=api_key, text=not pro, pro=pro, shape=_rwlive_yara)
    return _rwlive_result(group_name, "pro" if pro else "public", [("YARA rules", answer)], yara=answer.get("data") or [], empty="Ransomware.live lists no YARA rule for this name.")


def query_ransomware_live_victim_detail(victim_id: str, api_key: str = "") -> Dict[str, Any]:
    victim_id = (victim_id or "").strip()
    if not victim_id:
        return {"error": "Ransomware.live needs the ID of a record.", "error_code": "request"}
    answer = _rwlive_get(f"victim/{urllib.parse.quote(victim_id, safe='')}", api_key=api_key, pro=True, shape=_rwlive_claims)
    return _rwlive_result(victim_id, "pro", [("Record", answer)], (answer.get("data") or {}).get("claims") or [])


def _rwlive_pro_records(name: str, query: str, endpoint: str, api_key: str, normalize: Any, keep: Any, limit: int, offset: int, params: Dict[str, Any] = None) -> Dict[str, Any]:
    answer = _rwlive_get(endpoint, params, api_key, timeout=25, pro=True)
    page, pagination = _rwlive_paginate([r for r in map(normalize, _rwlive_list(answer.get("data"))) if r and keep(r)], limit, offset)
    return {**_rwlive_result(query, "pro", [(name.replace("_", " ").capitalize(), answer)], **{name: page}), "pagination": pagination}


def query_ransomware_live_iocs(group_name: str = "", api_key: str = "", ioc_type: str = "", limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    group_name, ioc_type = (group_name or "").strip(), (ioc_type or "").strip().lower()
    if ioc_type not in {"", "md5", "sha1", "sha256", "hash", "ip", "domain", "url", "email", "btc"}:
        return {"error": "Ransomware.live does not know this type of indicator.", "error_code": "request"}
    return _rwlive_pro_records("iocs", group_name or "all indicators", f"iocs/{urllib.parse.quote(group_name, safe='')}" if group_name else "iocs", api_key, lambda x: normalize_rwlive_ioc(x, group_name), lambda r: r["value"], limit, offset, {"type": ioc_type} if ioc_type else {})


def query_ransomware_live_ransom_notes(group_name: str, api_key: str = "", note_name: str = "", limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    """The names of the notes. Their texts are not passed on."""
    group_name = (group_name or "").strip()
    if not group_name:
        return {"error": "Ransomware.live needs the name of a group.", "error_code": "request"}

    def note(item: Any) -> Dict[str, Any]:
        raw = item if isinstance(item, dict) else {"filename": item}
        return _present({"group": group_name, "filename": _claim_text(raw.get("filename") or raw.get("name") or raw.get("note") or raw.get("id") or note_name, 200), "extension": _claim_text(raw.get("extension"), 20)})
    return _rwlive_pro_records("ransom_notes", group_name, "/".join(urllib.parse.quote(p, safe="") for p in ("ransomnotes", group_name, (note_name or "").strip()) if p), api_key, note, lambda r: r.get("filename"), limit, offset)


def query_ransomware_live_negotiations(group_name: str = "", api_key: str = "", chat_id: str = "", limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    group_name, chat_id = (group_name or "").strip(), (chat_id or "").strip()
    return _rwlive_pro_records("negotiations", group_name or "negotiations", "/".join(urllib.parse.quote(p, safe="") for p in ("negotiations", group_name, chat_id if group_name else "") if p), api_key, lambda x: normalize_rwlive_negotiation(x, group_name), lambda r: r["id"] or r["message_count"], limit, offset)


def query_ransomware_live_stats(api_key: str = "") -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        body = payload if isinstance(payload, dict) else {}
        stats = body.get("stats") if isinstance(body.get("stats"), dict) else body
        return _present({"total_victims": _count(stats.get("victims")), "total_groups": _count(stats.get("groups")), "total_press": _count(stats.get("press")), "last_update": _claim_time(body.get("last_update") or stats.get("last_update"))})
    answer = _rwlive_get("stats", api_key=api_key, pro=True, shape=shape)
    return _rwlive_result("statistics", "pro", [("Statistics", answer)], statistics=answer.get("data") or {})


def query_ransomware_live_sectors(api_key: str = "") -> Dict[str, Any]:
    answer = _rwlive_get("listsectors", api_key=api_key, pro=True)
    return _rwlive_result("sectors", "pro", [("Sectors", answer)], statistics={"sectors": [t for t in (_claim_text(s, 100) for s in _rwlive_list(answer.get("data"))) if t]} if answer.get("data") else {})


def query_ransomware_live_validate(api_key: str = "") -> Dict[str, Any]:
    """Whether API-PRO accepts the key (documented GET /validate). Started only by the analyst."""
    answer = _rwlive_get("validate", api_key=api_key, timeout=15, pro=True, shape=lambda _: {})
    return {k: v for k, v in answer.items() if not k.startswith("_")} if answer.get("error") else {"valid": True, "source": "Ransomware.live", "api": "pro", "checked_at": answer.get("_collected_at", "")}


def query_ransomware_live(keyword: str, api_key: str = "") -> Dict[str, Any]:
    """The lookup of a keyword of any kind: the group of that name and the claims that match. Two requests."""
    keyword = (keyword or "").strip()
    if not keyword:
        return {"error": "Ransomware.live needs a name to search for.", "error_code": "request"}
    with ThreadPoolExecutor(max_workers=2) as executor:
        parts = [f.result() for f in (executor.submit(query_ransomware_live_group, keyword, api_key), executor.submit(query_ransomware_live_victims, keyword, api_key))]
    victims, joined = _join_claims([dict(v) for p in parts for v in p.get("victims") or []])
    times = [p.get("collected_at") for p in parts if p.get("collected_at")]
    good = [p for p in parts if not p.get("error")]
    out = _rwlive_result(keyword, "pro" if _rwlive_has_pro_key(api_key) else "public", [(name, {k: v for k, v in p.items() if k in ("error", "error_code", "retry_after", "auth_error", "rate_limited", "timeout", "provider_unavailable", "missing_key")}) for name, p in zip(("Group", "Victims"), parts)],
                         victims, joined + sum((p.get("summary") or {}).get("joined") or 0 for p in good), total=max([(p.get("coverage") or {}).get("total") or 0 for p in good] or [0]), groups=[g for p in good for g in p.get("groups") or []])
    if not out.get("error"):
        out.update(collected_at=min(times, default=""), cached=bool(good) and all(p.get("cached") for p in good))
    return out


ORKL_API_BASE = "https://orkl.eu/api/v1"
_ORKL_CACHE: Dict[str, Any] = {}
_ORKL_LIMIT_BYTES = 12 * 1024 * 1024
_ORKL_INTERVAL = 1.0  # ORKL documents no rate limit, so MANTIS keeps a pause of its own
_ORKL_STEP, _ORKL_MOST = 20, 200  # reports of the first request, and of the last Load More
_ORKL_MATCHES = ("structured", "text", "actor", "metadata", "phrase", "keyword")  # the strongest first


def _orkl_get(path: str, params: Dict[str, Any], shape: Any, ttl: int = 3600) -> Dict[str, Any]:
    """One request to ORKL. `shape` keeps only what MANTIS uses, so report texts and unknown fields never reach the cache."""
    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code == 200:
            if isinstance(payload, dict) and str(payload.get("status") or "").lower() in ("error", "fail", "failed"):
                return _provider_error("ORKL CTI", 200, payload.get("message"), kind="provider")
            return None if isinstance(payload, (dict, list)) else _unreadable("ORKL CTI")
        if resp.status_code == 404 and "/entry/" in path:
            return {"error": "ORKL CTI has no such record.", "error_code": "not_found"}
        message = payload.get("message") if isinstance(payload, dict) else ""
        kind = "request" if resp.status_code in (400, 406) else ""
        return _provider_error("ORKL CTI", resp.status_code, message, retry_after=_retry_after(resp), kind=kind)

    # ORKL has no keys. A fixed name keeps the shared code for waiting, caching by analyst and errors.
    return _provider_request("orkl", "ORKL CTI", "no-key-needed", _ORKL_CACHE, f"{path}?{urllib.parse.urlencode(sorted(params.items()))}|{shape.__name__}", _ORKL_INTERVAL,
                             lambda _: _bounded_get(f"{ORKL_API_BASE}{path}", _ORKL_LIMIT_BYTES, 30, headers={"User-Agent": MALWARE_NEWS_UA, "Accept": "application/json"}, params=params),
                             read, lambda _: ttl, shape)


def _orkl_data(payload: Any) -> Any:
    return payload.get("data") if isinstance(payload, dict) and "data" in payload else payload


def _orkl_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [value] if value not in (None, "", {}) else []


def _orkl_text(value: Any, limit: int = 300) -> str:
    if isinstance(value, dict):
        value = value.get("main_name") or value.get("name") or value.get("title") or ""
    return re.sub(r"\s+", " ", str(value)).strip()[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def _orkl_names(value: Any, most: int = 40) -> List[str]:
    return list(dict.fromkeys(filter(None, (_orkl_text(v, 200) for v in _orkl_list(value)))))[:most]


def _orkl_time(value: Any) -> str:
    """A date as ORKL states it. The year 1 stands for an unknown date."""
    found = re.match(r"((?:19|20)\d\d-\d\d-\d\d)(?:[T ](\d\d:\d\d:\d\d)(?:\.\d+)?(Z|[+-]\d\d:?\d\d)?)?", str(value or ""))
    if not found:
        return ""
    try:
        datetime.strptime(found.group(1), "%Y-%m-%d")
    except ValueError:
        return ""
    return found.group(1) + (f"T{found.group(2)}{found.group(3) or ''}" if found.group(2) else "")


def _orkl_link(value: Any, own: bool = False) -> str:
    """A web address that MANTIS may show as a link. `own` accepts only files of ORKL itself."""
    text = value.strip() if isinstance(value, str) else ""
    try:
        parts = urllib.parse.urlsplit(text)
        host, _ = (parts.hostname or "").lower(), parts.port
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or "." not in host or "@" in parts.netloc or re.search(r"[\s<>\"'\\\x00-\x1f]", text) or len(text) > 2000:
        return ""
    if own and not (parts.scheme == "https" and (host == "orkl.eu" or host.endswith(".orkl.eu"))):
        return ""
    return _safe_url(text)


def _orkl_site(link: str) -> str:
    """The web site of a reference. For an archived copy this is the site of the original."""
    link = re.sub(r"^https?://web\.archive\.org/web/\d+[a-z_]*/(?=https?://)", "", link)
    host = (urllib.parse.urlsplit(link).hostname or "").lower()
    return "" if host in ("web.archive.org", "orkl.eu") else re.sub(r"^www\.", "", host)


def normalize_orkl_actor(actor: Any) -> Dict[str, Any]:
    """An entry of one taxonomy. The same actor can have an entry in each taxonomy."""
    if isinstance(actor, str):
        actor = {"main_name": actor}
    if not isinstance(actor, dict):
        return {}
    name = _orkl_text(actor.get("main_name") or actor.get("name") or actor.get("title"), 200)
    if not name:
        return {}
    source_id = _orkl_text(actor.get("source_id"), 80)
    return _present({"id": _orkl_text(actor.get("id") or actor.get("uuid"), 80), "name": name, "aliases": [a for a in _orkl_names(actor.get("aliases")) if a.lower() != name.lower()],
                     "tools": _orkl_names(actor.get("tools")), "source_name": _orkl_text(actor.get("source_name"), 80) or ("" if re.fullmatch(r"[0-9a-f-]{36}", source_id) else source_id)})


def _orkl_match(report: Dict[str, Any], query: str, exact: bool) -> Dict[str, str]:
    """Why a report belongs to the answer, as far as the returned fields show it. ORKL itself does not state a reason."""
    fields = [("title", _orkl_text(report.get("title"), 1000)), ("title", _orkl_text(report.get("llm_title"), 1000)), *(("report name", n) for n in _orkl_names(report.get("report_names"))),
              *(("reference", r) for r in _orkl_names(report.get("references") or report.get("original_urls")))]
    text = next((v for v in (report.get("snippet"), report.get("excerpt"), report.get("plain_text")) if isinstance(v, str) and v.strip()), "")
    if exact:
        if _report_contains_exact_ioc({"extracted_iocs": report.get("extracted_iocs") or report.get("iocs")}, query):
            return {"match": "structured", "match_field": "extracted indicators"}
        if text and _text_contains_exact_ioc(text, query):
            return {"match": "text", "match_field": "report text", **_orkl_context(text, query)}
        field = next((name for name, value in fields if _text_contains_exact_ioc(value, query)), "")
        return {"match": "metadata", "match_field": field} if field else {"match": "phrase"}
    low = query.strip().strip('"').lower()
    for actor in _orkl_list(report.get("threat_actors")):
        known = normalize_orkl_actor(actor)
        if low and low in [n.lower() for n in [known.get("name", ""), *known.get("aliases", [])]]:
            return {"match": "actor", "match_field": "threat actor"}
    field = next((name for name, value in fields if low and low in value.lower()), "")
    return {"match": "metadata", "match_field": field} if field else {"match": "keyword", **_orkl_context(text, low)}


def _orkl_context(text: str, term: str) -> Dict[str, str]:
    """At most 200 characters around the match. The text itself is not kept."""
    at = text.lower().find(term.lower()) if term else -1
    if at < 0:
        return {}
    part = re.sub(r"\s+", " ", text[max(0, at - 80):at + len(term) + 80]).strip()[:200]
    return {"context": re.sub(r"[^\s@]+@[^\s@]+\.[a-z]{2,}", "REDACTED", part, flags=re.I)}


def normalize_orkl_report(report: Any, query: str = "", exact: bool = False) -> Dict[str, Any]:
    """The description of a report, without its text. ORKL has no field for the publication date: some report names begin with it."""
    if not isinstance(report, dict):
        return {}
    names = _orkl_names(report.get("report_names"), 10)
    title = _orkl_text(report.get("title"), 500)
    generated = not title and _orkl_text(report.get("llm_title"), 500)
    title = title or generated or next(iter(names), "")
    links = list(dict.fromkeys(filter(None, map(_orkl_link, _orkl_list(report.get("references") or report.get("original_urls"))))))[:20]
    files = report.get("files") if isinstance(report.get("files"), dict) else {}
    published, basis = next((_orkl_time(report.get(k)) for k in ("published_at", "publication_date", "published") if _orkl_time(report.get(k))), ""), "provider"
    if not published:
        published, basis = next((_orkl_time(n)[:10] for n in [title, *names] if re.match(r"\d{4}-\d\d-\d\d\b", n) and _orkl_time(n)), ""), "report_name"
    sha1 = _orkl_text(report.get("sha1_hash"), 40).lower()
    tlp = re.fullmatch(r"(?:tlp:)?\s*(red|amber(?:\+strict)?|green|clear|white)", _orkl_text(report.get("tlp")).lower())
    size = report.get("file_size")
    out = _present({
        "id": _orkl_text(report.get("id") or report.get("uuid"), 80), "title": title, "title_generated": bool(generated) or None, "report_names": [n for n in names if n != title],
        "publisher": _orkl_text(report.get("publisher"), 200), "publisher_site": next(filter(None, map(_orkl_site, links)), ""), "authors": _orkl_names(report.get("authors")), "language": _orkl_text(report.get("language"), 20),
        "published": published, "published_basis": basis if published else "", "file_created": _orkl_time(report.get("file_creation_date")), "file_modified": _orkl_time(report.get("file_modification_date")),
        "added_at": _orkl_time(report.get("created_at")), "updated_at": _orkl_time(report.get("updated_at")), "sha1_hash": sha1 if re.fullmatch(r"[0-9a-f]{40}", sha1) else "",
        "file_size": size if isinstance(size, int) and not isinstance(size, bool) and size > 0 else None, "references": links,
        "files": _present({name: _orkl_link(files.get(name), own=True) for name in ("pdf", "text", "img")}), "sources": _orkl_names(report.get("sources"), 20),
        "threat_actors": list({(a.get("id") or f"{a['name']}|{a.get('source_name', '')}"): a for a in map(normalize_orkl_actor, _orkl_list(report.get("threat_actors"))) if a}.values())[:60],
        "malware": _orkl_names(report.get("malware") or report.get("malware_families")), "campaigns": _orkl_names(report.get("campaigns")), "tags": _orkl_names(report.get("tags")),
        "techniques": [t for t in _orkl_names(report.get("mitre_attack") or report.get("attack_techniques")) if re.match(r"(T\d{4}(\.\d{3})?|TA\d{4})\b", t)], "tlp": f"TLP:{tlp.group(1).upper()}" if tlp else ""})
    if not out.get("id") and not title:
        return {}
    return {**out, "title": title or "Untitled report", **(_orkl_match(report, query, exact) if query else {})}


_ORKL_INDICATORS = 1000


def _orkl_indicators(payload: Any) -> Dict[str, Any]:
    """The documented answer of GET /library/entry/{uuid}/iocs: values that ORKL extracted by machine from the text of a report. Prepared with synthetic answers only: no lookup sends this request yet, see docs/ioc-providers.md.

    ORKL states that its notes about well-known values never mean that a value is harmless."""
    data = _orkl_data(payload)
    if not isinstance(data, dict) or not isinstance(data.get("analysed"), bool) or data["analysed"] and not isinstance(data.get("iocs"), list):
        return _unexpected("ORKL CTI")
    rows, found = data.get("iocs") or [], {}
    for row in rows:
        value = _orkl_text(row.get("value"), 500) if isinstance(row, dict) else ""
        if value and len(found) < _ORKL_INDICATORS:
            kind = _orkl_text(row.get("type"), 40)
            found.setdefault((kind, value), _present({"type": kind, "value": _safe_url(value) or value if re.match(r"\w+://", value) else value, "mentions": _count(row.get("count")), "reports": _count(row.get("report_count")),
                                                      "notes": list(dict.fromkeys([*_orkl_names(row.get("labels"), 10), *_orkl_names(row.get("warninglists"), 10)]))}))
    return {"analysed": data["analysed"], "total": len(rows), "items": list(found.values())}


def _orkl_title_key(report: Dict[str, Any]) -> str:
    return re.sub(r"[\W_]+", "", re.sub(r"^\d{4}-\d\d-\d\d\s*[-:]?\s*", "", report.get("title", "")).lower())


def _orkl_page_key(link: str) -> str:
    """A reference without the parts that do not name the page. A start page names no report."""
    parts = urllib.parse.urlsplit(re.sub(r"^https?://web\.archive\.org/web/\d+[a-z_]*/(?=https?://)", "", link))
    query = "&".join(p for p in parts.query.split("&") if p and not re.match(r"(utm_|fbclid|gclid|ref=)", p))
    path = parts.path.rstrip("/")
    return f"{re.sub(r'^www[.]', '', (parts.hostname or '').lower())}{path}?{query}" if path or query else ""


def _orkl_unique(reports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Each report once. The same ID or file hash is enough. The same page counts only together with the same title,
    because one page can list many reports. The same title alone is not enough."""
    out: List[Dict[str, Any]] = []
    owner: Dict[str, int] = {}
    for report in reports:
        title = _orkl_title_key(report)
        keys = [f"id:{report['id']}"] if report.get("id") else []
        keys += [f"sha1:{report['sha1_hash']}"] if report.get("sha1_hash") else []
        keys += [f"page:{page}|{title}" for page in map(_orkl_page_key, report.get("references", [])) if page and title]
        at = next((owner[k] for k in keys if k in owner), None)
        if at is None:
            at = len(out)
            out.append(dict(report))
        else:
            kept = out[at]
            merged = {name: list(dict.fromkeys([*kept.get(name, []), *report.get(name, [])])) for name in ("report_names", "references", "sources", "authors", "malware", "campaigns", "tags", "techniques")}
            actors = {(a.get("id") or f"{a['name']}|{a.get('source_name', '')}"): a for a in [*kept.get("threat_actors", []), *report.get("threat_actors", [])]}
            better = min((kept, report), key=lambda r: _ORKL_MATCHES.index(r["match"]) if r.get("match") in _ORKL_MATCHES else 99)
            out[at] = _present({**report, **kept, **merged, "threat_actors": list(actors.values()), **{k: better.get(k) for k in ("match", "match_field", "context")},
                                "other_ids": list(dict.fromkeys([*kept.get("other_ids", []), *([report["id"]] if report.get("id") and report["id"] != kept.get("id") else [])]))})
        owner.update({k: at for k in keys if k not in owner})
    return out


def _orkl_relationships(reports: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """What a report mentions. A mention is no attribution."""
    return [{"source": r.get("title"), "source_id": r.get("id"), "source_type": "report", "relation": relation, "target": target, "target_type": kind}
            for r in reports for relation, kind, targets in (("mentions_actor", "threat_actor", dict.fromkeys(a["name"] for a in r.get("threat_actors", []))), ("published_from", "source", r.get("sources", []))) for target in targets]


def _orkl_answer(category: str, found: Dict[str, Any], **parts: Any) -> Dict[str, Any]:
    if found.get("error"):
        if found.get("error_code") == "not_found":
            return {"source": "ORKL", "category": category, "lookup_status": "no_records", "note": "ORKL CTI has no such record.", "collected_at": _utc_now()}
        return {"source": "ORKL", **found}
    return {"source": "ORKL", "category": category, "collected_at": found.get("_collected_at"), "cached": bool(found.get("_cached")), **parts}


def query_orkl(keyword: str, limit: int = _ORKL_STEP, offset: int = 0, mode: str = "keyword") -> Dict[str, Any]:
    """Reports of the full-text search of ORKL, in one request.

    The search has no documented offset. Load More therefore asks again for the same search with a higher limit.
    `mode` is exact for an indicator: it is then searched as a phrase, and each report states how far the match was confirmed."""
    exact = mode == "exact"
    query = (keyword or "").strip()
    query = (refang_value(query) if exact and is_defanged(query) else query).replace('"', " ").strip() if exact else query
    if not query or len(query) > 500 or re.search(r"[\x00-\x1f]", query):
        return {"source": "ORKL", "error": "ORKL CTI was not queried, because the search text is empty, too long or has control characters.", "error_code": "request"}
    try:
        size = max(1, min(int(limit or _ORKL_STEP) + max(0, int(offset or 0)), _ORKL_MOST))
    except (TypeError, ValueError):
        size = _ORKL_STEP

    def shape(payload: Any) -> Dict[str, Any]:
        rows = _orkl_data(payload)
        if rows is None:
            rows = []
        if not isinstance(rows, list):
            return _unexpected("ORKL CTI")
        reports = [normalize_orkl_report(row, query, exact) for row in rows[:_ORKL_MOST]]
        unread = sum(not r for r in reports)
        return _unexpected("ORKL CTI") if unread and unread == len(reports) else {"returned": len(rows), "unread": unread, "reports": _orkl_unique([r for r in reports if r])}

    shape.__name__ = f"search-{'exact' if exact else 'keyword'}"
    found = _orkl_get("/library/search", {"query": f'"{query}"' if exact else query, "limit": size}, shape, 600)
    if found.get("error"):
        return _orkl_answer("report_evidence", found)
    reports, shown = found["reports"], _safe_url(query) if re.match(r"\w+://", query) else query
    full = found["returned"] >= size
    # The entries of the actors are the same in many reports, so they are sent once.
    actors: Dict[str, Dict[str, Any]] = {}
    slim = []
    for report in reports:
        refs = []
        for actor in report.get("threat_actors", []):
            key = actor.get("id") or f"{actor['name']}|{actor.get('source_name', '')}"
            actors.setdefault(key, {**actor, "id": key})
            refs.append(key)
        slim.append({**{k: v for k, v in report.items() if k != "threat_actors"}, **_present({"actor_ids": refs})})
    out = _orkl_answer("report_evidence", found, query=shown, mode="exact" if exact else "keyword", reports=slim, actors=list(actors.values()),
                       summary=_present({"returned": found["returned"], "unique": len(reports), "duplicates": found["returned"] - found["unread"] - len(reports), "unread": found["unread"],
                                         "matches": {m: n for m in _ORKL_MATCHES if (n := sum(r.get("match") == m for r in reports))}}),
                       pagination={"limit": size, "next_limit": min(size + _ORKL_STEP, _ORKL_MOST) if full and size < _ORKL_MOST and shown == query else None, "complete": not full})
    if not reports:
        out.update(lookup_status="no_records", note="ORKL CTI returned no report for this " + ("indicator." if exact else "search."))
    return out


def query_orkl_exact(indicator: str) -> Dict[str, Any]:
    return query_orkl(indicator, mode="exact")


def _orkl_entry(path: str, category: str) -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        report = normalize_orkl_report(_orkl_data(payload))
        return {"report": report} if report else _unexpected("ORKL CTI")
    found = _orkl_get(path, {}, shape)
    report = found.get("report") or {}
    return _orkl_answer(category, found, report=report, relationships=_orkl_relationships([report]) if report else [])


def query_orkl_library_entry(uuid: str) -> Dict[str, Any]:
    return _orkl_entry(f"/library/entry/{urllib.parse.quote(uuid, safe='')}", "report_detail")


def query_orkl_report_sha1(sha1: str) -> Dict[str, Any]:
    """The hash of a report file, not of a malware sample."""
    return _orkl_entry(f"/library/entry/sha1/{urllib.parse.quote(sha1, safe='')}", "report_sha1_match")


def _orkl_rows(path: str, category: str, name: str, normalize: Any, params: Dict[str, Any], ttl: int = 3600) -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        rows = _orkl_data(payload)
        return {"rows": [row for row in map(normalize, rows) if row]} if isinstance(rows, list) else _unexpected("ORKL CTI")
    found = _orkl_get(path, params, shape, ttl)
    return _orkl_answer(category, found, **{name: found.get("rows", [])})


def query_orkl_threat_actors(limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    return _orkl_rows("/ta/entries", "threat_actor", "threat_actors", normalize_orkl_actor, {"limit": limit, "offset": offset})


def query_orkl_threat_actor(uuid: str) -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        raw = _orkl_data(payload)
        actor = normalize_orkl_actor(raw)
        reports = [_present({k: r.get(k) for k in ("id", "title", "published", "published_basis", "publisher_site", "references")}) for r in map(normalize_orkl_report, _orkl_list(raw.get("reports"))[:200]) if r] if isinstance(raw, dict) else []
        return {"actor": {**actor, **_present({"linked_reports": reports})}} if actor else _unexpected("ORKL CTI")
    found = _orkl_get(f"/ta/entry/{urllib.parse.quote(uuid, safe='')}", {}, shape)
    return _orkl_answer("threat_actor_profile", found, threat_actor=found.get("actor", {}))


def _orkl_source(source: Any) -> Dict[str, Any]:
    if not isinstance(source, dict):
        return {}
    return _present({"id": _orkl_text(source.get("id"), 80), "name": _orkl_text(source.get("name"), 200), "description": _orkl_text(source.get("description"), 500), "url": _orkl_link(source.get("url"))})


def query_orkl_sources(limit: int = 50, offset: int = 0) -> Dict[str, Any]:
    """The list has no parameters for a part of it, so MANTIS cuts it."""
    out = _orkl_rows("/source/entries", "source", "sources", _orkl_source, {})
    return {**out, "sources": out["sources"][offset:offset + limit]} if out.get("sources") else out


def query_orkl_source(uuid: str) -> Dict[str, Any]:
    def shape(payload: Any) -> Dict[str, Any]:
        source = _orkl_source(_orkl_data(payload))
        return {"entry": source} if source else _unexpected("ORKL CTI")
    found = _orkl_get(f"/source/entry/{urllib.parse.quote(uuid, safe='')}", {}, shape)
    return _orkl_answer("source_profile", found, source_profile=found.get("entry", {}))


def query_orkl_news(limit: int = 20, offset: int = 0) -> Dict[str, Any]:
    def item(row: Any) -> Dict[str, Any]:
        return _present({"id": _orkl_text(row.get("id"), 80), "title": _orkl_text(row.get("title"), 500), "link": _orkl_link(row.get("link")), "feed_name": _orkl_text(row.get("feed_name"), 100), "published_at": _orkl_time(row.get("published_at")),
                         "threat_actors": _orkl_names(row.get("threat_actors"))}) if isinstance(row, dict) else {}
    return _orkl_rows("/news/entries", "news", "news", item, {"limit": limit, "offset": offset}, 600)


# ---------------------------------------------------------------------------
# Batch 1 passive providers: Mnemonic PDNS, URLhaus, GreyNoise
# Community (v3), crt.sh, RIPEstat, LeakIX.
# Strictly READ-ONLY. No submissions, downloads, scans, crawls, rescans,
# probing, or target contact anywhere in this section. A zero result stays
# a zero result; provider failures are isolated per call.
# BGPView: public API currently unreachable (DNS fails, 2026-09-11), so it
# is skipped entirely — no scraping, no mirrors, no substitution.
# ---------------------------------------------------------------------------
PROVIDER_BASES = {
    "mnemonic": "https://api.mnemonic.no/pdns/v3/",
    "urlhaus": "https://urlhaus-api.abuse.ch/",
    "greynoise": "https://api.greynoise.io/v3/community/",
    "crtsh": "https://crt.sh/",
    "ripestat": "https://stat.ripe.net/data/",
    "leakix": "https://leakix.net/",
}

_BATCH1_CACHE: Dict[str, Any] = {}
_BATCH1_CACHE_TTL = {"hit": 21600, "miss": 1800}


def _b1_get(key: str):
    return _store_get(_BATCH1_CACHE, key)


def _b1_set(key: str, value: Any, ttl: int):
    _store_set(_BATCH1_CACHE, key, value, ttl)


def _b1_http_error(label: str, status: int, body: str = "") -> Dict[str, Any]:
    """Map HTTP outcomes to structured results. 404 = no record (not an
    error card); 429 surfaces rate limiting with the hint when supplied."""
    if status == 400:
        return {"error": f"{label}: invalid or non-routable input (400)"}
    if status in (401, 403):
        return {"error": f"{label}: unauthorized — check the API key ({status})"}
    if status == 404:
        return {"data": [], "note": f"No {label} record"}
    if status == 429:
        hint = ""
        if body:
            m = re.search(r"[Rr]etry-?[Aa]fter[:\s]+(\d+)", body)
            if m:
                hint = f" (retry after {m.group(1)}s)"
            elif body.strip().isdigit():
                hint = f" (retry after {body.strip()}s)"
        return {"error": f"{label}: rate limited (429){hint}", "rate_limited": True}
    if status in (408, 504):
        return {"error": f"{label}: timed out ({status})"}
    if status >= 500:
        return {"error": f"{label}: provider error ({status})"}
    return {"error": f"{label}: unexpected status ({status})"}


def _key_tag(api_key: str = "") -> str:
    """Short non-reversible tag so cached entries never cross API keys."""
    if not (api_key or "").strip():
        return "anon"
    return hashlib.sha256(api_key.strip().encode()).hexdigest()[:12]














URLHAUS_LIMIT = 100  # URLhaus sends at most 100 files of a URL and 100 URLs of a file
_URLHAUS_CACHE: Dict[str, Any] = {}
_URLHAUS_INTERVAL = 0.5


def _urlhaus_time(value: Any) -> str:
    """"2019-01-19 01:33:26 UTC" as ISO 8601. URLhaus states UTC in its documentation. A date without a time stays a date."""
    found = re.match(r"(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d:\d\d))?", value.strip()) if isinstance(value, str) else None
    return "" if not found else f"{found[1]}T{found[2]}Z" if found[2] else found[1]


def _urlhaus_reference(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"https://urlhaus\.abuse\.ch/(url|browse|host)/[\w./%-]{1,200}", value) else ""


def _urlhaus_file(row: Dict[str, Any]) -> Dict[str, Any]:
    """A file without its download link. URLhaus uses other names in the list of a URL (response_sha256) than for a file (sha256_hash)."""
    scan = row.get("virustotal") if isinstance(row.get("virustotal"), dict) else {}
    digest = lambda name, size: (lambda v: v if re.fullmatch(rf"[0-9a-f]{{{size}}}", v) else "")(str(row.get(f"response_{name}") or row.get(f"{name}_hash") or "").lower())
    return _present({"sha256": digest("sha256", 64), "md5": digest("md5", 32), "filename": _flat(row.get("filename"), 200), "file_type": _flat(row.get("file_type"), 60), "magika": _flat(row.get("magika"), 100), "size": _count(row.get("response_size") if row.get("response_size") is not None else row.get("file_size")),
                     "signature": _flat(row.get("signature"), 100), "first_seen": _urlhaus_time(row.get("firstseen")), "last_seen": _urlhaus_time(row.get("lastseen")), "imphash": _flat(row.get("imphash"), 64), "ssdeep": _flat(row.get("ssdeep"), 200), "tlsh": _flat(row.get("tlsh"), 100),
                     "virustotal": _present({"result": _flat(scan.get("result"), 20), "percent": _plain_number(float(scan["percent"]) if re.fullmatch(r"\d{1,3}(\.\d+)?", str(scan.get("percent"))) else None)})})


def _urlhaus_status(value: Any) -> str:
    return value if value in ("online", "offline") else "unknown"


def _urlhaus_url(data: Dict[str, Any]) -> Dict[str, Any]:
    lists = data.get("blacklists") if isinstance(data.get("blacklists"), dict) else {}
    rows = [p for p in data.get("payloads") or [] if isinstance(p, dict)] if isinstance(data.get("payloads"), list) else []
    files = _dt_unique([f for f in map(_urlhaus_file, rows) if f])
    larted = str(data.get("larted")).lower()
    return _present({
        "record": _present({"id": str(_count(data.get("id")) or ""), "url": _safe_url(data.get("url")), "host": _flat(data.get("host"), 260), "status": _urlhaus_status(data.get("url_status")), "threat": _flat(data.get("threat"), 60), "reporter": _flat(data.get("reporter"), 60),
                            "date_added": _urlhaus_time(data.get("date_added")), "last_online": _urlhaus_time(data.get("last_online")), "takedown_seconds": _count(data.get("takedown_time_seconds")), "reported_to_host": {"true": "yes", "false": "no"}.get(larted, ""), "reference": _urlhaus_reference(data.get("urlhaus_reference"))}),
        "tags": list(dict.fromkeys(_flat(t, 60) for t in data["tags"] if isinstance(t, str) and t.strip()))[:50] if isinstance(data.get("tags"), list) else [],
        "blocklists": [{"name": label, "value": _flat(lists[key], 60)} for key, label in (("spamhaus_dbl", "Spamhaus DBL"), ("surbl", "SURBL")) if isinstance(lists.get(key), str) and lists[key].strip()],
        "payloads": files, "limit": URLHAUS_LIMIT if len(rows) >= URLHAUS_LIMIT else None})


def _urlhaus_payload(data: Dict[str, Any]) -> Dict[str, Any]:
    rows = [u for u in data.get("urls") or [] if isinstance(u, dict)] if isinstance(data.get("urls"), list) else []
    urls = []
    for row in rows:
        url = _safe_url(row.get("url"))
        try:
            host = urllib.parse.urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        urls.append(_present({"id": str(_count(row.get("url_id")) or ""), "url": url, "host": host, "status": _urlhaus_status(row.get("url_status")), "filename": _flat(row.get("filename"), 200), "first_seen": _urlhaus_time(row.get("firstseen")), "last_seen": _urlhaus_time(row.get("lastseen")), "reference": _urlhaus_reference(row.get("urlhaus_reference"))}))
    return _present({"file": _urlhaus_file(data), "urls": _dt_unique([u for u in urls if u.get("url")]), "url_total": _count(data.get("url_count")), "limit": URLHAUS_LIMIT if len(rows) >= URLHAUS_LIMIT else None})


def _urlhaus_host(data: Dict[str, Any]) -> Dict[str, Any]:
    """The documented answer of POST /v1/host/ about a domain or an IPv4 address. Prepared with synthetic answers only: no lookup sends this request yet, see docs/ioc-providers.md."""
    lists = data.get("blacklists") if isinstance(data.get("blacklists"), dict) else {}
    rows = [u for u in data["urls"] if isinstance(u, dict)] if isinstance(data.get("urls"), list) else []
    urls = [_present({"id": str(_count(u.get("id")) or ""), "url": _safe_url(u.get("url")), "status": _urlhaus_status(u.get("url_status")), "threat": _flat(u.get("threat"), 60), "reporter": _flat(u.get("reporter"), 60), "date_added": _urlhaus_time(u.get("date_added")), "takedown_seconds": _count(u.get("takedown_time_seconds")),
                      "reported_to_host": {"true": "yes", "false": "no"}.get(str(u.get("larted")).lower(), ""), "tags": [_flat(t, 60) for t in u["tags"][:20] if isinstance(t, str) and t.strip()] if isinstance(u.get("tags"), list) else [], "reference": _urlhaus_reference(u.get("urlhaus_reference"))}) for u in rows[:URLHAUS_LIMIT]]
    return _present({"host": _present({"name": _flat(data.get("host"), 260), "first_seen": _urlhaus_time(data.get("firstseen")), "reference": _urlhaus_reference(data.get("urlhaus_reference"))}), "host_urls": _dt_unique([u for u in urls if u.get("url")]), "url_total": _count(data.get("url_count")),
                     "blocklists": [{"name": label, "value": _flat(lists[key], 60)} for key, label in (("spamhaus_dbl", "Spamhaus DBL"), ("surbl", "SURBL")) if isinstance(lists.get(key), str) and lists[key].strip()], "limit": URLHAUS_LIMIT if len(rows) >= URLHAUS_LIMIT else None})


def _urlhaus_lookup(path: str, field: str, value: str, indicator: str, api_key: str, normalize: Any) -> Dict[str, Any]:
    """One form-encoded POST: https://urlhaus-api.abuse.ch/. `query_status` decides what the answer means, also when HTTP reports success."""
    base = {"source": "URLhaus", "kind": path, "indicator": indicator}
    key = (api_key or "").strip()
    if not key:
        return {**base, "error": "URLhaus was not queried, because no abuse.ch API key is set.", "error_code": "missing_key", "missing_key": True}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        status = payload.get("query_status") if isinstance(payload, dict) else None
        status = status if isinstance(status, str) and re.fullmatch(r"[\w -]{1,60}", status) else ""
        if status in ("ok", "no_results") and resp.status_code in (200, 404):
            return None
        if status in ("invalid_url", "invalid_sha256", "invalid_md5", "http_post_expected"):
            return {"error": f"URLhaus did not accept the request ({status}).", "error_code": "request"}
        if status and re.search(r"auth|key", status):
            return _access_error("URLhaus", 401, {"error": status}, key)
        if resp.status_code != 200:
            return _access_error("URLhaus", resp.status_code, payload, key, _retry_after(resp), known=((r"auth.?key", "auth"),))
        return {"error": f"URLhaus answered with a status that MANTIS does not know ({status}). Its records are unknown.", "error_code": "provider"} if status else _unreadable("URLhaus")

    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        found = normalize(payload) if payload["query_status"] == "ok" else {}
        main = found.get("record") or found.get("file") or {}
        return _unexpected("URLhaus") if payload["query_status"] == "ok" and not (main.get("url") or main.get("sha256") or main.get("md5")) else {"normalized": found}

    answer = _provider_request("abusech", "URLhaus", key, _URLHAUS_CACHE, f"urlhaus:{path}:{value}", _URLHAUS_INTERVAL,
                               lambda k: _bounded_get(f"{PROVIDER_BASES['urlhaus']}v1/{path}/", 5_000_000, 20, method="post", data={field: value}, headers={"Auth-Key": k, "Accept": "application/json"}), read, lambda a: 21600 if a["normalized"] else 1800, shape)
    if answer.get("error"):
        return {**base, **answer}
    result = {**base, "normalized": {"source": "URLhaus", **answer["normalized"]}, "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached"))}
    if not answer["normalized"]:
        result.update(lookup_status="no_records", message=f"URLhaus has no record of this {'URL' if path == 'url' else 'file'}. This is no sign that it is safe.")
    return result


def query_urlhaus_url(url: str, api_key: str) -> Dict[str, Any]:
    """What URLhaus reports about a URL and the files it delivered. The URL is not visited."""
    url = (url or "").strip()
    return _urlhaus_lookup("url", "url", url, _safe_url(url), api_key, _urlhaus_url) if url else {"error": "Empty URL for URLhaus lookup", "error_code": "request"}


def query_urlhaus_payload(file_hash: str, api_key: str) -> Dict[str, Any]:
    """What URLhaus reports about a file and the URLs that delivered it. Nothing is downloaded."""
    value = (file_hash or "").strip().lower()
    return _urlhaus_lookup("payload", "sha256_hash", value, value, api_key, _urlhaus_payload) if get_hash_type(value) == "sha256" else {"error": "URLhaus payload lookup requires a SHA-256 hash", "error_code": "request"}


GREYNOISE_TTL = 86400  # free accounts have 50 lookups a week, shared with the GreyNoise website

def _greynoise_error(status: int) -> Dict[str, Any]:
    """https://docs.greynoise.io/docs/using-the-greynoise-community-api. Provider text is not passed on."""
    if status == 400:
        return {"lookup_status": "not_applicable", "note": "GreyNoise Community covers public IPv4 addresses only."}
    if status == 401:
        return {"error": "GreyNoise did not accept the API key: invalid key (HTTP 401)", "error_code": "auth"}
    if status == 403:
        return {"error": "GreyNoise: access denied for this account or plan (HTTP 403)", "error_code": "denied"}
    if status == 429:
        return {"error": "GreyNoise lookup quota reached: rate limit (HTTP 429)", "error_code": "rate_limit", "rate_limited": True}
    return {"error": f"GreyNoise provider error (HTTP {status})" if status >= 500 else f"GreyNoise: unexpected answer (HTTP {status})"}


def query_greynoise(ip: str, api_key: str = "") -> Dict[str, Any]:
    """GreyNoise Community lookup. Missing fields stay None. A refused key is reported and never replaced by keyless access."""
    try:
        address = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return {"error": "GreyNoise: invalid IP address"}
    normalized, key = str(address), (api_key or "").strip()
    if address.version != 4 or not address.is_global:
        return {"source": "GreyNoise", "ip": normalized, "lookup_status": "not_applicable", "note": "GreyNoise Community covers public IPv4 addresses only."}
    cache_key, limit_key = f"greynoise:community:v3:{normalized}:{_key_owner(key)}", f"greynoise:limit:{_key_owner(key)}"
    cached = _b1_get(cache_key) or _load_answer(_BATCH1_CACHE, cache_key) or _b1_get(limit_key)
    if cached is not None:
        return cached
    try:
        resp = requests.get(f"{PROVIDER_BASES['greynoise']}{normalized}", headers={"Accept": "application/json", "User-Agent": _client_name(), **({"key": key} if key else {})}, timeout=20)
    except requests.exceptions.Timeout:
        return {"error": "GreyNoise: timed out"}
    except Exception:
        return {"error": "GreyNoise could not be reached"}
    if resp.status_code not in (200, 404):
        out = _greynoise_error(resp.status_code)
        if out.get("rate_limited"):
            _b1_set(limit_key, out, 300)
        return out
    try:
        body = resp.json()
    except ValueError:
        body = None
    if not isinstance(body, dict) or not (isinstance(body.get("noise"), bool) or isinstance(body.get("riot"), bool)):
        return {"error": "GreyNoise returned a malformed response"}
    flags = {name: body[name] if isinstance(body.get(name), bool) else None for name in ("noise", "riot")}
    texts = {name: str(body.get(name) or "") for name in ("classification", "name", "link", "last_seen", "message")}
    out = {**{k: v for k, v in body.items() if k not in flags and k not in texts}, "source": "GreyNoise", "ip": str(body.get("ip") or normalized), **flags, **texts,
           "http_status": resp.status_code, "api_version": "Community v3", "access": "With API key" if key else "Without API key", "collected_at": _utc_now()}
    if resp.status_code == 404 or not (flags["noise"] or flags["riot"] or texts["classification"]):
        out.update(lookup_status="no_records", note="GreyNoise has no matching Community record.")
    _b1_set(cache_key, out, GREYNOISE_TTL)
    _save_answer(cache_key, out, GREYNOISE_TTL)
    return out


# ---- crt.sh: certificates in Certificate Transparency logs ----
_CRTSH_CACHE: Dict[str, Any] = {}
_CRTSH_INTERVAL = 2.0  # crt.sh publishes no limit, and its users report a low one
_CRTSH_LIMIT = 200
_CRTSH_READ = 5000
_CRTSH_LABEL = "crt.sh"


def _dn_part(name: str, part: str) -> str:
    """One value of a distinguished name such as `C=US, O="Example, Inc.", CN=E7`."""
    match = re.search(rf'(?:^|,\s*){part}=(?:"([^"]*)"|([^,]*))', name)
    return (match.group(1) or match.group(2) or "").strip() if match else ""


def _crtsh_time(value: Any) -> str:
    text = str(value or "").strip()[:19]
    return text if re.fullmatch(r"\d{4}-\d\d-\d\d(T\d\d:\d\d:\d\d)?", text) else ""


def _crtsh_join(certs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """A certificate and its precertificate have two entries in the logs, but one issuer and one serial number.

    Without a serial number only entries with the same crt.sh ID are one certificate."""
    found: Dict[Any, Dict[str, Any]] = {}
    for cert in certs:
        serial = cert.get("serial_number", "")
        key = (str(cert.get("issuer_ca_id") or cert.get("issuer", "")), serial) if serial else ("id", str(cert.get("certificate_id")))
        known = found.setdefault(key, {**cert, "san": [], "entry_ids": []})
        known["san"] = list(dict.fromkeys([*known["san"], *cert.get("san", [])]))
        known["entry_ids"] = list(dict.fromkeys([*known["entry_ids"], *cert.get("entry_ids", [])]))
        times = [t for t in (known.get("logged_at"), cert.get("logged_at")) if t]
        if times:
            known["logged_at"] = min(times)
    return sorted(found.values(), key=lambda c: (c.get("not_before", ""), c.get("logged_at", "")), reverse=True)


def _crtsh_shape(payload: Any) -> Dict[str, Any]:
    if not isinstance(payload, list):
        return _unexpected(_CRTSH_LABEL)
    certs = []
    for row in payload:
        cid = _count(row.get("id")) if isinstance(row, dict) else None
        if not cid:
            continue
        issuer = str(_flat(row.get("issuer_name"), 400) or "")
        names = [n.strip().lower().rstrip(".") for n in str(row.get("name_value") or "").splitlines()]
        serial = str(row.get("serial_number") or "").strip().lower()
        certs.append(_present({
            "certificate_id": cid, "entry_ids": [cid], "common_name": str(_flat(row.get("common_name"), 253) or "") if "@" not in str(row.get("common_name") or "") else "",
            # A certificate for mail holds addresses of persons. They are left out.
            "san": [n for n in dict.fromkeys(names) if "@" not in n and is_domain(n.removeprefix("*.")) or is_ip(n)][:200],
            "issuer": issuer, "issuer_ca_id": _count(row.get("issuer_ca_id")), "issuer_org": _dn_part(issuer, "O"), "issuer_cn": _dn_part(issuer, "CN"),
            "serial_number": serial if re.fullmatch(r"[0-9a-f]{1,64}", serial) else "",
            "logged_at": _crtsh_time(row.get("entry_timestamp")), "not_before": _crtsh_time(row.get("not_before")), "not_after": _crtsh_time(row.get("not_after")), "source": _CRTSH_LABEL}))
    if payload and not certs:
        return _unexpected(_CRTSH_LABEL)
    unique = _crtsh_join(certs)
    return {"certs": unique[:_CRTSH_READ], "records": len(certs), "unread": len(payload) - len(certs), "cut": len(unique) > _CRTSH_READ}


def query_crtsh(domain: str) -> Dict[str, Any]:
    """Certificates for a domain and for its subdomains. Two requests, because crt.sh has no documented search for both at once."""
    domain = (domain or "").strip().lower().rstrip(".")
    about = {"source": _CRTSH_LABEL, "domain": domain}
    if not is_domain(domain):
        text = "crt.sh is searched for domains."
        return {**about, "error": f"{text} This value was not sent.", "error_code": "request", "lookup_status": "not_applicable", "note": text}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code != 200:
            return _provider_error(_CRTSH_LABEL, resp.status_code, "", retry_after=_retry_after(resp))
        return _unreadable(_CRTSH_LABEL) if payload is None else None
    headers = {"User-Agent": "Mozilla/5.0 (compatible; MANTIS/1.0; passive research client)", "Accept": "application/json"}
    answers = {name: _provider_request("crtsh", _CRTSH_LABEL, "no-key-needed", _CRTSH_CACHE, query, _CRTSH_INTERVAL,
                                       lambda _, q=query: _bounded_get(PROVIDER_BASES["crtsh"], 25_000_000, 30, headers=headers, params={"q": q, "output": "json"}),
                                       read, lambda payload: 86400 if payload.get("certs") else 1800, _crtsh_shape)
               for name, query in (("Certificates of the domain", domain), ("Certificates of its subdomains", f"%.{domain}"))}
    failed = [{"section": name, "error": a["error"], "error_code": a.get("error_code", "")} for name, a in answers.items() if a.get("error")]
    if len(failed) == len(answers):
        return {**about, **next(iter(answers.values())), "errors": failed}
    good = [a for a in answers.values() if not a.get("error")]
    unique = _crtsh_join([c for a in good for c in a["certs"]])
    out = {**about, "certificates": unique[:_CRTSH_LIMIT], "count": len(unique), "records": sum(a["records"] for a in good), "unread": sum(a["unread"] for a in good),
           "truncated": len(unique) > _CRTSH_LIMIT or any(a["cut"] for a in good), "count_is_minimum": any(a["cut"] for a in good), "limit": _CRTSH_LIMIT, "errors": failed,
           "collected_at": min(a["_collected_at"] for a in good), "cached": not failed and all(a.get("_cached") for a in good)}
    if not unique:
        if failed:  # one search failed, so nothing is known about that part
            return {**about, "error": f"{failed[0]['error']} The other search returned no certificates.", "error_code": failed[0]["error_code"], "errors": failed}
        out.update(lookup_status="no_records", note="No certificates were found for this domain in crt.sh. It can still use a certificate, for example a private one.")
    return out


# ---- RIPEstat: routing and registration of addresses and AS numbers ----
_RIPE_CACHE: Dict[str, Any] = {}
_RIPE_INTERVAL = 0.0
_RIPE_LABEL = "RIPEstat"
_RIPE_PREFIXES = 2000
# Fields of a registration without names, addresses, phone numbers and mail addresses of persons.
_RIPE_FIELDS = {"inetnum", "inet6num", "netrange", "cidr", "netname", "nethandle", "parent", "nettype", "originas", "originasn", "descr", "country", "org", "org-name", "orgname", "orgid", "organisation", "organization", "status", "source", "created", "last-modified",
                "regdate", "updated", "aut-num", "as-name", "asname", "asnumber", "ashandle", "as-block", "route", "route6", "origin", "language", "geofeed", "changed", "allocated", "inetnum-up", "owner", "ownerid"}
_RIPE_PERSONAL = {"person", "role", "nic-hdl", "nic-hdl-br", "custname", "orgtechhandle", "orgabusehandle", "orgnochandle", "techhandle", "abusehandle"}


def _ripe_get(endpoint: str, resource: str, shape: Any) -> Dict[str, Any]:
    """One documented call of https://stat.ripe.net/docs/data-api/ripestat-data-api."""
    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code != 200:
            return _provider_error(_RIPE_LABEL, resp.status_code, "", retry_after=_retry_after(resp))
        if not isinstance(payload, dict):
            return _unreadable(_RIPE_LABEL)
        if payload.get("status") != "ok":
            return {"error": "RIPEstat reported an error for this request.", "error_code": "provider"}
        return None if isinstance(payload.get("data"), dict) else _unexpected(_RIPE_LABEL)
    return _provider_request("ripe", _RIPE_LABEL, "no-key-needed", _RIPE_CACHE, f"{endpoint}|{resource}", _RIPE_INTERVAL,
                             lambda _: _bounded_get(f"{PROVIDER_BASES['ripestat']}{endpoint}/data.json", 12_000_000, 25, headers={"Accept": "application/json", "User-Agent": "MANTIS/1.0"}, params={"resource": resource, "sourceapp": "mantis"}),
                             read, lambda _: _BATCH1_CACHE_TTL["hit"], lambda payload: shape(payload["data"]))




def _ripe_network(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data.get("asns"), list):
        return _unexpected(_RIPE_LABEL)
    return {"prefix": next((p for p in _as_list(data.get("prefix")) if isinstance(p, str) and _is_network(p)), ""), "asns": list(dict.fromkeys(filter(None, map(_as_number, data["asns"]))))}


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else [] if value in (None, "") else [value]


def _is_network(value: str) -> bool:
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def _ripe_overview(data: Dict[str, Any]) -> Dict[str, Any]:
    block = data["block"] if isinstance(data.get("block"), dict) else {}
    return {"overview": _present({"asn": _as_number(data.get("resource")), "holder": str(_flat(data.get("holder"), 200) or ""), "block": _present({k: str(_flat(block.get(k), 200) or "") for k in ("resource", "name", "desc")})}) | {"announced": data["announced"] if isinstance(data.get("announced"), bool) else None}}


def _ripe_prefixes(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data.get("prefixes"), list):
        return _unexpected(_RIPE_LABEL)
    rows, seen = [], set()
    for row in data["prefixes"]:
        prefix = str(row.get("prefix") if isinstance(row, dict) else row).strip()
        if not _is_network(prefix) or prefix in seen:
            continue
        seen.add(prefix)
        periods = sorted((p for p in ({"from": _ripe_time(t.get("starttime")), "to": _ripe_time(t.get("endtime"))} for t in _as_list(row.get("timelines") if isinstance(row, dict) else None) if isinstance(t, dict)) if p["from"] or p["to"]), key=lambda p: p["from"])
        rows.append(_present({"prefix": prefix, "version": 6 if ":" in prefix else 4, "first_seen": next((p["from"] for p in periods if p["from"]), ""), "last_seen": max((p["to"] for p in periods), default=""), "periods": periods[:20], "period_count": len(periods)}))
    rows.sort(key=lambda r: (r["version"], int(ipaddress.ip_network(r["prefix"], strict=False).network_address)))
    return {"prefixes": rows[:_RIPE_PREFIXES], "total": len(rows), "ipv4": sum(r["version"] == 4 for r in rows), "ipv6": sum(r["version"] == 6 for r in rows), "window": _present({"from": _ripe_time(data.get("query_starttime")), "to": _ripe_time(data.get("query_endtime"))})}


def _ripe_time(value: Any) -> str:
    """RIPEstat states times in UTC without a zone."""
    text = str(value or "").strip()[:19]
    return f"{text}Z" if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", text) else ""


def _ripe_whois(data: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(data.get("records"), list):
        return _unexpected(_RIPE_LABEL)

    def records(name: str, most: int) -> Tuple[List[List[Dict[str, str]]], int]:
        out, left = [], 0
        for record in _as_list(data.get(name)):
            pairs = [(str(e.get("key") or "").strip(), re.sub(r"[\w.+-]+@[\w.-]+", "[removed]", str(_flat(e.get("value"), 300) or ""))) for e in _as_list(record) if isinstance(e, dict)]
            if any(k.lower() in _RIPE_PERSONAL for k, _ in pairs[:3]):
                left += 1
                continue
            fields = [{"key": k, "value": v} for k, v in pairs if k.lower() in _RIPE_FIELDS and v][:60]
            if fields:
                out.append(fields)
        return out[:most], left + max(0, len(out) - most)
    found, left = records("records", 20)
    irr, more = records("irr_records", 50)
    return {"records": found, "irr": irr, "omitted": left + more, "authorities": [str(a)[:30].upper() for a in _as_list(data.get("authorities")) if isinstance(a, str) and re.fullmatch(r"[\w .-]{2,30}", a)][:6]}


def _ripe_answer(about: Dict[str, Any], parts: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    """Joins the sections. A section that failed is named, and the others stay."""
    failed = [{"section": name, "error": a["error"], "error_code": a.get("error_code", "")} for name, a in parts.items() if a.get("error")]
    if len(failed) == len(parts):
        first = next(iter(parts.values()))
        return {**about, **{k: v for k, v in first.items() if not k.startswith("_")}, "errors": failed}
    good = {name: a for name, a in parts.items() if not a.get("error")}
    routes, whois = good.get("Announced prefixes", {}), good.get("Registration", {})
    out = {**about, "asn_overview": good.get("AS overview", {}).get("overview", {}), "announced_prefixes": routes.get("prefixes", []), "whois": whois.get("records", []), "irr_records": whois.get("irr", []), "authorities": whois.get("authorities", []),
           "coverage": {"sections": list(parts), "records_omitted": whois.get("omitted", 0), **({"prefixes_total": routes["total"], "prefixes_ipv4": routes["ipv4"], "prefixes_ipv6": routes["ipv6"], "prefix_limit": _RIPE_PREFIXES, "window": routes["window"]} if routes else {})},
           "rpki": {"status": "not_checked"}, "errors": failed, "collected_at": min(a["_collected_at"] for a in good.values()), "cached": not failed and all(a.get("_cached") for a in good.values())}
    if not failed and not any(out.get(k) for k in ("prefix", "announced_prefixes", "whois", "irr_records")) and not out["asn_overview"].get("holder") and not out.get("routed"):
        out.update(lookup_status="no_records", note="RIPEstat has no routing or registration data for this value.")
    return out


def _ripe_parallel(calls: Dict[str, Tuple[str, str, Any]]) -> Dict[str, Dict[str, Any]]:
    """At most three calls at the same time. RIPEstat allows eight for one address."""
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = {name: pool.submit(_ripe_get, *call) for name, call in calls.items()}
        return {name: job.result() for name, job in jobs.items()}


def query_ripe_asn(asn: str) -> Dict[str, Any]:
    """Holder, announced prefixes and registration of one AS number. Three requests."""
    number = _as_number(asn or "")
    about = {"source": _RIPE_LABEL, "asn": number or str(asn or "")[:40], "asns": [number] if number else []}
    if not number:
        text = "RIPEstat needs an AS number such as AS15169."
        return {**about, "error": text, "error_code": "request", "lookup_status": "not_applicable", "note": text}
    parts = _ripe_parallel({"AS overview": ("as-overview", number, _ripe_overview), "Announced prefixes": ("announced-prefixes", number, _ripe_prefixes), "Registration": ("whois", number, _ripe_whois)})
    routes = parts["Announced prefixes"]
    if not routes.get("error"):
        about["routed"] = bool(routes["total"])
    return _ripe_answer(about, parts)


def query_ripe_network(ip: str, compact: bool = False) -> Dict[str, Any]:
    """Prefix, origin and registration of one address. Two requests, and two more for the first origin when the address is routed.

    `compact` leaves out the prefixes that the origin announces, which say nothing about the address."""
    ip = (ip or "").strip()
    about: Dict[str, Any] = {"source": _RIPE_LABEL, "ip": ip, "prefix": "", "asns": []}
    if not is_ip(ip):
        text = "RIPEstat needs an IP address."
        return {**about, "error": text, "error_code": "request", "lookup_status": "not_applicable", "note": text}
    parts = _ripe_parallel({"Network": ("network-info", ip, _ripe_network), "Registration": ("whois", ip, _ripe_whois)})
    net = parts["Network"]
    if not net.get("error"):
        about.update(prefix=net["prefix"], asns=net["asns"], routed=bool(net["prefix"] and net["asns"]))
        if net["asns"]:
            parts.update(_ripe_parallel({"AS overview": ("as-overview", net["asns"][0], _ripe_overview), **({} if compact else {"Announced prefixes": ("announced-prefixes", net["asns"][0], _ripe_prefixes)})}))
    return _ripe_answer(about, parts)


LEAKIX_CACHE: Dict[str, Any] = {}
LEAKIX_CACHE_TTL = {"hit": 1800, "empty": 600}
_LEAKIX_INTERVAL = 1.1  # https://docs.leakix.net/docs/api/hostdetails/: about one request per second
_LEAKIX_LIMIT = 100
_LEAKIX_SECRET_RE = re.compile(
    r"-----BEGIN[\s\S]*|\b(?:AKIA|ASIA)[A-Z0-9]{12,}|\b(?:gh[pousr]_|github_pat_|glpat-|xox[abprs]-|sk-|eyJ)[\w.-]{8,}"
    r"|\b[\w.-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[-_ ]?key|private[-_ ]?key|authorization|credentials?)\b\s*[:=]\s*\S+"
    r"|\b\w+://[^\s/@]+@\S+|[\w.+-]+@[\w-]+\.[\w.-]+|\b[A-Za-z0-9+/_-]{40,}={0,2}", re.I)


def _leakix_text(value: Any, limit: int = 120) -> str:
    """Short provider text without markup and without anything that looks like a secret or a mail address."""
    if not isinstance(value, (str, int, float)) or isinstance(value, bool):
        return ""
    text = re.sub(r"\s+", " ", re.sub(r"<[^>]*>|[\x00-\x1f\x7f]", " ", _LEAKIX_SECRET_RE.sub("[removed]", str(value)[:2000]))).strip()
    return text[:limit]


def _leakix_event(event: Any, exposure: bool) -> Dict[str, Any]:
    """The allowed fields of one event of https://docs.leakix.net/docs/api/l9format/, each checked for its form.

    Never read: summary, credentials, ransom_notes and other dataset content, HTTP path and headers other than the server,
    SSH banner and message, MAC. An exposure also leaves out the page title, because it can quote the exposed content."""
    if not isinstance(event, dict):
        return {}
    get = lambda path: _dig(event, path)
    text = lambda path, limit=120: _leakix_text(get(path), limit)
    match = lambda path, pattern: (lambda v: v if isinstance(v, str) and re.fullmatch(pattern, v) else "")(get(path))
    ip, host, port = normalize_ip(str(get("ip") or "")), str(get("host") or "").strip().lower().rstrip("."), _count(get("port"))
    record = {
        "ip": ip if is_ip(ip) else "", "host": host if is_domain(host) else "",
        "port": port if port and 0 < port <= 65535 else "", "protocol": match("protocol", r"[\w.+-]{1,30}"),
        "transport": "/".join(t for t in get("transport") or [] if isinstance(t, str) and re.fullmatch(r"[\w.+-]{1,20}", t))[:60] if isinstance(get("transport"), list) else "",
        "service": text("service.software.name", 80), "version": text("service.software.version", 60),
        "observed_at": match("time", r"(?!0001)\d{4}-\d\d-\d\dT[\d:.]+(Z|[+-]\d\d:\d\d)"), "plugin": match("event_source", r"[\w.-]{1,60}"), "source": "LeakIX",
    }
    if exposure:
        record.update({"category": text("leak.type", 60), "stage": text("leak.stage", 40), "severity": text("leak.severity", 20).lower()})
        return _present(record)
    modules = get("service.software.modules")
    names = get("ssl.certificate.domain")
    asn, status, hexed = _count(get("network.asn")), _count(get("http.status")), r"[0-9a-fA-F]{32,64}"
    date = r"(?!0001)\d{4}-\d\d-\d\dT.{2,20}"
    record.update({
        "os": text("service.software.os", 60), "title": text("http.title", 160), "status": status if status and 100 <= status <= 599 else "", "server": _leakix_text(get("http.header.server") or get("http.header.Server"), 80),
        "modules": [_present({"name": _leakix_text(m.get("name"), 60), "version": _leakix_text(m.get("version"), 40)}) for m in modules[:20] if isinstance(m, dict)] if isinstance(modules, list) else [],
        "asn": f"AS{asn}" if asn else "", "organization": text("network.organization_name"), "network": match("network.network", r"[0-9a-fA-F.:]+/\d{1,3}"),
        "country": text("geoip.country_name", 60) or text("geoip.country_iso_code", 10), "region": text("geoip.region_name", 60), "city": text("geoip.city_name", 60),
        "tls_version": text("ssl.version", 20), "cipher": match("ssl.cypher_suite", r"\w{3,60}"), "jarm": match("ssl.jarm", r"[0-9a-fA-F]{62}"),
        "certificate": _present({
            "subject": text("ssl.certificate.cn"), "issuer": text("ssl.certificate.issuer_name"), "sha256": match("ssl.certificate.fingerprint", hexed),
            "key": " ".join(str(v) for v in (text("ssl.certificate.key_algo", 20), _count(get("ssl.certificate.key_size")) or "") if v),
            "valid_from": match("ssl.certificate.not_before", date), "valid_to": match("ssl.certificate.not_after", date),
            "names": [n for n in names[:100] if isinstance(n, str) and is_domain(n.lower().removeprefix("*."))] if isinstance(names, list) else [],
        }),
    })
    return _present(record)


def _leakix_shape(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Services and leaks are separate lists. This runs before the cache, so nothing else of the answer stays anywhere."""
    out = {}
    for name, exposure in (("services", False), ("leaks", True)):
        events = payload.get(name.capitalize()) or payload.get(name) or []
        records = [record for record in (_leakix_event(event, exposure) for event in events) if record.get("ip") or record.get("host")]
        records.sort(key=lambda record: record.get("observed_at", ""), reverse=True)
        out.update({name: records[:_LEAKIX_LIMIT], f"{name}_received": len(events), f"{name}_unread": len(events) - len(records)})
    return out if out["services"] or out["leaks"] or not out["services_received"] + out["leaks_received"] else _unexpected("LeakIX")


def _query_leakix(kind: str, value: str, api_key: str) -> Dict[str, Any]:
    """One request. It returns services and leaks together."""
    key = _provider_key("leakix", api_key)

    def read(resp, payload):
        if resp.status_code == 404:  # not described in the documentation, which promises HTTP 200 with empty lists
            return {"error": "LeakIX answered with HTTP 404. Its documentation does not say whether this means that there is no record.", "error_code": "unclear", "http_status": 404}
        if resp.status_code != 200:
            body = payload if isinstance(payload, dict) else {}
            said = next((_leakix_text(body[k], 200) for k in ("error", "message", "detail") if isinstance(body.get(k), str)), "")
            return _provider_error("LeakIX", resp.status_code, said, key, (getattr(resp, "headers", None) or {}).get("x-limited-for") or _retry_after(resp))
        known = [payload[n] for n in ("Services", "services", "Leaks", "leaks") if n in payload] if isinstance(payload, dict) else []
        if not known or any(v is not None and not isinstance(v, list) for v in known):
            return _unreadable("LeakIX")

    data = _provider_request("leakix", "LeakIX", api_key, LEAKIX_CACHE, f"{kind}:{value}", _LEAKIX_INTERVAL,
                             lambda key: requests.get(f"{PROVIDER_BASES['leakix'].rstrip('/')}/{kind}/{urllib.parse.quote(value, safe=':')}", headers={"api-key": key, "accept": "application/json", "User-Agent": "MANTIS"}, timeout=20),
                             read, lambda payload: LEAKIX_CACHE_TTL["hit" if payload["services"] or payload["leaks"] else "empty"], _leakix_shape)
    if data.get("error"):
        return data
    result = {"source": "LeakIX", "host" if kind == "host" else "domain": value, **{k: v for k, v in data.items() if not k.startswith("_")},
              "collected_at": data["_collected_at"], "cached": bool(data.get("_cached"))}
    if kind == "host":
        result["ip"] = value
    if not data["services"] and not data["leaks"]:
        result["lookup_status"] = "no_records"
    return result


def query_leakix_host(ip: str, api_key: str) -> Dict[str, Any]:
    """Indexed observations of an address."""
    value = normalize_ip(ip)
    return _query_leakix("host", value, api_key) if is_ip(value) else {"error": "LeakIX was not queried, because this is not an IP address.", "error_code": "request"}


def query_leakix_domain(domain: str, api_key: str) -> Dict[str, Any]:
    """Indexed observations of a domain and its subdomains."""
    value = normalize_domain(domain)
    return _query_leakix("domain", value, api_key) if is_domain(value) else {"error": "LeakIX was not queried, because this is not a domain.", "error_code": "request"}


# ---------------------------------------------------------------------------
# Batch 2 phishing providers: PhishStats and OpenPhish Community feed (local index).
# Strictly PASSIVE / READ-ONLY. No submissions, reports, scans, crawls,
# target fetches, downloads, or enrichment chains anywhere in this section.
# A zero result stays zero; provider failures are isolated per call.
# ---------------------------------------------------------------------------
PHISH_BASES = {
    "phishstats": "https://api.phishstats.info/api/phishing",
    "openphish": "https://openphish.com/feed.txt",
}
PHISH_UA = "MANTIS-Threat-Intel/1.0"


# PhishStats: https://phishstats.info/api-docs. Existing records only, MANTIS never opens a reported address or submits one.
_PHISHSTATS_CACHE: Dict[str, Any] = {}
_PHISHSTATS_INTERVAL = 3.0  # without a key the documentation allows 20 requests in a minute, for everybody behind one address
_PHISHSTATS_ANONYMOUS = "no-key-needed"
_MAIL_RE = re.compile(r"[^\s@<>\"'(),;:/=]+@[^\s@<>\"'(),;:/=]+\.[A-Za-z]{2,}")


def _phishstats_text(value: Any, limit: int = 300) -> str:
    """Text or a list of texts without e-mail addresses. Other values are not read."""
    if isinstance(value, list):
        return ", ".join(filter(None, (_phishstats_text(v, 80) for v in value[:30])))[:limit]
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return _MAIL_RE.sub("REDACTED", " ".join(value.split()))[:limit] if isinstance(value, str) else ""


def _phishstats_time(value: Any) -> str:
    """ISO 8601 in UTC. PhishStats names no time zone, so a time without one is read as UTC."""
    found = re.match(r"(\d{4}-\d\d-\d\d)(?:[ T](\d\d:\d\d:\d\d)(?:\.\d+)?\s*(Z|[+-]\d\d:?\d\d)?)?", value.strip()) if isinstance(value, str) else None
    if not found:
        return ""
    try:
        if not found[2]:
            return datetime.strptime(found[1], "%Y-%m-%d").strftime("%Y-%m-%d")
        zone = "+0000" if found[3] in (None, "Z") else found[3].replace(":", "")
        return datetime.strptime(f"{found[1]}T{found[2]}{zone}", "%Y-%m-%dT%H:%M:%S%z").astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, OverflowError):
        return ""


def _phishstats_match(record: Dict[str, Any], kind: str, query: str) -> str:
    """Why a record belongs to the query. Only what the record itself confirms."""
    if kind == "url":
        return "url" if str(record.get("url") or "").strip().rstrip("/") == query.rstrip("/") else "other"
    if kind == "ip":
        return "ip" if str(record.get("ip") or "").strip().lower() == query else "other"
    return next((name for name in ("host", "domain") if str(record.get(name) or "").strip().lower().rstrip(".") == query), "other")


def _phishstats_record(row: Dict[str, Any], kind: str, query: str) -> Dict[str, Any]:
    """The named fields only. Page text, contacts, screenshots, ports and vulnerabilities are never kept."""
    score = row.get("score")
    if isinstance(score, str) and re.fullmatch(r"-?\d{1,6}(\.\d{1,6})?", score.strip()):
        score = float(score)
    seen = {name: _count(row.get(f"n_times_seen_{name}")) for name in ("ip", "host", "domain")}
    url, tags = _safe_url(row.get("url")), row.get("tags")
    record = {"id": _phishstats_text(row.get("id"), 40), "url": url, "host": _phishstats_text(row.get("host"), 253).lower(), "domain": _phishstats_text(row.get("domain"), 253).lower(),
              "match": _phishstats_match(row, kind, query), "score": _plain_number(score), "time": _phishstats_time(row.get("date")), "updated": _phishstats_time(row.get("date_update")),
              "title": _phishstats_text(row.get("title")), "tags": [t for t in (_phishstats_text(v, 60) for v in (tags if isinstance(tags, list) else tags.split(",") if isinstance(tags, str) else [])[:30]) if t],
              "ip": _phishstats_text(row.get("ip"), 45), "asn": _phishstats_text(row.get("asn"), 100), "bgp": _phishstats_text(row.get("bgp"), 100), "isp": _phishstats_text(row.get("isp"), 200),
              "country_code": _phishstats_text(row.get("countrycode"), 3), "country": _phishstats_text(row.get("countryname"), 80), "region": _phishstats_text(row.get("regionname"), 80), "city": _phishstats_text(row.get("city"), 80),
              "http_code": _phishstats_text(row.get("http_code"), 3), "http_server": _phishstats_text(row.get("http_server"), 120), "technology": _phishstats_text(row.get("technology"), 400),
              "ssl_subject": _phishstats_text(row.get("ssl_subject")), "ssl_issuer": _phishstats_text(row.get("ssl_issuer")), "ssl_fingerprint": _phishstats_text(row.get("ssl_fingerprint"), 128),
              "domain_age_days": _count(row.get("domain_registered_n_days_ago")), "seen": {k: v for k, v in seen.items() if v is not None}}
    return {k: v for k, v in record.items() if v not in ("", None, [], {})}


def _phishstats_lookup(kind: str, query: str, api_key: str, size: int) -> Dict[str, Any]:
    """One request for the newest records. `_p` counts from 0. Reserved characters have no documented way to be escaped, so they are refused."""
    base = {"source": "PhishStats", "kind": kind, "indicator": _safe_url(query) if kind == "url" else query}
    if not query:
        return {**base, "error": "PhishStats was not queried, because the indicator is empty.", "error_code": "request"}
    if re.search(r"[,()~\s\x00-\x1f]", query) or len(query) > 2000:
        return {**base, "error": "PhishStats was not queried. Its search cannot express a value with commas, parentheses, tildes or spaces.", "error_code": "unsupported_query"}
    where = f"(host,eq,{query})~or(domain,eq,{query})" if kind == "domain" else f"({kind},eq,{query})"

    def send(key: str) -> Any:
        headers = {"Accept": "application/json", "User-Agent": PHISH_UA, **({"X-API-Key": key} if key != _PHISHSTATS_ANONYMOUS else {})}
        return _bounded_get(PHISH_BASES["phishstats"], 12_000_000, 25, params={"_where": where, "_sort": "-date", "_p": 0, "_size": size}, headers=headers)

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code == 200:
            return _unreadable("PhishStats") if payload is None else None if isinstance(payload, list) else _unexpected("PhishStats")
        if resp.status_code == 400:
            return {"error": "PhishStats did not accept the query (HTTP 400).", "error_code": "request"}
        used = "" if key == _PHISHSTATS_ANONYMOUS else key
        if resp.status_code == 429 and isinstance(payload, dict) and payload.get("limit_type") in ("daily", "anonymous_daily"):
            return _provider_error("PhishStats", 429, "", used, _retry_after(resp), kind="credits")
        return _access_error("PhishStats", resp.status_code, payload, used, _retry_after(resp))

    def shape(rows: List[Any]) -> Dict[str, Any]:
        good = [r for r in rows if isinstance(r, dict) and (r.get("url") or r.get("id"))]
        if rows and not good:
            return _unexpected("PhishStats")
        records: Dict[str, Any] = {}
        for row in good[:size]:
            record = _phishstats_record(row, kind, query)
            records.setdefault(record.get("id") or json.dumps(record, sort_keys=True), record)
        return {"records": list(records.values()), "unread": len(rows) - len(good), "duplicates": min(len(good), size) - len(records), "incomplete": len(rows) >= size}

    key = _provider_key("phishstats", api_key) or _PHISHSTATS_ANONYMOUS
    answer = _provider_request("phishstats", "PhishStats", key, _PHISHSTATS_CACHE, f"{kind}:{query}:{size}", _PHISHSTATS_INTERVAL, send, read, lambda a: 21600 if a["records"] else 1800, shape)
    if answer.get("error"):
        return {**base, **answer}
    result = {**base, "normalized": {"source": "PhishStats", "query": base["indicator"], "query_kind": kind, "limit": size, **{k: answer[k] for k in ("records", "unread", "duplicates", "incomplete")}},
              "authenticated": key != _PHISHSTATS_ANONYMOUS, "collected_at": answer["_collected_at"], "cached": bool(answer.get("_cached"))}
    if not answer["records"]:
        result.update(lookup_status="no_records", message="PhishStats has no record of this indicator. This is no sign that it is safe.")
    return result


def query_phishstats_url(url: str, api_key: str = "") -> Dict[str, Any]:
    return _phishstats_lookup("url", (url or "").strip(), api_key, 20)


def query_phishstats_domain(domain: str, api_key: str = "") -> Dict[str, Any]:
    """Records whose host or registered domain is this name, in one request."""
    return _phishstats_lookup("domain", (domain or "").strip().lower().rstrip("."), api_key, 100)


def query_phishstats_ip(ip: str, api_key: str = "") -> Dict[str, Any]:
    return _phishstats_lookup("ip", (ip or "").strip().lower(), api_key, 100)


def _query_openphish_url(url: str) -> Dict[str, Any]:
    """Local OpenPhish index lookup (deferred import, never raises)."""
    try:
        from phish_feeds import query_openphish_url as _f
        return _f(url)
    except Exception as e:
        return {"error": f"OpenPhish: local index failed ({type(e).__name__})"}


def _query_openphish_domain(domain: str) -> Dict[str, Any]:
    try:
        from phish_feeds import query_openphish_domain as _f
        return _f(domain)
    except Exception as e:
        return {"error": f"OpenPhish: local index failed ({type(e).__name__})"}


# ---------------------------------------------------------------------------
# Batch 3 providers: BinaryEdge, NetworksDB, CIRCL PDNS/PSL, Common Crawl,
# SANS ISC, Rapid7 Sonar (metadata only).
# Strictly PASSIVE / READ-ONLY: indexed observations only. No scans, jobs,
# crawls, probes, downloads, submissions, validation, or target contact.
# ---------------------------------------------------------------------------
B3_BASES = {
    "sans": "https://isc.sans.edu/api/",
}

B3_CACHE: Dict[str, Any] = {}
B3_TTL = {"hit": 21600, "miss": 1800, "transient": 60, "long": 86400, "short": 3600}


def _b3_get(key: str):
    return _store_get(B3_CACHE, key)


def _b3_set(key: str, value: Any, ttl: int):
    _store_set(B3_CACHE, key, value, ttl)


COMMONCRAWL_BASE = "https://index.commoncrawl.org"
COMMONCRAWL_DEADLINE = 35  # seconds for a whole lookup
COMMONCRAWL_LIMIT = 100  # captures in one answer
# File names and offsets of archived content are not requested.
COMMONCRAWL_FIELDS = "timestamp,url,mime,mime-detected,status,digest,length,languages,encoding"
_COMMONCRAWL_LIMIT_BYTES = 2_000_000
_COMMONCRAWL_INTERVAL = 1.0  # Common Crawl asks for pauses, and for one request at a time
_COMMONCRAWL_CACHE: Dict[str, Any] = {}


class _LinesBody(_Body):
    """The index sends one JSON object in each line. A line that cannot be read does not cost the others."""
    def json(self) -> Any:
        if self.status_code != 200:
            return super().json()
        lines = [line for line in self.text.splitlines() if line.strip()]
        rows, unread = [], 0
        for line in lines[:COMMONCRAWL_LIMIT]:
            try:
                row = json.loads(line)
            except ValueError:
                row = None
            if isinstance(row, dict):
                rows.append(row)
            else:
                unread += 1
        if lines and not rows:
            raise ValueError("no line is a record")
        return {"rows": rows, "unread": unread, "cut": self.cut}


def _cc_allowed(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url or "")
    return parsed.scheme == "https" and parsed.netloc == "index.commoncrawl.org" and bool(re.fullmatch(r"/(collinfo\.json|CC-MAIN-[\d-]{4,20}-index)", parsed.path)) and not parsed.query


def _cc_get(url: str, params: Dict[str, Any], shape: Any, ttl: Any, end: float, lines: bool = False) -> Dict[str, Any]:
    if not _cc_allowed(url):
        return {"error": "Common Crawl endpoint is not allowed. MANTIS reads only the list of crawls and the URL index.", "error_code": "request"}

    def read(resp: Any, payload: Any) -> Optional[Dict[str, Any]]:
        if resp.status_code == 200:
            return None if isinstance(payload, (dict, list)) else _unreadable("Common Crawl")
        said = " ".join(str(v) for v in payload.values() if isinstance(v, str)) if isinstance(payload, dict) else ""
        if resp.status_code == 404 and re.search(r"no captures", said, re.I):
            return {"error": "Common Crawl has no capture in this crawl.", "error_code": "no_captures"}
        return _access_error("Common Crawl", resp.status_code, payload if isinstance(payload, dict) else {}, "", _retry_after(resp), known=((r"slow.?down", "rate_limit"),))

    body = _LinesBody if lines else _Body
    return _provider_request("commoncrawl", "Common Crawl", "no-key-needed", _COMMONCRAWL_CACHE, f"{url}?{urllib.parse.urlencode(sorted(params.items()))}", _COMMONCRAWL_INTERVAL,
                             lambda _: _bounded_get(url, _COMMONCRAWL_LIMIT_BYTES, max(1.0, end - time.monotonic()), body=body, headers={"User-Agent": ARCHIVE_USER_AGENT, "Accept": "application/json"}, params=params), read, ttl, shape)


def _cc_catalog(end: float) -> Dict[str, Any]:
    """The crawls, newest first by their dates. The index address of a crawl is used only when it is one of index.commoncrawl.org."""
    def shape(payload: Any) -> Dict[str, Any]:
        found = []
        for row in payload if isinstance(payload, list) else []:
            name = str(row.get("id") or "") if isinstance(row, dict) else ""
            if not re.fullmatch(r"CC-MAIN-[\d-]{4,20}", name):
                continue
            stated, week = str(row.get("cdx-api") or ""), re.fullmatch(r"CC-MAIN-(\d{4})-(\d{2})", name)
            day = lambda value: value[:10] if isinstance(value, str) and re.match(r"\d{4}-\d\d-\d\d", value) else ""
            started = datetime.fromisocalendar(int(week[1]), min(max(int(week[2]), 1), 52), 1).strftime("%Y-%m-%d") if week and int(week[1]) > 2000 else name[8:12]
            found.append((day(row.get("to")) or day(row.get("from")) or started, _present({"id": name, "name": _flat(row.get("name"), 100), "from": day(row.get("from")), "to": day(row.get("to")), "url": stated if _cc_allowed(stated) else f"{COMMONCRAWL_BASE}/{name}-index"})))
        return {"collections": [c for _, c in sorted(found, key=lambda f: f[0], reverse=True)][:300]} if found else _unexpected("Common Crawl")
    return _cc_get(f"{COMMONCRAWL_BASE}/collinfo.json", {}, shape, lambda _: 86400, end)


def query_commoncrawl(domain: str) -> Dict[str, Any]:
    """Captures of a domain and its subdomains in the newest crawl: one request, and one more when the list of crawls is not known yet."""
    target = normalize_domain(domain or "")
    if not is_domain(target):
        return {"error": "Common Crawl needs a domain.", "error_code": "request"}
    end, base = time.monotonic() + COMMONCRAWL_DEADLINE, {"source": "Common Crawl", "kind": "domain", "indicator": target}
    catalog = _cc_catalog(end)
    if catalog.get("error"):
        return {**base, **catalog, "error": f"The list of crawls could not be loaded, so no index was searched. {catalog['error']}"}
    newest, others = catalog["collections"][0], catalog["collections"][1:]

    def shape(payload: Dict[str, Any]) -> Dict[str, Any]:
        found, bad = [], payload["unread"]
        for row in payload["rows"]:
            capture = _capture({**row, "original": row.get("url"), "mimetype": row.get("mime"), "statuscode": row.get("status")})
            if not capture:
                bad += 1
                continue
            found.append({**capture, "crawl": newest["id"], **_present({"mime_detected": str(row.get("mime-detected") or "").lower()[:100].strip("-"), "languages": _flat(row.get("languages"), 100), "encoding": _flat(row.get("encoding"), 40)})})
        return _unexpected("Common Crawl") if bad and not found else {"captures": _captures(found), "unread": bad, "cut": payload["cut"], "limit": len(payload["rows"]) + payload["unread"] >= COMMONCRAWL_LIMIT}

    answer = _cc_get(newest["url"], {"url": target, "matchType": "domain", "output": "json", "filter": "=status:200", "fl": COMMONCRAWL_FIELDS, "limit": COMMONCRAWL_LIMIT}, shape,
                     lambda a: -1 if a["cut"] else 21600 if a["captures"] else 3600, end, lines=True)
    none = answer.get("error_code") == "no_captures"
    if answer.get("error") and not none:
        return {**base, **answer}
    captures = answer.get("captures", [])
    partial = bool(answer.get("cut") or answer.get("limit") or answer.get("unread"))
    listed = lambda c, state, **more: {**{k: v for k, v in c.items() if k != "url"}, "state": state, **more}
    result = {**base, "normalized": _present({"source": "Common Crawl", "query": target, "query_type": "domain", "captures": captures, "sample": "newest", "incomplete": partial or None, "cut": answer.get("cut") or None, "limit": COMMONCRAWL_LIMIT if answer.get("limit") else None, "unread": answer.get("unread") or None,
                                              "collections": [listed(newest, "observations" if captures else "empty", loaded=len(captures))] + [listed(c, "unchecked") for c in others]}),
              "collected_at": answer.get("_collected_at") or _utc_now(), "cached": bool(answer.get("_cached")), "provider_errors": []}
    if not captures:
        result.update(lookup_status="no_records", message=f"Common Crawl has no capture with HTTP status 200 of this domain in {newest['id']}. {len(others)} older crawls were not checked, and a missing capture says nothing about age or safety.")
    return result


_SANS_PAUSE = {"until": 0.0}

def _sans_get(path: str):
    """SANS ISC public JSON API, without a key: https://isc.sans.edu/api/. Returns (ok, answer).

    SANS asks clients to stop for five minutes, or for the Retry-After time, after HTTP 429.
    """
    label = "SANS ISC"
    if time.time() < _SANS_PAUSE["until"]:
        return False, {"error": f"{label} rate limit (HTTP 429). MANTIS waits before the next request", "rate_limited": True}
    try:
        resp = requests.get(f"{B3_BASES['sans']}{path}", timeout=20, headers={"User-Agent": _client_name(), "Accept": "application/json"})
    except requests.exceptions.Timeout:
        return False, {"error": f"{label}: timed out"}
    except Exception:
        return False, {"error": f"{label} could not be reached"}
    if resp.status_code == 429:
        retry = str(resp.headers.get("Retry-After") or "")
        _SANS_PAUSE["until"] = time.time() + (min(int(retry), 3600) if retry.isdigit() and int(retry) else 300)
        return False, {"error": f"{label} rate limit (HTTP 429)", "rate_limited": True}
    if resp.status_code != 200:
        return False, {"error": f"{label} provider error (HTTP {resp.status_code})"}
    try:
        return True, resp.json()
    except ValueError:
        return False, {"error": f"{label} returned a malformed response"}


def _sans_lookup(cache_key: str, path: str, normalize) -> Dict[str, Any]:
    cached = _b3_get(cache_key) or _load_answer(B3_CACHE, cache_key)
    if cached is not None:
        return cached
    ok, payload = _sans_get(path)
    if not ok:
        return payload
    if isinstance(payload, dict) and payload.get("status") == "error":
        if str(payload.get("message") or "").strip().lower() != "no result":
            return {"error": "SANS ISC did not accept the request"}
        payload = None
    try:
        out = normalize(payload)
    except (AttributeError, KeyError, TypeError, ValueError):
        return {"error": "SANS ISC returned a malformed response"}
    out["collected_at"] = _utc_now()
    _b3_set(cache_key, out, B3_TTL["hit"])
    _save_answer(cache_key, out, B3_TTL["hit"])
    return out


def _sans_ip_record(ip: str, payload: Any) -> Dict[str, Any]:
    if payload is not None and not isinstance(payload["ip"], dict):
        raise ValueError("no address record")
    info = payload["ip"] if payload else {}
    text = lambda key: str(info.get(key) or "")
    feeds = info.get("threatfeeds") if isinstance(info.get("threatfeeds"), dict) else {}
    out = {"source": "SANS ISC", "kind": "ip", "ip": ip, "network": text("network"), "asn": text("as"), "asname": text("asname"), "country": text("ascountry"),
           "as_size": _abuseipdb_number(info.get("assize")), "abuse_contact": text("asabusecontact"),
           # SANS: "count" is the number of packets, "attacks" the number of distinct target addresses.
           "packets": _abuseipdb_number(info.get("count")), "attacks": _abuseipdb_number(info.get("attacks")),
           "first_seen": text("mindate"), "last_seen": text("maxdate"), "updated": text("updated"), "comment": text("comment"), "max_risk": _abuseipdb_number(info.get("maxrisk")),
           "threat_feeds": [{"name": str(name), "first_seen": str((seen or {}).get("firstseen") or ""), "last_seen": str((seen or {}).get("lastseen") or "")}
                            for name, seen in sorted(feeds.items()) if seen is None or isinstance(seen, dict)],
           "ssh": info.get("ssh") or {}, "weblogs": info.get("weblogs") or {}, "ranking": info.get("alexa") or {}}
    if not any(out[k] for k in ("network", "asn", "packets", "attacks", "comment", "threat_feeds", "ssh", "weblogs", "ranking")):
        out.update(lookup_status="no_records", note="SANS ISC has no record of this address.")
    return out


def _sans_domain_record(domain: str, payload: Any) -> Dict[str, Any]:
    out = {"source": "SANS ISC", "kind": "domain", "domain": domain}
    if payload is not None and not isinstance(payload, list):
        raise ValueError("no domain records")
    row = next((r for r in payload or [] if str(r.get("domainname") or "").lower() == domain), {})
    if not row.get("firstseen"):
        return {**out, "lookup_status": "no_records", "note": "SANS ISC has not recorded when it first saw this domain."}
    address = str(row.get("ip") or "")
    return {**out, "first_observed": str(row["firstseen"])[:10], "updated": str(row.get("updated") or ""), "resolved_ip": "" if address == "0.0.0.0" else address, "resolution": str(row.get("type") or "")}


def query_sans_domain(domain: str) -> Dict[str, Any]:
    """When SANS ISC first saw a domain. This is not the registration date."""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return {"error": "Empty domain for SANS lookup"}
    return _sans_lookup(f"sans:domainage:{domain}", f"domainage/{urllib.parse.quote(domain, safe='')}?json", lambda payload: _sans_domain_record(domain, payload))


def query_sans_ip(ip: str) -> Dict[str, Any]:
    """DShield summary of an address: firewall reports, network and feed listings."""
    try:
        address = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return {"error": "SANS ISC: invalid IP address"}
    if not address.is_global:
        return {"source": "SANS ISC", "ip": str(address), "lookup_status": "not_applicable", "note": "SANS ISC covers public addresses only."}
    return _sans_lookup(f"sans:ip:{address}", f"ip/{address}?json", lambda payload: _sans_ip_record(str(address), payload))








