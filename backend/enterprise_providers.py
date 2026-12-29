"""Rules for commercial providers: keys, features of an account, the owner of a record, requests and the audit log.

The adapters are enterprise_crowdstrike, enterprise_recorded_future and enterprise_gti for threat intelligence, and external_providers for
infrastructure, exposure and assessment data. They reach their provider only through `call` and `Session.request`. What may go to an AI service, into an export or into a saved record is decided by ai_provider_normalizers,
where these providers are closed and cannot be opened by a setting.

Bring your own key: without credentials of the user, or of an administrator for the whole server, nothing is sent and nothing is shown.
There is no scheduled request. Each one follows a click. No provider account was available to the developers, see
docs/planning/enterprise-threat-intelligence/LIVE-ACCEPTANCE-GUIDE.md for what is not confirmed.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import logging
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlsplit

import requests

import auth_service
import deployment_config
from ai_providers.storage import resolve_scope_id

logger = logging.getLogger("mantis.enterprise")
CLIENT = "MANTIS/1.0"
CROWDSTRIKE_REGIONS = {"us-1": "api.crowdstrike.com", "us-2": "api.us-2.crowdstrike.com", "eu-1": "api.eu-1.crowdstrike.com",
                       "us-gov-1": "api.laggar.gcw.crowdstrike.com", "us-gov-2": "api.us-gov-2.crowdstrike.mil"}

GITGUARDIAN_REGIONS = {"us": "api.gitguardian.com", "eu": "api.eu1.gitguardian.com"}
SMALL = 256 * 1024  # an answer with figures only. A longer one holds records, which MANTIS does not read

# The IDs differ from the names of public blogs such as "CrowdStrike", which stay open.
# features: (ID, name, what the account needs, whether an adapter exists). GTI has no key of its own, because it is the same API as VirusTotal.
PROVIDERS: Dict[str, Dict[str, Any]] = {
    "gti": {"label": "Google Threat Intelligence", "fields": (), "optional": ("api_key",), "uses_key_of": ("virustotal", "vt"),
            "hosts": {"www.virustotal.com"}, "features": (
                ("vt_ioc_lookup", "VirusTotal lookup", "Any VirusTotal key", True), ("gti_assessment", "GTI assessment", "Google Threat Intelligence license", True),
                ("gti_collections", "Actors, malware and campaigns", "Google Threat Intelligence Enterprise or Enterprise Plus", True),
                ("gti_reports", "Report references", "Google Threat Intelligence Enterprise or Enterprise Plus", True),
                ("gti_vulnerabilities", "Vulnerability intelligence", "Google Threat Intelligence Enterprise or Enterprise Plus", True),
                ("gti_behaviour", "ATT&CK tree of sandbox runs", "Google Threat Intelligence or VirusTotal license", True),
                ("gti_threat_lists", "Names of the threat lists", "Google Threat Intelligence license", True))},
    "crowdstrike_intel": {"label": "CrowdStrike Falcon Intelligence", "fields": ("client_id", "client_secret", "region"), "optional": ("member_cid",),
                          "public": ("region",), "choices": {"region": CROWDSTRIKE_REGIONS}, "hosts": set(CROWDSTRIKE_REGIONS.values()), "features": (
                              ("indicators", "Indicators", "Indicators (Falcon Intelligence): READ", True), ("indicator_graph", "Indicator graph", "Falcon Indicator Graph: READ", True),
                              ("actors", "Actor profiles", "Actors (Falcon Intelligence): READ", True), ("malware_families", "Malware families", "Malware Families (Falcon Intelligence): READ", True),
                              ("vulnerabilities", "Vulnerabilities", "Vulnerabilities (Falcon Intelligence): READ", True),
                              ("reports", "Report references", "Reports (Falcon Intelligence): READ", True), ("sandbox", "Existing sandbox reports", "Sandbox (Falcon Intelligence): READ", True),
                              ("rules", "Detection rules", "Rules (Falcon Intelligence): READ", False))},
    "recorded_future_intel": {"label": "Recorded Future", "fields": ("token",), "optional": (), "hosts": {"api.recordedfuture.com"}, "features": (
        ("enrichment", "Indicator risk and evidence", "Connect API", True), ("threat_actors", "Threat actors", "Threat Actor API, Threat Intelligence module", True),
        ("malware", "Malware enrichment", "SecOps or Threat Intelligence module", True), ("vulnerabilities", "Vulnerability enrichment", "Vulnerability Intelligence module", True),
        ("analyst_notes", "Analyst note references", "Analyst Note API", True), ("entity_match", "Entity match", "Entity Match API", True), ("links", "Links", "Links API, SecOps or Threat Intelligence module", True),
        ("risk_history", "Risk history", "Risk API, with the Risk History permission", True),
        ("bulk_enrichment", "Bulk enrichment", "SOAR API", False), ("detection_rules", "Detection rules", "Detection Rule API", False), ("sandbox", "Recorded Future Sandbox", "Separate sandbox token", False))},
    # `group` puts a provider into its own part of the API Keys page. All are asked only after a click, and only about what the provider documents.
    "securitytrails": {"label": "SecurityTrails", "group": "infrastructure", "fields": ("api_key",), "optional": (), "hosts": {"api.securitytrails.com"}, "features": (
        ("current_dns", "Current DNS records", "SecurityTrails API", True), ("dns_history", "DNS history", "SecurityTrails API", True)),
        "notes": {"rate_limited": "The request limit or the monthly quota of SecurityTrails was reached."}},
    "snusbase": {"label": "Snusbase", "group": "exposure", "fields": ("api_key",), "optional": (), "hosts": {"api.snusbase.ge"}, "max_bytes": SMALL, "features": (
        ("domain_count", "Matches of a domain, count only", "Snusbase API", True),)},
    "leakradar": {"label": "LeakRadar", "group": "exposure", "fields": ("api_key",), "optional": (), "hosts": {"api.leakradar.io"}, "max_bytes": SMALL, "features": (
        ("stealer_summary", "Stealer log summary of a domain", "LeakRadar API", True), ("combolist_summary", "Combolist summary of a domain", "LeakRadar API", True))},
    "hackcheck": {"label": "HackCheck", "group": "exposure", "fields": ("api_key",), "optional": (), "hosts": {"api.hackcheck.io"}, "max_bytes": SMALL, "features": (
        ("domain_presence", "Whether a domain is in the index", "HackCheck API", True),),
        "notes": {"auth_error": "HackCheck did not accept the key, or the address of this computer is not authorized in the HackCheck account."}},
    "grayhatwarfare": {"label": "GrayhatWarfare", "group": "exposure", "fields": ("api_key",), "optional": (), "hosts": {"buckets.grayhatwarfare.com"}, "features": (
        ("bucket_reference", "Index entry of an owned storage bucket", "GrayhatWarfare API", True),)},
    "gitguardian": {"label": "GitGuardian", "group": "exposure", "fields": ("api_key", "region"), "optional": (), "public": ("region",), "choices": {"region": GITGUARDIAN_REGIONS}, "hosts": set(GITGUARDIAN_REGIONS.values()), "features": (
        ("incidents", "Secret incidents of owned repositories, without secrets", "Scopes incidents:read and sources:read", True),)},
    "intruder": {"label": "Intruder", "group": "vulnerability", "fields": ("api_key",), "optional": (), "hosts": {"api.intruder.io"}, "features": (
        ("issues", "Issues of completed scans", "Administrator token, plan with API access", True),)},
}
# The only requests an adapter can make. None of them uploads, submits, changes or deletes something at the provider.
READ_ONLY: Dict[str, tuple] = {
    "gti": (("GET", r"/api/v3/(files|ip_addresses|domains|urls)/[^/]+"), ("GET", r"/api/v3/(files|ip_addresses|domains|urls)/[^/]+/(related_threat_actors|related_malware_families|related_campaigns|related_reports|collections)"),
            ("GET", r"/api/v3/files/[0-9a-fA-F]{32,64}/behaviour_mitre_trees"), ("GET", r"/api/v3/collections"), ("GET", r"/api/v3/collections/[^/]+"),
            ("GET", r"/api/v3/collections/[^/]+/(reports|campaigns|malware_families|threat_actors|vulnerabilities|files|domains|ip_addresses|urls)"),
            ("GET", r"/api/v3/users/[^/]+/overall_quotas"), ("GET", r"/api/v3/threat_lists")),
    "crowdstrike_intel": (("POST", r"/oauth2/(token|revoke)"), ("POST", r"/intelligence/combined/(lookup-indicators|indicators)/v1"), ("GET", r"/intel/combined/(indicators|actors|malware|reports)/v1"),
                          ("GET", r"/intel/queries/(reports|actors|malware|vulnerabilities)/v1"), ("POST", r"/intel/entities/vulnerabilities/GET/v1"),
                          ("GET", r"/falconx/(queries/reports|entities/report-summaries|entities/reports)/v1")),
    "recorded_future_intel": (("GET", r"/v2/(ip|domain|hash|url|vulnerability|malware)/[^/]+"), ("POST", r"/(entity-match/match|links/search|risk/history|soar/v3/enrichment|threat/actor/search|analyst-note/search)"),
                              ("POST", r"/analyst-note/lookup/[^/]+")),
    "securitytrails": (("GET", r"/v1/ping"), ("GET", r"/v1/account/usage"), ("GET", r"/v1/domain/[a-z0-9._-]+"), ("GET", r"/v1/history/[a-z0-9._-]+/dns/(a|aaaa|mx|ns|soa|txt)")),
    "snusbase": (("POST", r"/data/count"),),
    "leakradar": (("GET", r"/profile/usage"), ("GET", r"/search/domain/[a-z0-9._-]+"), ("GET", r"/search/combolist/domain/[a-z0-9._-]+/report")),
    "hackcheck": (("GET", r"/search/check/[^/]+/domain/[a-z0-9._-]+"),),
    "grayhatwarfare": (("GET", r"/api/v2/(stats|buckets)"),),
    "gitguardian": (("GET", r"/v1/(api_tokens/self|sources)"), ("GET", r"/v1/sources/\d+/incidents/secrets")),
    "intruder": (("GET", r"/v1/(health|issues|scans|targets|occurrences/fixed)/"), ("GET", r"/v1/issues/\d+/occurrences/"), ("GET", r"/v1/scans/\d+/")),
}

# How MANTIS may handle a kind of record. No contract was available, so everything that the public documentation does not allow is closed.
# content: "live" is shown only in the answer to a request, "reference" keeps the title, the date and the link and never the text.
# case: what a case may hold. An assessment is saved only after the analyst confirmed that the license allows it.
# AI services, Hermes, exports and passing records on are closed for every kind. No setting opens them, see ai_provider_normalizers.
RULES: Dict[str, Dict[str, Any]] = {
    "assessment": {"content": "live", "cache_seconds": 600, "case": "assessment"}, "profile": {"content": "live", "cache_seconds": 600, "case": "assessment"},
    "reference": {"content": "reference", "cache_seconds": 600, "case": "reference"}, "technical": {"content": "live", "cache_seconds": 600, "case": "none"},
    "observation": {"content": "figures", "cache_seconds": 600, "case": "reference"}, "account": {"content": "live", "cache_seconds": 0, "case": "none"}}
_RULE_OF = {**dict.fromkeys(("gti_assessment", "vt_ioc_lookup", "indicators", "indicator_graph", "enrichment"), "assessment"), **dict.fromkeys(("gti_reports", "reports", "analyst_notes"), "reference"),
            **dict.fromkeys(("gti_behaviour", "sandbox", "links", "risk_history", "entity_match", "bulk_enrichment", "rules", "detection_rules", "current_dns", "dns_history"), "technical"),
            **dict.fromkeys(("domain_count", "stealer_summary", "combolist_summary", "domain_presence", "bucket_reference", "incidents", "issues"), "observation"), "gti_threat_lists": "account"}


def policy(capability: str) -> Dict[str, Any]:
    kind = _RULE_OF.get(capability, "profile")
    return {"kind": kind, **RULES[kind], "ai": False, "hermes": False, "export": False, "redistribution": False, "visible_to": "account"}


# What MANTIS knows about one feature of an account. The name of a plan is never guessed.
CAPABILITY_STATES = ("unconfigured", "auth_succeeded", "capability_confirmed", "capability_unavailable", "permission_denied",
                     "subscription_unknown", "capability_unverified")
CACHE_SECONDS = 600
CACHE_ENTRIES = 256

MAX_BYTES = 10 * 1024 * 1024
MAX_SECONDS = 60
_MAX_OF = {host: spec["max_bytes"] for spec in PROVIDERS.values() if "max_bytes" in spec for host in spec["hosts"]}


class TooLong(requests.Timeout):
    pass


class _Answer:
    """The part of an answer that the adapters read."""

    def __init__(self, status_code: int, headers: Any, body: bytes):
        self.status_code, self.headers, self._body = status_code, headers, body

    def json(self) -> Any:
        return json.loads(self._body.decode("utf-8", "replace"))


def _send(method: str, url: str, headers: Any = None, params: Any = None, json: Any = None, data: Any = None, timeout: Any = (10, 30)) -> _Answer:
    """One HTTPS request. `Session.request` has checked the address. A redirect is not followed, because it could take the credentials to another server."""
    end, most = time.monotonic() + MAX_SECONDS, _MAX_OF.get(urlsplit(url).netloc, MAX_BYTES)
    with requests.request(method, url, headers=headers, params=params, json=json, data=data, timeout=timeout, allow_redirects=False, stream=True,
                          auth=lambda prepared: prepared) as answer:  # without `auth`, requests would add a password of a .netrc file
        body = bytearray()
        for part in answer.iter_content(65536):
            body += part
            if len(body) > most:
                raise TooLong()
            if time.monotonic() > end:
                raise requests.Timeout("The answer took too long.")
        return _Answer(answer.status_code, answer.headers, bytes(body))


# (method, url, headers=, params=, json=, data=, timeout=) -> an answer like the one of `requests`. Tests put a made-up provider here.
TRANSPORT: Optional[Callable[..., Any]] = _send


def live() -> bool:
    """Whether requests to these providers are possible. None is sent before an account saved credentials and a user asked for something."""
    return TRANSPORT is not None


class NotEnabled(RuntimeError):
    pass


class CredentialsChanged(RuntimeError):
    """The key was replaced or removed while a request was running. Its answer is thrown away."""


class NotConfigured(LookupError):
    pass


class Problem(RuntimeError):
    """A failed request. The text is written by MANTIS, so nothing of the provider's answer or of a key is in it."""

    def __init__(self, state: str, note: str, http_status: int = 0):
        super().__init__(note)
        self.state, self.note, self.http_status = state, note, http_status


def _known(provider: str) -> str:
    if provider not in PROVIDERS:
        raise ValueError("Unknown enterprise provider.")
    return provider


# ---- Credentials ----
def save_credentials(user_id: str, provider: str, values: Dict[str, str]) -> None:
    """Several fields in the encrypted key store of the account, as one entry. An empty field keeps its saved value."""
    _save(user_id, provider, values, provider)


def _save(user_id: str, provider: str, values: Dict[str, str], entry: str) -> None:
    spec, shared = PROVIDERS[_known(provider)], entry != provider
    allowed = (*spec["fields"], *spec["optional"])
    unknown = sorted(set(values) - set(allowed))
    given = {name: str(values.get(name) or "").strip() for name in allowed}
    if unknown:
        raise ValueError(f"Unknown fields: {', '.join(unknown)}")
    if any(len(value) > 4096 or not value.isprintable() for value in given.values()):
        raise ValueError("A field is too long or holds control characters.")
    saved = _stored(user_id, provider, entry) or {}
    if given.get("client_id") and given["client_id"] != saved.get("client_id") and not given["client_secret"]:
        raise ValueError("A new client ID needs its client secret.")
    clean = {name: given[name] or saved.get(name, "") for name in allowed}
    missing = [name for name in (spec["fields"] or (("api_key",) if shared else ())) if not clean[name]]
    if missing:
        raise ValueError(f"Missing fields: {', '.join(missing)}")
    if any(clean[name] not in choices for name, choices in spec.get("choices", {}).items()):
        raise ValueError("Unknown region.")
    # The owner is inside the encrypted part, so an entry that was copied to another account or provider is not accepted.
    auth_service.save_user_api_key(user_id, entry, json.dumps({"v": 1, "for": [str(user_id), entry], **{k: v for k, v in clean.items() if v}}))


def _stored(user_id: str, provider: str, entry: str) -> Optional[Dict[str, str]]:
    """The fields of one entry, or None. An empty entry is possible for Google Threat Intelligence: it turns the use of the VirusTotal key on."""
    try:
        stored = json.loads(auth_service.get_user_api_key(user_id, entry) or "")
    except ValueError:
        return None
    if not isinstance(stored, dict) or stored.get("v") != 1 or stored.get("for") != [str(user_id), entry] or not all(stored.get(name) for name in PROVIDERS[provider]["fields"]):
        return None
    return {name: value for name, value in stored.items() if name not in ("v", "for")}


# An administrator of a Team Server can save one entry for all accounts. It is an entry of the administrator with this name, so it is encrypted
# like every key and goes away with the account.
SHARED = "shared:"


def shared_owner(provider: str) -> str:
    return auth_service.key_owner(SHARED + _known(provider)) if deployment_config.is_server_mode() else ""


def save_shared(admin_id: str, provider: str, values: Dict[str, str]) -> None:
    if not deployment_config.is_server_mode():
        raise ValueError("Shared credentials exist only on a Team Server.")
    before = shared_owner(provider)
    if before and before != str(admin_id) and not all(str(values.get(name) or "").strip() for name in PROVIDERS[provider]["fields"] or ("api_key",)):
        raise ValueError("Another administrator saved these credentials. Enter all fields to replace them.")
    _save(admin_id, provider, values, SHARED + _known(provider))
    if before and before != str(admin_id):
        auth_service.delete_user_api_key(before, SHARED + provider)


def remove_shared(provider: str) -> None:
    owner = shared_owner(provider)
    if owner:
        auth_service.delete_user_api_key(owner, SHARED + provider)


def credentials(user_id: str, provider: str, given_key: str = "") -> Dict[str, str]:
    """`given_key`: the VirusTotal key of this browser, only for a provider that can use it."""
    return resolve(user_id, provider, given_key)[0]


def resolve(user_id: str, provider: str, given_key: str = "") -> tuple:
    """(credentials, "personal" or "shared"). The entry of the account comes first."""
    spec = PROVIDERS[_known(provider)]
    missing = NotConfigured(f"{spec['label']} is not configured for this account.")
    own = _stored(user_id, provider, provider)
    if own is not None and not spec["fields"] and not own.get("api_key"):
        key = given_key.strip() or next(filter(None, (auth_service.get_user_api_key(user_id, name) for name in spec["uses_key_of"])), "")
        own = {"api_key": key} if key else None
    if own is not None:
        return own, "personal"
    owner = shared_owner(provider)
    shared = _stored(owner, provider, SHARED + provider) if owner else None
    if not shared:
        raise missing
    return shared, "shared"


def _digest(values: Dict[str, str]) -> str:
    return hmac.new(auth_service.SECRET_KEY, json.dumps(values, sort_keys=True).encode("utf-8"), hashlib.sha256).hexdigest()[:24]


# ---- State in memory: key versions, answers, features, pauses and access tokens ----
_LOCK = threading.RLock()
_EPOCHS: Dict[tuple, int] = {}
_ANSWERS: "OrderedDict[tuple, tuple]" = OrderedDict()
_CAPABILITIES: Dict[tuple, Dict[str, Any]] = {}  # owner -> {"key": digest, "rejected": bool, "accepted": bool, "at": time, "states": {...}}
_PAUSES: Dict[tuple, float] = {}
_CALLS: Dict[tuple, list] = {}  # owner -> [day, number]
_OPENED: Dict[tuple, "OrderedDict[tuple, Dict[str, Any]]"] = {}  # owner -> references of the records that the account opened
TOKENS: Dict[tuple, tuple] = {}  # owner -> (digest of the key, access token, end)


def _purge_expired() -> None:
    now = time.monotonic()
    for key in [k for k, saved in _ANSWERS.items() if saved[0] <= now]:
        del _ANSWERS[key]


def _key_changed(user_id: str, provider: Optional[str]) -> None:
    """Called by auth_service after a key was saved or removed. Without a provider: the account was deleted.
    A change of shared credentials, which a deleted account can also mean, empties the state of every account."""
    with _LOCK:
        _purge_expired()
        for name, spec in PROVIDERS.items():
            everyone = provider in (None, SHARED + name)
            if everyone or provider in (name, *spec.get("uses_key_of", ())):
                changed = ("*", name) if everyone else (str(user_id), name)
                _EPOCHS[changed] = _EPOCHS.get(changed, 0) + 1
                for state in (_CAPABILITIES, _PAUSES, TOKENS, _OPENED):
                    for owner in [o for o in state if o == changed or everyone and o[1] == name]:
                        del state[owner]
                for key in [k for k in _ANSWERS if k[:2] == changed or everyone and k[1] == name]:
                    del _ANSWERS[key]


def epoch(owner: tuple) -> tuple:
    """Changes when the credentials that this account uses may have changed."""
    return _EPOCHS.get(owner, 0), _EPOCHS.get(("*", owner[1]), 0)


auth_service.on_key_change(_key_changed)


def record_capability(user_id: str, provider: str, capability: str, http_status: int, key: str = "") -> str:
    """What one answer says about one feature and about the key. Other features keep their state."""
    owner = (str(user_id), _known(provider))
    key = key or _digest(credentials(user_id, provider))
    state = "capability_confirmed" if 200 <= http_status < 300 else {402: "capability_unavailable", 403: "permission_denied"}.get(http_status, "")
    with _LOCK:
        known = _CAPABILITIES.get(owner)
        if not known or known["key"] != key:
            known = _CAPABILITIES[owner] = {"key": key, "accepted": False, "rejected": False, "failed": "", "at": "", "states": {}}
        if 0 < http_status < 500 and http_status != 408:
            known["failed"] = ""
        if state or http_status in (401, 404):  # a limit or a timeout says nothing about the account
            known.update(accepted=http_status != 401, rejected=http_status == 401, at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        if state and (capability or state != "capability_confirmed"):
            known["states"][capability] = state  # without a name: the check of the key itself was refused
        elif state:
            known["states"].pop("", None)
        return known["states"].get(capability, "capability_unverified")


def _note_failure(owner: tuple, key: str, state: str) -> None:
    with _LOCK:
        known = _CAPABILITIES.get(owner)
        if not known or known["key"] != key:
            known = _CAPABILITIES[owner] = {"key": key, "accepted": False, "rejected": False, "failed": "", "at": "", "states": {}}
        known["failed"] = state


# The state of the connection. What the account may use is a separate list, because a valid key can lack a permission.
CONNECTIONS = ("not_configured", "ready", "connected", "limited", "auth_failed", "rate_limited", "unavailable")


def _connection(configured: bool, known: Dict[str, Any], paused: bool) -> str:
    if not configured:
        return "not_configured"
    if known.get("rejected"):
        return "auth_failed"
    if paused:
        return "rate_limited"
    if known.get("failed"):
        return "unavailable"
    if not known.get("accepted"):
        return "ready"
    return "limited" if {"capability_unavailable", "permission_denied"} & set(known.get("states", {}).values()) else "connected"


def _shown(built: bool, state: str) -> str:
    """The seven states in the five words of the page."""
    if not built:
        return "not_built"
    return {"unconfigured": "unconfigured", "capability_confirmed": "available", "capability_unavailable": "restricted", "permission_denied": "restricted"}.get(state, "unverified")


def group_of(provider: str) -> str:
    return PROVIDERS[provider].get("group", "intelligence")


def external_state(row: Dict[str, Any]) -> str:
    """One row of `status` as one of the states of a provider outside the threat intelligence group."""
    if row["connection"] != "limited":
        return {"not_configured": "not_configured", "ready": "unverified", "connected": "available", "auth_failed": "invalid_credentials", "rate_limited": "rate_limited"}.get(row["connection"], "unavailable")
    states = {f["state"] for f in row["features"]} | {row["account_state"]}
    return "available" if "capability_confirmed" in states else "subscription_required" if "capability_unavailable" in states else "permission_denied"


def credential_scopes(user_id: str, provider: str) -> List[str]:
    """The names of the saved credentials that this account may use: its own, and the shared ones. Empty without credentials.
    A name changes with the key, so what was read with a replaced or removed key is not shown any more."""
    own, owner = _stored(user_id, provider, provider), shared_owner(provider)
    shared = _stored(owner, provider, SHARED + provider) if owner else None
    return [auth_service.credential_scope(who, provider, json.dumps(values, sort_keys=True)) for who, values in ((str(user_id), own), ("shared", shared)) if values]


def status(user_id: str, vt_key: str = "") -> List[Dict[str, Any]]:
    """The state of each provider for one account, without a request and without secrets."""
    out = []
    with _LOCK:
        _purge_expired()
    for name, spec in PROVIDERS.items():
        try:
            values, source = resolve(user_id, name, vt_key)
        except NotConfigured:
            values, source = {}, ""
        own = _stored(user_id, name, name)
        with _LOCK:
            known = copy.deepcopy(_CAPABILITIES.get((str(user_id), name))) or {}
            calls = _CALLS.get((str(user_id), name), ["", 0])
            paused = max(_PAUSES.get(_pause_key((str(user_id), name), source), 0) - time.monotonic(), 0)
        if not values or known.get("key") != _digest(values):
            known = {}
        features = []
        for feature, label, needs, built in spec["features"]:
            state = known.get("states", {}).get(feature, "capability_unverified") if values else "unconfigured"
            features.append({"id": feature, "label": label, "needs": needs, "built": built, "state": state, "shown": _shown(built, state), "policy": policy(feature)})
        out.append({"provider": name, "group": group_of(name), "label": spec["label"], "live": live(), "configured": bool(values), "source": source, "connection": _connection(bool(values), known, paused > 0), "retry_seconds": round(paused),
                    "shared": bool(shared_owner(name)), "personal": own is not None, "settings": {k: values[k] for k in spec.get("public", ()) if k in values},
                    "saved_fields": sorted(own or ()), "key_rejected": bool(known.get("rejected")), "checked_at": known.get("at", ""),
                    "auth_state": "unconfigured" if not values else "auth_succeeded" if known.get("accepted") else "capability_unverified",
                    "subscription_state": "subscription_unknown" if values else "unconfigured", "features": features, "account_state": known.get("states", {}).get("", ""),
                    "calls_today": calls[1] if calls[0] == _today() else 0, "policy": {"ai": False, "export": False, "store": False, "cache_seconds": CACHE_SECONDS}})
    return out


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


# ---- Owner of a record ----
def scope_of(user: Optional[Dict[str, Any]]) -> str:
    return resolve_scope_id(user)


def tag(record: Dict[str, Any], provider: str, user: Dict[str, Any]) -> Dict[str, Any]:
    """The record with its provider and owner. All rules below, the AI filter and the browser history read `_restrictions`."""
    return {**record, "_provenance": {"provider": _known(provider), "collected_at": datetime.now(timezone.utc).isoformat(timespec="seconds")},
            "_restrictions": {"provider": provider, "scope": scope_of(user), "ai": False, "export": False, "store": False}}


def can_view_provider_data(user: Optional[Dict[str, Any]], restrictions: Any) -> bool:
    """Only the account whose key asked. A shared case does not share the license, and an administrator has no extra right."""
    scope = restrictions.get("scope") if isinstance(restrictions, dict) else None
    try:
        return bool(scope) and scope == scope_of(user)
    except Exception:  # no identity on a Team Server
        return False


def redact(value: Any, user: Optional[Dict[str, Any]], depth: int = 0) -> Any:
    """A copy in which records of other accounts are replaced by their provider name."""
    if depth > 60:
        return None
    if isinstance(value, list):
        return [redact(item, user, depth + 1) for item in value]
    if isinstance(value, dict):
        if value.get("_restrictions") and not can_view_provider_data(user, value["_restrictions"]):
            named = value["_restrictions"].get("provider") if isinstance(value["_restrictions"], dict) else ""
            return {"provider": named if named in PROVIDERS else "", "restricted": True, "redacted": True}
        return {key: redact(item, user, depth + 1) for key, item in value.items()}
    return value


# ---- Requests ----
NOTES = {"auth_error": "{} did not accept the credentials.", "permission_denied": "The account does not have the permission that {} needs for this request.",
         "capability_unavailable": "The subscription does not include this feature of {}.", "no_records": "{} has no record of this indicator. This does not show that the indicator is benign.",
         "rate_limited": "The request limit of {} was reached. MANTIS waits until the time that the provider gave.", "timeout": "{} did not answer in time.", "unavailable": "The request to {} failed. Its records are unknown.",
         "not_configured": "{} is not configured for your account.",
         "unexpected": "{} answered in a form that MANTIS does not know. Nothing of the answer was kept.", "not_enabled": "Requests to {} are turned off."}
_STATES = {401: "auth_error", 402: "capability_unavailable", 403: "permission_denied", 404: "no_records", 408: "timeout", 429: "rate_limited", 504: "timeout"}


def problem(provider: str, state: str, http_status: int = 0) -> Problem:
    spec = PROVIDERS[provider]
    return Problem(state, spec.get("notes", {}).get(state) or NOTES[state].format(spec["label"]), http_status)


def _pause_key(owner: tuple, source: str) -> tuple:
    """A limit counts for the key, so everyone who uses the shared one waits."""
    return ("*", owner[1]) if source == "shared" else owner


class Session(dict):
    """The credentials of one account during one operation, and the only way to send a request with them."""

    def __init__(self, owner: tuple, values: Dict[str, str], source: str = "personal"):
        super().__init__(values)
        self.pause = _pause_key(owner, source)
        self.owner, self.provider, self.key, self.seen = owner, owner[1], _digest(values), []
        self.source, self.headers = source, {}  # headers: those of the last answer, in small letters

    def request(self, capability: str, method: str, url: str, *, headers: Optional[Dict[str, str]] = None, params: Any = None, body: Any = None, form: Any = None) -> Dict[str, Any]:
        parts, spec = urlsplit(url), PROVIDERS[self.provider]
        if parts.scheme != "https" or parts.netloc not in spec["hosts"] or not any(method == m and re.fullmatch(path, parts.path) for m, path in READ_ONLY[self.provider]):
            raise ValueError("This request is not in the list of read-only requests.")
        if TRANSPORT is None:
            raise NotEnabled(NOTES["not_enabled"].format(spec["label"]))
        with _LOCK:
            if _PAUSES.get(self.pause, 0) > time.monotonic():
                raise problem(self.provider, "rate_limited")
            calls = _CALLS.setdefault(self.owner, [_today(), 0])
            if calls[0] != _today():
                calls[:] = [_today(), 0]
            calls[1] += 1
        try:
            answer = TRANSPORT(method, url, headers=headers or {}, params=params, json=body, data=form, timeout=(10, 30))
            code = int(answer.status_code)
        except TooLong:
            raise problem(self.provider, "unexpected") from None
        except requests.Timeout:
            raise problem(self.provider, "timeout") from None
        except requests.RequestException:
            raise problem(self.provider, "unavailable") from None
        self.seen.append((capability, code))
        self.headers = {str(k).lower(): str(v) for k, v in dict(getattr(answer, "headers", None) or {}).items()}
        if code == 429:
            with _LOCK:
                _PAUSES[self.pause] = time.monotonic() + _wait_seconds(answer.headers)
        if not 200 <= code < 300:
            raise problem(self.provider, _STATES.get(code, "unavailable"), code)
        try:
            data = answer.json()
        except ValueError:
            data = {} if code == 204 or method == "POST" and url.endswith("/oauth2/revoke") else None
        if not isinstance(data, (dict, list)):
            raise problem(self.provider, "unavailable", code)
        return data if isinstance(data, dict) else {"data": data}


def _wait_seconds(headers: Any) -> float:
    """CrowdStrike names a time, others a number of seconds. Between one second and one hour."""
    lower = {str(k).lower(): v for k, v in dict(headers or {}).items()}
    try:
        value = float(lower.get("x-ratelimit-retryafter") or lower.get("retry-after") or lower.get("x-rate-limit-reset") or 60)
    except ValueError:
        value = 60.0
    return min(max(value - time.time() if value > 1e9 else value, 1.0), 3600.0)


def call(user: Dict[str, Any], provider: str, operation: str, indicator: str, fetch: Callable[[Session], Dict[str, Any]],
         cache_seconds: int = CACHE_SECONDS, given_key: str = "") -> Dict[str, Any]:
    """Runs `fetch(session)` for the account that asks. Answers stay in memory for a few minutes and are never written to disk."""
    user_id = str(user["id"])
    owner = (user_id, _known(provider))
    started, failure = time.monotonic(), ""
    outcome, session, source = "failed", None, ""
    try:
        with _LOCK:
            before = epoch(owner)
        values, source = resolve(user_id, provider, given_key)
        session = Session(owner, values, source)
        key = (*owner, session.key, operation, indicator)
        with _LOCK:
            _purge_expired()
            saved = _ANSWERS.get(key)
            if saved:
                outcome = "cached"
                return copy.deepcopy(saved[1])
        answer = tag(fetch(session), provider, user)
        with _LOCK:
            if epoch(owner) != before:
                raise CredentialsChanged("The key was changed during the request. Its answer was not used.")
            if cache_seconds > 0:
                _ANSWERS[key] = (time.monotonic() + min(cache_seconds, 900), copy.deepcopy(answer))
                while len(_ANSWERS) > CACHE_ENTRIES:
                    _ANSWERS.popitem(last=False)
        outcome = "ok"
        return answer
    except CredentialsChanged:
        outcome = "discarded"
        raise
    except NotConfigured:
        outcome = "not_configured"
        raise
    except NotEnabled:
        outcome = "not_enabled"
        raise
    except Problem as exc:
        outcome = exc.state
        if exc.state in ("timeout", "unavailable") and (not exc.http_status or exc.http_status >= 500 or exc.http_status == 408):
            failure = exc.state
        raise
    except Exception as exc:  # its text can hold a part of the answer or of a key
        logger.warning("%s: %s failed (%s)", provider, operation, type(exc).__name__)
        raise problem(provider, "unavailable") from None
    finally:
        seen = session.seen if session else []
        with _LOCK:
            if session and outcome != "discarded" and epoch(owner) == before:
                for capability, code in seen:
                    record_capability(user_id, provider, capability, code, session.key)
                if failure:
                    _note_failure(owner, session.key, failure)
        audit(user_id=user_id, provider=provider, credentials=source, operation=operation, indicator=indicator, status=outcome, latency_ms=round((time.monotonic() - started) * 1000),
              capabilities=[f"{capability or 'auth'}:{code}" for capability, code in seen])


def answer(user: Dict[str, Any], provider: str, operation: str, indicator: str, fetch: Callable[[Session], Dict[str, Any]], **options: Any) -> Dict[str, Any]:
    """`call` for a page: a failure becomes a state that IOC Search knows."""
    try:
        return call(user, provider, operation, indicator, fetch, **options)
    except Problem as exc:
        state, note = exc.state, exc.note
    except NotConfigured:
        state, note = "not_configured", NOTES["not_configured"].format(PROVIDERS[provider]["label"])
    except NotEnabled as exc:
        state, note = "not_enabled", str(exc)
    except CredentialsChanged as exc:
        state, note = "unavailable", str(exc)
    return {"provider": provider, "lookup_status": state, "note": note}


def digest_text(parts: List[str]) -> str:
    """A short name for the values of a request, for the key of an answer in memory and for the audit log, which must not hold them."""
    return hashlib.sha256("\0".join(parts).encode("utf-8")).hexdigest()[:12] if any(parts) else ""


# ---- Reading an answer. Its fields can be missing or have another type. ----
def items(value: Any, limit: int = 100) -> List[Any]:
    return value[:limit] if isinstance(value, list) else []


def words(value: Any, limit: int = 100) -> List[str]:
    """Names from a list of texts or of records with a name."""
    names = (v.get("name") or v.get("slug") or v.get("value") if isinstance(v, dict) else v for v in items(value, limit))
    return list(dict.fromkeys(line(v, 300) for v in names if isinstance(v, (str, int)) and str(v).strip()))


def line(value: Any, limit: int = 4000) -> str:
    return str(value).strip()[:limit] if isinstance(value, (str, int, float)) and not isinstance(value, bool) else ""


def number(value: Any) -> Any:
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def day(value: Any) -> str:
    """A time of the provider: seconds since 1970, or its own text."""
    if number(value) is not None and 0 < value < 32503680000:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="seconds")
    return line(value, 40)


def portal_link(value: Any, *domains: str) -> str:
    """A link into the portal of the provider. Any other address is left out."""
    link = line(value, 2048)
    try:
        host = (urlsplit(link).hostname or "").lower()
    except ValueError:
        return ""
    return link if link.startswith("https://") and any(host == d or host.endswith("." + d) for d in domains) else ""


def text_list(value: Any, limit: int = 40) -> List[str]:
    """Names from a list, or one text."""
    return words(value, limit) if isinstance(value, list) else [line(value, 300)] if line(value) else []


# ---- Profiles: the same shape for every provider, with the words of the provider ----
def _plain(name: Any) -> str:
    return re.sub(r"[\W_]+", "", line(name, 300).casefold())


def match_kind(name: str, aliases: List[str], found: str, found_aliases: List[str]) -> str:
    """Why a record of the provider may describe the same thing. Only "name" and "alias" are a statement of the provider. Similar names prove nothing."""
    wanted, theirs = _plain(name), {_plain(a) for a in found_aliases}
    if wanted and _plain(found) == wanted:
        return "name"
    if wanted and wanted in theirs:
        return "alias"
    mine = {_plain(a) for a in aliases} - {""}
    return "local_alias" if _plain(found) in mine or theirs & mine else "similar"


def profile(kind: str, identifier: Any, name: Any, *, match: str = "name", aliases: Any = (), summary: Any = "", dates: Any = (), assessment: Any = (), facts: Any = (), url: str = "") -> Dict[str, Any]:
    """`dates` and `assessment` are pairs of a label and a value, `facts` pairs of a label and a list. Empty ones are left out."""
    pairs = lambda rows: [{"label": label, "value": value} for label, value in rows if value not in (None, "", [])]
    return {"kind": kind, "id": line(identifier, 300), "name": line(name, 300), "match": match, "aliases": list(aliases)[:60], "summary": line(summary, 1500), "dates": pairs(dates),
            "assessment": pairs(assessment), "facts": pairs(facts), "url": url}


def sort_matches(found: List[Dict[str, Any]], similar: int = 5) -> List[Dict[str, Any]]:
    """Records of the same name or alias first, then a few with a similar name."""
    order = ("name", "alias", "local_alias")
    exact = sorted((p for p in found if p["match"] in order), key=lambda p: order.index(p["match"]))
    return exact[:10] + [p for p in found if p["match"] == "similar"][:similar]


# ---- What an account opened: references for Today's Intelligence and for a case ----
OPENED_SECONDS = 24 * 3600
OPENED_ENTRIES = 100


def note_opened(user: Dict[str, Any], provider: str, capability: str, kind: str, records: List[Dict[str, Any]]) -> None:
    """Title, date, link and short assessment, in memory and only for this account, for up to a day. No text of the provider."""
    owner, now = (str(user["id"]), _known(provider)), datetime.now(timezone.utc)
    with _LOCK:
        opened = _OPENED.setdefault(owner, OrderedDict())
        for record in records:
            identifier, title = line(record.get("id"), 300), line(record.get("name") or record.get("title"), 300)
            if identifier and title:
                opened.pop((kind, identifier), None)
                opened[kind, identifier] = {"provider": provider, "label": PROVIDERS[provider]["label"], "kind": kind, "id": identifier, "title": title, "url": line(record.get("url"), 2048), "capability": capability,
                                            "published_at": line(record.get("published"), 40), "assessment": [{"label": line(a.get("label"), 60), "value": line(a.get("value"), 160)} for a in items(record.get("assessment"), 8) if line(a.get("value"))],
                                            "retrieved_at": now.isoformat(timespec="seconds"), "until": time.monotonic() + OPENED_SECONDS}
        while len(opened) > OPENED_ENTRIES:
            opened.popitem(last=False)


def opened(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Newest first. Sends no request."""
    now = time.monotonic()
    with _LOCK:
        rows = [tag({k: v for k, v in row.items() if k != "until"}, provider, user) for provider in PROVIDERS for row in _OPENED.get((str(user["id"]), provider), {}).values() if row["until"] > now]
    return sorted(rows, key=lambda row: row["retrieved_at"], reverse=True)


def case_record(user: Dict[str, Any], provider: str, kind: str, identifier: str, keep_assessment: bool) -> Optional[Dict[str, Any]]:
    """What a case may hold of a record that this account opened. The values come from MANTIS and not from the browser.
    None when the record is no longer known. The assessment needs a confirmation of the analyst, because MANTIS does not know the contract."""
    with _LOCK:
        row = copy.deepcopy(_OPENED.get((str(user["id"]), _known(provider)), {}).get((kind, identifier)))
    if not row or row["until"] <= time.monotonic():
        return None
    allowed = policy(row["capability"])["case"]
    if allowed == "none":
        raise ValueError(f"The rules for this record of {row['label']} do not allow saving it in a case.")
    kept = {"assessment": row["assessment"], "confirmed_by_analyst": True} if keep_assessment and allowed == "assessment" and row["assessment"] else {}
    return {"title": f"{row['label']}: {row['title']}"[:300], "source": provider, "record_id": f"{kind}:{identifier}"[:500], "url": row["url"], "published_at": row["published_at"], "collected_at": row["retrieved_at"],
            "licensed_context": {**kept, "_restrictions": tag({}, provider, user)["_restrictions"]} if kept else {}}


# ---- Audit log ----
AUDIT_PATH = Path(__file__).resolve().parent / "data" / "state" / "enterprise_audit.jsonl"
AUDIT_BYTES = 5 * 1024 * 1024
_AUDIT_LOCK = threading.Lock()


def audit(*, user_id: str, provider: str, operation: str, credentials: str = "", indicator: str = "", status: str = "", latency_ms: int = 0,
          capabilities: Optional[List[str]] = None) -> None:
    """Who asked which provider, and when. The indicator is a keyed hash, because a plain hash of an IP address can be reversed."""
    digest = hmac.new(auth_service.SECRET_KEY, f"audit:{indicator}".encode("utf-8"), hashlib.sha256).hexdigest()[:32] if indicator else ""
    line = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "user_id": user_id, "provider": provider, "credentials": credentials,
            "operation": operation[:80], "capabilities": (capabilities or [])[:20], "entitlement": "unknown",
            "indicator_hash": digest, "status": status, "latency_ms": latency_ms, "ai_policy_decision": "denied"}
    try:
        with _AUDIT_LOCK:
            AUDIT_PATH.parent.mkdir(parents=True, exist_ok=True)
            if AUDIT_PATH.is_file() and AUDIT_PATH.stat().st_size > AUDIT_BYTES:
                AUDIT_PATH.replace(AUDIT_PATH.with_suffix(".1.jsonl"))
            with open(AUDIT_PATH, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(line) + "\n")
    except OSError as exc:
        logger.warning("The enterprise audit log could not be written: %s", type(exc).__name__)
