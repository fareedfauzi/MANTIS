"""Rules for commercial threat intelligence: keys, features of an account, the owner of a record, requests and the audit log.

The adapters are enterprise_crowdstrike, enterprise_recorded_future and enterprise_gti. They reach their provider only through `call`
and `Session.request`. What may go to an AI service, into an export or into a saved record is decided by ai_provider_normalizers,
where these providers are closed and cannot be opened by a setting.

MANTIS cannot send these requests yet: TRANSPORT is empty and no setting fills it. Tests put a made-up provider there.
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
from ai_providers.storage import resolve_scope_id

logger = logging.getLogger("mantis.enterprise")
CLIENT = "MANTIS/1.0"
CROWDSTRIKE_REGIONS = {"us-1": "api.crowdstrike.com", "us-2": "api.us-2.crowdstrike.com", "eu-1": "api.eu-1.crowdstrike.com",
                       "us-gov-1": "api.laggar.gcw.crowdstrike.com", "us-gov-2": "api.us-gov-2.crowdstrike.mil"}

# The IDs differ from the names of public blogs such as "CrowdStrike", which stay open.
# features: (ID, name, what the account needs, whether an adapter exists). GTI has no key of its own, because it is the same API as VirusTotal.
PROVIDERS: Dict[str, Dict[str, Any]] = {
    "gti": {"label": "Google Threat Intelligence", "fields": (), "optional": (), "uses_key_of": ("virustotal", "vt"),
            "hosts": {"www.virustotal.com"}, "features": (
                ("vt_ioc_lookup", "VirusTotal lookup", "Any VirusTotal key", True), ("gti_assessment", "GTI assessment", "GTI license", True),
                ("gti_collections", "Related actors, malware, campaigns and reports", "GTI license", True),
                ("gti_behaviour", "ATT&CK tree of sandbox runs", "GTI or VirusTotal license", True),
                ("gti_threat_lists", "List of threat lists", "GTI license", True), ("gti_vulnerabilities", "Vulnerability intelligence", "GTI license", False))},
    "crowdstrike_intel": {"label": "CrowdStrike Falcon Intelligence", "fields": ("client_id", "client_secret", "region"), "optional": ("member_cid",),
                          "public": ("region",), "hosts": set(CROWDSTRIKE_REGIONS.values()), "features": (
                              ("indicators", "Indicators", "Indicators (Falcon Intelligence): READ", True), ("indicator_graph", "Indicator graph", "Falcon Indicator Graph: READ", True),
                              ("reports", "Report references", "Reports (Falcon Intelligence): READ", True), ("sandbox", "Existing sandbox reports", "Sandbox (Falcon Intelligence): READ", True),
                              ("actors", "Actor profiles", "Actors (Falcon Intelligence): READ", False), ("malware_families", "Malware families", "Malware Families (Falcon Intelligence): READ", False),
                              ("vulnerabilities", "Vulnerabilities", "Vulnerabilities (Falcon Intelligence): READ", False), ("rules", "Detection rules", "Rules (Falcon Intelligence): READ", False))},
    "recorded_future_intel": {"label": "Recorded Future", "fields": ("token",), "optional": (), "hosts": {"api.recordedfuture.com"}, "features": (
        ("enrichment", "Indicator risk and evidence", "Connect API", True), ("entity_match", "Entity match", "Entity Match API", True), ("links", "Links", "Links API", True),
        ("risk_history", "Risk history", "Risk API", True), ("analyst_notes", "Analyst note references", "Analyst Note API", True),
        ("bulk_enrichment", "Bulk enrichment", "SOAR API", False), ("detection_rules", "Detection rules", "Detection Rule API", False), ("sandbox", "Recorded Future Sandbox", "Separate sandbox token", False))},
}
# The only requests an adapter can make. None of them uploads, submits, changes or deletes something at the provider.
READ_ONLY: Dict[str, tuple] = {
    "gti": (("GET", r"/api/v3/(files|ip_addresses|domains|urls)/[^/]+/(related_threat_actors|related_malware_families|related_campaigns|related_reports|collections)"),
            ("GET", r"/api/v3/files/[0-9a-fA-F]{32,64}/behaviour_mitre_trees"), ("GET", r"/api/v3/collections/[^/]+"), ("GET", r"/api/v3/users/[^/]+/overall_quotas"), ("GET", r"/api/v3/threat_lists")),
    "crowdstrike_intel": (("POST", r"/oauth2/(token|revoke)"), ("POST", r"/intelligence/combined/lookup-indicators/v1"), ("GET", r"/intel/combined/indicators/v1"),
                          ("GET", r"/intel/(queries|entities)/reports/v1"), ("GET", r"/falconx/(queries/reports|entities/report-summaries|entities/reports)/v1")),
    "recorded_future_intel": (("GET", r"/v2/(ip|domain|hash|url)/[^/]+"), ("POST", r"/(entity-match/match|links/search|risk/history|soar/v3/enrichment)"), ("POST", r"/analyst-note/lookup/[^/]+")),
}

# What MANTIS knows about one feature of an account. The name of a plan is never guessed.
CAPABILITY_STATES = ("unconfigured", "auth_succeeded", "capability_confirmed", "capability_unavailable", "permission_denied",
                     "subscription_unknown", "capability_unverified")
CACHE_SECONDS = 600
CACHE_ENTRIES = 256

# (method, url, headers=, params=, json=, data=, timeout=) -> an answer like the one of `requests`. It must not follow redirects.
TRANSPORT: Optional[Callable[..., Any]] = None


def live() -> bool:
    """Whether requests to these providers are possible in this version of MANTIS."""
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
    spec = PROVIDERS[_known(provider)]
    if not spec["fields"]:
        raise ValueError(f"{spec['label']} uses the VirusTotal key and has no key of its own.")
    allowed = (*spec["fields"], *spec["optional"])
    unknown = sorted(set(values) - set(allowed))
    given = {name: str(values.get(name) or "").strip() for name in allowed}
    if unknown:
        raise ValueError(f"Unknown fields: {', '.join(unknown)}")
    if any(len(value) > 4096 or not value.isprintable() for value in given.values()):
        raise ValueError("A field is too long or holds control characters.")
    try:
        saved = credentials(user_id, provider)
    except NotConfigured:
        saved = {}
    if given.get("client_id") and given["client_id"] != saved.get("client_id") and not given["client_secret"]:
        raise ValueError("A new client ID needs its client secret.")
    clean = {name: given[name] or saved.get(name, "") for name in allowed}
    missing = [name for name in spec["fields"] if not clean[name]]
    if missing:
        raise ValueError(f"Missing fields: {', '.join(missing)}")
    if "region" in clean and clean["region"] not in CROWDSTRIKE_REGIONS:
        raise ValueError("Unknown region.")
    # The owner is inside the encrypted part, so an entry that was copied to another account or provider is not accepted.
    auth_service.save_user_api_key(user_id, provider, json.dumps({"v": 1, "for": [str(user_id), provider], **{k: v for k, v in clean.items() if v}}))


def credentials(user_id: str, provider: str, given_key: str = "") -> Dict[str, str]:
    """`given_key`: the VirusTotal key of this browser, only for a provider without a key of its own."""
    spec = PROVIDERS[_known(provider)]
    missing = NotConfigured(f"{spec['label']} is not configured for this account.")
    if not spec["fields"]:
        key = given_key.strip() or next(filter(None, (auth_service.get_user_api_key(user_id, name) for name in spec["uses_key_of"])), "")
        if not key:
            raise missing
        return {"api_key": key}
    try:
        stored = json.loads(auth_service.get_user_api_key(user_id, provider) or "")
    except ValueError:
        stored = None
    if not isinstance(stored, dict) or stored.get("v") != 1 or stored.get("for") != [str(user_id), provider] or not all(stored.get(name) for name in spec["fields"]):
        raise missing
    return {name: value for name, value in stored.items() if name not in ("v", "for")}


def _digest(values: Dict[str, str]) -> str:
    return hmac.new(auth_service.SECRET_KEY, json.dumps(values, sort_keys=True).encode("utf-8"), hashlib.sha256).hexdigest()[:24]


# ---- State in memory: key versions, answers, features, pauses and access tokens ----
_LOCK = threading.RLock()
_EPOCHS: Dict[tuple, int] = {}
_ANSWERS: "OrderedDict[tuple, tuple]" = OrderedDict()
_CAPABILITIES: Dict[tuple, Dict[str, Any]] = {}  # owner -> {"key": digest, "rejected": bool, "accepted": bool, "at": time, "states": {...}}
_PAUSES: Dict[tuple, float] = {}
_CALLS: Dict[tuple, list] = {}  # owner -> [day, number]
TOKENS: Dict[tuple, tuple] = {}  # owner -> (digest of the key, access token, end)


def _purge_expired() -> None:
    now = time.monotonic()
    for key in [k for k, saved in _ANSWERS.items() if saved[0] <= now]:
        del _ANSWERS[key]


def _key_changed(user_id: str, provider: Optional[str]) -> None:
    """Called by auth_service after a key was saved or removed. Without a provider: the account was deleted."""
    with _LOCK:
        _purge_expired()
        for name, spec in PROVIDERS.items():
            if provider in (None, name, *spec.get("uses_key_of", ())):
                owner = (str(user_id), name)
                _EPOCHS[owner] = _EPOCHS.get(owner, 0) + 1
                for state in (_CAPABILITIES, _PAUSES, TOKENS):
                    state.pop(owner, None)
                for key in [k for k in _ANSWERS if k[:2] == owner]:
                    del _ANSWERS[key]


auth_service.on_key_change(_key_changed)


def record_capability(user_id: str, provider: str, capability: str, http_status: int, key: str = "") -> str:
    """What one answer says about one feature and about the key. Other features keep their state."""
    owner = (str(user_id), _known(provider))
    key = key or _digest(credentials(user_id, provider))
    state = "capability_confirmed" if 200 <= http_status < 300 else {402: "capability_unavailable", 403: "permission_denied"}.get(http_status, "")
    with _LOCK:
        known = _CAPABILITIES.get(owner)
        if not known or known["key"] != key:
            known = _CAPABILITIES[owner] = {"key": key, "accepted": False, "rejected": False, "at": "", "states": {}}
        if state or http_status in (401, 404):  # a limit or a timeout says nothing about the account
            known.update(accepted=http_status != 401, rejected=http_status == 401, at=datetime.now(timezone.utc).isoformat(timespec="seconds"))
        if state and capability:
            known["states"][capability] = state
        return known["states"].get(capability, "capability_unverified")


def _shown(built: bool, state: str) -> str:
    """The seven states in the five words of the page."""
    if not built:
        return "not_built"
    return {"unconfigured": "unconfigured", "capability_confirmed": "available", "capability_unavailable": "restricted", "permission_denied": "restricted"}.get(state, "unverified")


def status(user_id: str, vt_key: str = "") -> List[Dict[str, Any]]:
    """The state of each provider for one account, without a request and without secrets."""
    out = []
    with _LOCK:
        _purge_expired()
    for name, spec in PROVIDERS.items():
        try:
            values = credentials(user_id, name, vt_key)
        except NotConfigured:
            values = {}
        with _LOCK:
            known = copy.deepcopy(_CAPABILITIES.get((str(user_id), name))) or {}
            calls = _CALLS.get((str(user_id), name), ["", 0])
        if not values or known.get("key") != _digest(values):
            known = {}
        features = []
        for feature, label, needs, built in spec["features"]:
            state = known.get("states", {}).get(feature, "capability_unverified") if values else "unconfigured"
            features.append({"id": feature, "label": label, "needs": needs, "built": built, "state": state, "shown": _shown(built, state)})
        out.append({"provider": name, "label": spec["label"], "live": live(), "configured": bool(values), "settings": {k: values[k] for k in spec.get("public", ()) if k in values},
                    "saved_fields": sorted(values) if spec["fields"] else [], "key_rejected": bool(known.get("rejected")), "checked_at": known.get("at", ""),
                    "auth_state": "unconfigured" if not values else "auth_succeeded" if known.get("accepted") else "capability_unverified",
                    "subscription_state": "subscription_unknown" if values else "unconfigured", "features": features,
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
         "rate_limited": "The request limit of {} was reached. Try again later.", "timeout": "{} did not answer in time.", "unavailable": "The request to {} failed. Its records are unknown.",
         "not_configured": "{} is not configured for your account.",
         "not_enabled": "MANTIS does not send requests to {} yet. The connection must first be tested with a licensed account."}
_STATES = {401: "auth_error", 402: "capability_unavailable", 403: "permission_denied", 404: "no_records", 408: "timeout", 429: "rate_limited", 504: "timeout"}


def problem(provider: str, state: str, http_status: int = 0) -> Problem:
    return Problem(state, NOTES[state].format(PROVIDERS[provider]["label"]), http_status)


class Session(dict):
    """The credentials of one account during one operation, and the only way to send a request with them."""

    def __init__(self, owner: tuple, values: Dict[str, str]):
        super().__init__(values)
        self.owner, self.provider, self.key, self.seen = owner, owner[1], _digest(values), []

    def request(self, capability: str, method: str, url: str, *, headers: Optional[Dict[str, str]] = None, params: Any = None, body: Any = None, form: Any = None) -> Dict[str, Any]:
        parts, spec = urlsplit(url), PROVIDERS[self.provider]
        if parts.scheme != "https" or parts.netloc not in spec["hosts"] or not any(method == m and re.fullmatch(path, parts.path) for m, path in READ_ONLY[self.provider]):
            raise ValueError("This request is not in the list of read-only requests.")
        if TRANSPORT is None:
            raise NotEnabled(NOTES["not_enabled"].format(spec["label"]))
        with _LOCK:
            if _PAUSES.get(self.owner, 0) > time.monotonic():
                raise problem(self.provider, "rate_limited")
            calls = _CALLS.setdefault(self.owner, [_today(), 0])
            if calls[0] != _today():
                calls[:] = [_today(), 0]
            calls[1] += 1
        try:
            answer = TRANSPORT(method, url, headers=headers or {}, params=params, json=body, data=form, timeout=(10, 30))
            code = int(answer.status_code)
        except requests.Timeout:
            raise problem(self.provider, "timeout") from None
        except requests.RequestException:
            raise problem(self.provider, "unavailable") from None
        self.seen.append((capability, code))
        if code == 429:
            with _LOCK:
                _PAUSES[self.owner] = time.monotonic() + _wait_seconds(answer.headers)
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
        value = float(lower.get("x-ratelimit-retryafter") or lower.get("retry-after") or 60)
    except ValueError:
        value = 60.0
    return min(max(value - time.time() if value > 1e9 else value, 1.0), 3600.0)


def call(user: Dict[str, Any], provider: str, operation: str, indicator: str, fetch: Callable[[Session], Dict[str, Any]],
         cache_seconds: int = CACHE_SECONDS, given_key: str = "") -> Dict[str, Any]:
    """Runs `fetch(session)` for the account that asks. Answers stay in memory for a few minutes and are never written to disk."""
    user_id = str(user["id"])
    owner = (user_id, _known(provider))
    started = time.monotonic()
    outcome, session = "failed", None
    try:
        with _LOCK:
            epoch = _EPOCHS.get(owner, 0)
        session = Session(owner, credentials(user_id, provider, given_key))
        key = (*owner, session.key, operation, indicator)
        with _LOCK:
            _purge_expired()
            saved = _ANSWERS.get(key)
            if saved:
                outcome = "cached"
                return copy.deepcopy(saved[1])
        answer = tag(fetch(session), provider, user)
        with _LOCK:
            if _EPOCHS.get(owner, 0) != epoch:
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
        raise
    except Exception as exc:  # its text can hold a part of the answer or of a key
        logger.warning("%s: %s failed (%s)", provider, operation, type(exc).__name__)
        raise problem(provider, "unavailable") from None
    finally:
        seen = session.seen if session else []
        with _LOCK:
            if session and outcome != "discarded" and _EPOCHS.get(owner, 0) == epoch:
                for capability, code in seen:
                    record_capability(user_id, provider, capability, code, session.key)
        audit(user_id=user_id, provider=provider, operation=operation, indicator=indicator, status=outcome, latency_ms=round((time.monotonic() - started) * 1000),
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


# ---- Audit log ----
AUDIT_PATH = Path(__file__).resolve().parent / "data" / "state" / "enterprise_audit.jsonl"
AUDIT_BYTES = 5 * 1024 * 1024
_AUDIT_LOCK = threading.Lock()


def audit(*, user_id: str, provider: str, operation: str, indicator: str = "", status: str = "", latency_ms: int = 0,
          capabilities: Optional[List[str]] = None) -> None:
    """Who asked which provider, and when. The indicator is a keyed hash, because a plain hash of an IP address can be reversed."""
    digest = hmac.new(auth_service.SECRET_KEY, f"audit:{indicator}".encode("utf-8"), hashlib.sha256).hexdigest()[:32] if indicator else ""
    line = {"timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "user_id": user_id, "provider": provider,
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
