"""On-demand Kaspersky TIP features shared by IOC Search, CTI Articles and Binary Lab."""

import base64
import io
import ipaddress
import json
import hashlib
import os
import re
import threading
import time
import uuid
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import quote

import requests

import persistent_snapshot


BASE = "https://tip.kaspersky.com/api"
MAX_REPORT_BYTES = 24 * 1024 * 1024
_infrastructure_cache = None
_infrastructure_cache_lock = threading.Lock()


# Meanings from the official specifications. A lookup documents no status for a used up quota, so 429 is read as in the other APIs.
_REFUSED = {
    400: "Kaspersky TIP did not accept the request (HTTP 400).",
    401: "Kaspersky TIP did not accept the API token (HTTP 401). It may be invalid or expired.",
    402: "The Kaspersky TIP license has expired (HTTP 402).",
    403: "The Kaspersky TIP subscription does not include this service (HTTP 403).",
    404: "Kaspersky TIP has no record (HTTP 404).",
    414: "Kaspersky TIP accepts web addresses of up to 2,000 characters (HTTP 414).",
    429: "The rate limit or quota of Kaspersky TIP is used up (HTTP 429).",
    451: "The Kaspersky Threat Intelligence Agreement has not been accepted for this organization (HTTP 451).",
}


class TipError(RuntimeError):
    def __init__(self, message: str, status: int = 502):
        super().__init__(message)
        self.status = status


def request(path, key, *, method="GET", timeout=35, params=None, body=None, payload=None, binary=False,
            client_cert=None, basic_auth=None):
    if not key.strip():
        raise TipError("Configure a Kaspersky TIP API token in API Keys settings.", 400)
    headers = {} if basic_auth else {"Authorization": f"Bearer {key.strip()}"}
    if body is not None:
        headers["Content-Type"] = "application/octet-stream"
    try:
        with requests.request(method, BASE + path, headers=headers, params=params, data=body,
                              json=payload, timeout=timeout, stream=True, allow_redirects=False,
                              cert=client_cert, auth=basic_auth) as response:
            if response.status_code != 200:
                status = response.status_code
                raise TipError(_REFUSED.get(status, f"Kaspersky TIP returned HTTP {status}."), status if status in _REFUSED else 502)
            data = bytearray()
            for chunk in response.iter_content(64 * 1024):
                data.extend(chunk)
                if len(data) > MAX_REPORT_BYTES:
                    raise TipError("Kaspersky response exceeds the download size limit.")
            return bytes(data) if binary else json.loads(data)
    except requests.Timeout as exc:
        raise TipError(f"Kaspersky TIP timed out after {timeout} seconds. Kaspersky can still count the request.", 504) from exc
    except requests.ConnectionError as exc:
        raise TipError("The connection to Kaspersky TIP failed.") from exc
    except (requests.RequestException, ValueError, OSError) as exc:
        raise TipError("Could not read the Kaspersky TIP response.") from exc


# ---- Threat Lookup ----
# All sections run in parallel at Kaspersky and one request uses one unit of the quota, so everything is asked for at once.
# Only the sections that take more than 60 seconds are left out and loaded on request.
LOOKUP_SECTIONS = {
    "hash": ("LicenseInfo", "Zone", "RelatedObjects", "FileGeneralInfo", "ExploitedVulnerabilities", "DetectionsInfo", "FilePaths", "FileNames",
             "FileDownloadedFromUrls", "FileAccessedUrls", "FileStartedObjects", "FileStartedBy", "FileDownloadedObjects", "FileDownloadedBy",
             "FileCertificates", "FileParentCertificates", "FileUnpackedFrom", "FileUnpackedObjects", "DataFeeds", "TTPs", "Industries", "Actors", "Software"),
    "ip": ("LicenseInfo", "Zone", "RelatedObjects", "IpGeneralInfo", "FilesDownloadedFromIp", "HostedUrls", "FeedMasks", "IpWhoIs", "IpDnsResolutions",
           "IpSpamInfo", "IpPhishingInfo", "DataFeeds", "Industries"),
    "domain": ("LicenseInfo", "Zone", "RelatedObjects", "DomainGeneralInfo", "FilesAccessed", "FilesDownloaded", "Subdomains", "UrlReferrals", "UrlReferredTo",
               "DomainWhoIsInfo", "DomainDnsResolutions", "FeedMasks", "hostSpamInfo", "hostPhishingInfo", "DataFeeds", "Industries"),
    "url": ("LicenseInfo", "Zone", "RelatedObjects", "UrlGeneralInfo", "FilesAccessed", "FilesDownloaded", "UrlReferrals", "UrlReferredTo", "UrlDomainWhoIs",
            "DomainDnsResolutions", "FeedMasks", "UrlSpamInfo", "UrlPhishingInfo", "DataFeeds", "Industries"),
}
SIMILAR_SECTIONS = {"hash": "SimilarFiles", "domain": "hostSimilarDomains"}
LOOKUP_COUNT = 100
LOOKUP_TIMEOUT = 90  # "Standard" sections take up to 60 seconds
SIMILAR_TIMEOUT = 180  # recommended by Kaspersky
IOC_SOURCES = ("osint_articles", "reporting")
KEYWORD_SOURCES = ("dark_web", "surface_web", "osint_articles", "osint_summary", "reporting", "vulnerabilities")

# Answers stay in memory only: the terms for storing commercial intelligence on the server are not settled.
_answers = {}
_answers_lock = threading.Lock()
_ANSWER_TTL = {"hit": 3600, "miss": 900}


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _account(key):
    """Identifies a token without storing it."""
    return hashlib.sha256(key.strip().encode()).hexdigest()[:16]


def _cached(name):
    with _answers_lock:
        entry = _answers.get(name)
    return {**entry[0], "cached": True} if entry and entry[1] > time.monotonic() else None


def _keep(name, value, kind):
    with _answers_lock:
        if len(_answers) >= 200:
            _answers.pop(next(iter(_answers)))
        _answers[name] = (value, time.monotonic() + _ANSWER_TTL[kind])
    return value


def _has_records(node):
    """Whether a lookup says more than the searched value. Kaspersky answers for unknown objects too, with zeros and empty lists."""
    echo = {"Ip", "Domain", "Url", "Host", "Md5", "Sha1", "Sha256", "DomainName"}
    if isinstance(node, dict):
        return any(_has_records(v) for k, v in node.items() if k not in echo and not (k == "Type" and v == "IpWhoIs"))
    if isinstance(node, list):
        return bool(node)
    return bool(node) and str(node).lower() not in {"grey", "gray", "noinfo"}


def _search(value, key, sources, count):
    """Full-text search. Every source has its own status, so a denied source is not an empty one."""
    data = request("/search", key, method="POST", timeout=60, payload={"query": value, "skip": 0, "count": count, "sources": {s: {} for s in sources}})
    return data if isinstance(data, dict) else {}


def _search_state(data):
    """(any records, first refused status)"""
    parts = [p for p in data.values() if isinstance(p, dict)]
    codes = [(p.get("status") or {}).get("code") for p in parts if isinstance(p.get("status"), dict)]
    return any(p.get("items") or p.get("data") for p in parts), next((c for c in codes if isinstance(c, int) and c >= 400), None)


_PAUSED = {}  # account -> (until, message). Lookup and search have quotas of their own, so both must be used up.


def lookup(kind, value, key):
    """Everything Kaspersky TIP reports about an indicator: one detail request and one search in reports and open sources."""
    if not (key or "").strip():
        return {"error": "No API Key provided"}
    name = ("lookup", _account(key), kind, value)
    cached = _cached(name)
    if cached:
        return cached
    until, message = _PAUSED.get(_account(key), (0, ""))
    if time.monotonic() < until:
        return {"error": message}

    def attempt(call, *args, **kwargs):
        try:
            return call(*args, **kwargs), None
        except TipError as exc:
            return None, exc

    path = f"{kind}/{quote(value, safe='')}"
    with ThreadPoolExecutor(max_workers=2) as pool:
        detail = pool.submit(attempt, request, f"/{path}", key, params={"count": LOOKUP_COUNT, "sections": ",".join(LOOKUP_SECTIONS[kind])}, timeout=LOOKUP_TIMEOUT)
        context = pool.submit(attempt, _search, value, key, IOC_SOURCES, 10)
        (found, failure), (search, search_failure) = detail.result(), context.result()
    if failure and failure.status == 429 and (search_failure or not search):
        _PAUSED[_account(key)] = (time.monotonic() + 60, str(failure))
    result = {"collected_at": _now(), "limit": LOOKUP_COUNT, "campaign_infrastructure": infrastructure_ready()}
    if isinstance(found, dict):
        _remember(key, "lookup", found.pop("LicenseInfo", None))
        result["lookup"] = found
    elif failure and failure.status == 403:
        # The general information is a service of its own with its own quota.
        zone, _ = attempt(request, f"/zonelookup/{path}", key)
        if isinstance(zone, dict):
            _remember(key, "lookup", zone.pop("LicenseInfo", None))
            result["zonelookup"] = zone
    if failure:
        result["lookup_error"] = str(failure)
    if search is not None:
        result["search_context"] = search
    else:
        result["search_error"] = str(search_failure)
    records = _has_records(result.get("lookup") or result.get("zonelookup")) or bool(search and _search_state(search)[0])
    if records:
        return _keep(name, result, "hit") if not (failure or search_failure) else result
    if failure and failure.status != 404 and "zonelookup" not in result:
        return {"error": str(failure)}
    result["lookup_status"] = "no_records"
    return _keep(name, result, "miss") if not search_failure else result


def keyword_search(value, key, count=20):
    if not (key or "").strip():
        return {"error": "No API Key provided"}
    try:
        data = _search(value, key, KEYWORD_SOURCES, count)
    except TipError as exc:
        return {"error": str(exc)}
    records, refused = _search_state(data)
    if records:
        return {**data, "collected_at": _now()}
    if refused:
        return {"error": _REFUSED.get(refused, f"Kaspersky TIP returned HTTP {refused}.")}
    return {**data, "lookup_status": "no_records"}


# ---- License, quota and token ----
_LICENSE_FIELDS = ("accessType", "expirationDate", "quotaType", "consumedQuota", "totalQuota")
_LOOKUP_FIELDS = ("AccessType", "DayRequests", "DayQuota", "ZoneDayRequests", "ZoneDayQuota", "TokenExpirationDate")
_ACCESS = "kaspersky_access"


def _only(source, fields):
    return {f: source[f] for f in fields if isinstance(source, dict) and isinstance(source.get(f), (str, int, float))}


def saved_access(key):
    """The last known account state. Sends no request and holds no token."""
    return (persistent_snapshot.load(_ACCESS, _account(key)) or {}).get("data") or {}


def _remember(key, part, value):
    """Every lookup reports the use of the daily quota, so it is known without another request."""
    value = _only(value, _LOOKUP_FIELDS) if part == "lookup" else value
    if value:
        try:
            persistent_snapshot.save(_ACCESS, _account(key), {**saved_access(key), part: {"at": _now(), "data": value}}, daily=False)
        except OSError:
            pass


def _services(payload):
    """One entry for each service. The specification lists the Threat Analysis services, others are read in the same way."""
    out = []
    for group in (payload or {}).values() if isinstance(payload, dict) else ():
        for name, service in group.items() if isinstance(group, dict) else ():
            if isinstance(service, dict):
                licenses = service.get("licenses") if isinstance(service.get("licenses"), list) else []
                out.append({"service": str(name)[:80], **_only(service.get("summary"), ("remainingRequests",)), "licenses": [_only(row, _LICENSE_FIELDS) for row in licenses[:20]]})
    return out


def check_access(key):
    """Reads token, agreement and licenses. It changes nothing at Kaspersky."""
    parts = {
        "token": ("/v2/token", lambda d: _only(d, ("status", "createdAt", "expiresAt"))),
        "agreement": ("/v2/legal/agreements/tia/status", lambda d: _only(d, ("status",))),
        "licenses": ("/v2/licenses", _services),
    }

    def read(path):
        try:
            return request(path, key, timeout=30), None
        except TipError as exc:
            if exc.status == 400 and not key.strip():
                raise
            return None, str(exc)

    with ThreadPoolExecutor(max_workers=3) as pool:
        answers = dict(zip(parts, pool.map(read, [path for path, _ in parts.values()])))
    errors = {}
    for part, (data, error) in answers.items():
        if error:
            errors[part] = error
        else:
            _remember(key, part, parts[part][1](data) or {"reported": "none"} if part != "licenses" else {"services": _services(data)})
    if len(errors) < len(parts):
        _remember(key, "checked", {"ok": True})
    return {**saved_access(key), "errors": errors}


def quick_lookup(kind, value, key):
    return {"zonelookup": request(f"/zonelookup/{kind}/{quote(value, safe='')}", key)}


def similar(kind, value, key):
    """Similar files or domains. This is another request and can take minutes."""
    name = ("similar", _account(key), kind, value)
    data = _cached(name)
    if data is None:
        data = request(f"/{kind}/{quote(value, safe='')}", key, params={"sections": SIMILAR_SECTIONS[kind], "count": LOOKUP_COUNT}, timeout=SIMILAR_TIMEOUT)
        rows = next((v for k, v in data.items() if k.lower() == SIMILAR_SECTIONS[kind].lower()), None) if isinstance(data, dict) else None
        data = _keep(name, {"rows": rows if isinstance(rows, list) else [], "limit": LOOKUP_COUNT, "collected_at": _now()}, "hit")
    return data


def _infrastructure_records(payload):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for field in ("data", "results", "items", "records", "infrastructure"):
            value = payload.get(field)
            if isinstance(value, list):
                return value
            if isinstance(value, dict):
                for nested in ("items", "results", "records"):
                    if isinstance(value.get(nested), list):
                        return value[nested]
        status = payload.get("status")
        if isinstance(status, dict):
            status = status.get("code") or status.get("message")
        detail = payload.get("error") or payload.get("message") or (status if status not in ("ok", "success", 200) else None)
        if detail:
            raise TipError(f"Kaspersky campaign infrastructure is unavailable ({str(detail)[:160]}).")
    raise TipError("Kaspersky returned an unrecognized campaign infrastructure format.")


def infrastructure_ready():
    """Whether a client certificate is named. It does not say that the subscription covers the data."""
    return bool(os.environ.get("MANTIS_KTIP_INFRA_CERT", "").strip())


def infrastructure(ip, key):
    global _infrastructure_cache
    if not key.strip():
        raise TipError("Configure a Kaspersky TIP API token in API Keys settings.", 400)
    identity = hashlib.sha256(key.strip().encode()).digest()
    with _infrastructure_cache_lock:
        cache = _infrastructure_cache
    if cache and cache[0] == identity and cache[1] > time.monotonic():
        records = cache[2]
    else:
        cert = os.environ.get("MANTIS_KTIP_INFRA_CERT", "").strip()
        client_key = os.environ.get("MANTIS_KTIP_INFRA_CLIENT_KEY", "").strip()
        if not cert:
            raise TipError("Campaign infrastructure is not set up. It needs its own Kaspersky subscription and a client certificate.", 400)
        username = os.environ.get("MANTIS_KTIP_INFRA_USERNAME", "").strip()
        password = os.environ.get("MANTIS_KTIP_INFRA_PASSWORD", "")
        payload = request("/apt_cnc/all", key, client_cert=(cert, client_key) if cert and client_key else cert or None,
                          basic_auth=(username, password) if cert and username and password else None)
        records = _infrastructure_records(payload)
        with _infrastructure_cache_lock:
            _infrastructure_cache = (identity, time.monotonic() + 300, records)
    target = ipaddress.ip_address(ip)
    matches = []
    for row in records:
        if not isinstance(row, dict):
            continue
        try:
            if ipaddress.ip_address(row.get("ip")) != target:
                continue
        except ValueError:
            continue
        matches.append({field: row[field] for field in (
            "ip", "first_seen", "last_seen", "asn", "asn_name", "country_code", "tags", "threats", "threat", "type"
        ) if field in row})
    return {"matches": matches}


def report_search(query, key, skip=0):
    result = request("/search", key, method="POST", timeout=60, payload={
        "query": query, "sources": {"reporting": {"skip": skip, "count": 25}},
    })
    reporting = result.get("reporting") if isinstance(result, dict) else None
    if isinstance(reporting, dict):
        code = (reporting.get("status") or {}).get("code")
        if code in {401, 402, 403, 429, 451}:
            raise TipError(f"Kaspersky Reporting denied access (HTTP {code}). Check subscription access and quota.", code)
    if not isinstance(reporting, dict) or not isinstance(reporting.get("items"), list):
        raise TipError("Kaspersky report results are unavailable. Check Reporting access.")
    return reporting


# ---- Report library (Reporting API) ----
# The list holds names, dates and tags. It is kept in memory only, for one token, and never written to disk.
# A report file is fetched only when the analyst asks for it, and MANTIS keeps no copy.
REPORT_LIMIT = 1000  # the most reports Kaspersky lists for one request
REPORT_TTL = 3600
REPORT_GROUPS = ("apt", "fin", "ics")
REPORT_FILES = {  # name -> (value of include_info, field of the answer, file ending, media type)
    "pdf": ("pdf", "report_pdf", ".pdf", "application/pdf"),
    "summary": ("execsum", "report_execsum", "-summary.pdf", "application/pdf"),
    "yara": ("yara", "report_yara", ".yar", "text/plain"),
    "iocs": ("iocs", "report_iocs", ".ioc", "application/xml"),
    "suricata": ("suricata", "report_suricata", ".rules", "text/plain"),
}
_REPORT_REFUSED = {
    402: "Kaspersky TIP has no valid license for these reports, or the download quota is used up (HTTP 402).",
    403: "The Kaspersky TIP subscription does not include Threat Intelligence Reporting (HTTP 403).",
}
_report_lists = {}  # (account, first day, last day) -> (answer, time it expires)
_report_locks = {}  # account -> lock


def _publications(path, key, params, timeout=60):
    try:
        answer = request(f"/publications/{path}", key, method="POST", timeout=timeout, params=params)
    except TipError as exc:
        raise TipError(_REPORT_REFUSED.get(exc.status, str(exc)), exc.status) from exc
    data = answer.get("return_data") if isinstance(answer, dict) else None
    if not isinstance(data, dict) or str(answer.get("status", "")).lower() != "ok":
        raise TipError("Kaspersky TIP did not return the reports. Try again later.")
    return data


def _report_row(item):
    """The documented fields of a report, without its files."""
    if not isinstance(item, dict) or not isinstance(item.get("id"), str) or not item["id"]:
        return None

    def words(field):
        values = item.get(field) if isinstance(item.get(field), list) else []
        return [str(v)[:200] for v in values if isinstance(v, (str, int)) and str(v).strip()][:200]

    def moment(field):
        value = item.get(field)
        try:
            return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if type(value) is int and value > 0 else ""
        except (OverflowError, OSError, ValueError):
            return ""

    return {
        "id": item["id"][:200], "title": str(item.get("name") or item["id"])[:500], "description": str(item.get("desc") or "")[:20000],
        "group": str(item.get("report_group") or "").lower()[:40], "type": str(item.get("report_type") or "").lower()[:40],
        "published": moment("published"), "updated": moment("updated"),
        "tags": words("tags"), "actors": words("tags_actors"), "regions": words("tags_geo"), "industries": words("tags_industry"),
        "software": words("tags_software"), "cves": words("cve"), "pdf_languages": words("pdfs"), "summary_languages": words("exec_sums"),
    }


def report_list(start, end, key, refresh=False):
    """Reports published from one day to another, newest first. A stored list that covers the days is used again."""
    if not key.strip():
        raise TipError("Configure a Kaspersky TIP API token in API Keys settings.", 400)
    account, first, last = _account(key), start.isoformat(), end.isoformat()
    with _report_locks.setdefault(account, threading.Lock()):  # two open pages must not ask for the same list twice
        now = time.monotonic()
        for name in [n for n, (_, until) in list(_report_lists.items()) if until <= now or (refresh and n[0] == account)]:
            _report_lists.pop(name, None)
        for (owner, stored_first, stored_last), (answer, _) in list(_report_lists.items()):
            exact = (stored_first, stored_last) == (first, last)
            if owner == account and (exact or (stored_first <= first and stored_last >= last and not answer["truncated"])):
                items = [r for r in answer["items"] if exact or first <= r["published"][:10] <= last]
                return {**answer, "items": items, "start": first, "end": last, "cached": True}
        begin = datetime(start.year, start.month, start.day, tzinfo=timezone.utc)
        finish = datetime(end.year, end.month, end.day, 23, 59, 59, tzinfo=timezone.utc)
        data = _publications("get_list", key, {
            "date_start": max(1, int(begin.timestamp())), "date_end": min(int(finish.timestamp()), int(time.time())), "count": REPORT_LIMIT,
        })
        if not isinstance(data.get("publications"), list):
            raise TipError("Kaspersky TIP did not return the reports. Try again later.")
        rows = {row["id"]: row for row in map(_report_row, data["publications"]) if row}
        answer = {
            "items": sorted(rows.values(), key=lambda r: (r["published"], r["id"]), reverse=True),
            "truncated": len(data["publications"]) >= REPORT_LIMIT, "loaded_at": _now(), "start": first, "end": last,
        }
        while len(_report_lists) >= 12:
            _report_lists.pop(next(iter(_report_lists)), None)
        _report_lists[(account, first, last)] = (answer, time.monotonic() + REPORT_TTL)
        return {**answer, "cached": False}


def report_details(report_id, key):
    """The details of one report without its files."""
    name = f"publication:{_account(key)}:{report_id}"
    if saved := _cached(name):
        return saved
    row = _report_row(_publications("get_one", key, {"publication_id": report_id}))
    if not row:
        raise TipError("Kaspersky TIP did not return this report. The subscription may not include it.", 404)
    return _keep(name, row, "hit")


def report_file(report_id, kind, language, key):
    """One file of a report, as (content, file ending, media type). Nothing is stored."""
    include, field, ending, media = REPORT_FILES[kind]
    params = {"publication_id": report_id, "include_info": include}
    if language:
        params["lang"] = language
    packed = _publications("get_one", key, params, timeout=120).get(field)
    if not packed or not isinstance(packed, str):
        raise TipError("Kaspersky TIP did not return this file. The report may not have it, or the subscription may not include it.", 404)
    try:
        unpack = zlib.decompressobj(zlib.MAX_WBITS | 16)
        content = unpack.decompress(base64.b64decode(packed, validate=True), 3 * MAX_REPORT_BYTES)
    except (ValueError, zlib.error) as exc:
        raise TipError("The file from Kaspersky TIP could not be read.") from exc
    if not unpack.eof:
        raise TipError("The file from Kaspersky TIP is damaged or exceeds the download size limit.")
    if media == "application/pdf" and not content.startswith(b"%PDF"):
        raise TipError("The file from Kaspersky TIP is not a PDF.")
    return content, ending, media


def _sandbox_report(task_id, key):
    sections = ",".join(("sample-and-execution-properties", "detection-names", "suspicious-activities",
                         "process-operations", "file-operations", "registry-operations", "traffic-report",
                         "mitre-matrix", "dropped-files-list", "downloaded-files-list"))
    data = request(f"/sandbox/tasks/file/{task_id}/report/data", key, params={"section": sections}, binary=True)
    reports = {}
    budget = MAX_REPORT_BYTES
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            for entry in archive.infolist():
                if entry.is_dir() or not entry.filename.lower().endswith(".json") or entry.file_size > budget:
                    continue
                with archive.open(entry) as file:
                    raw = file.read(budget + 1)
                if len(raw) > budget:
                    break
                budget -= len(raw)
                try:
                    reports[entry.filename] = json.loads(raw)
                except ValueError:
                    continue
    except (zipfile.BadZipFile, RuntimeError, OSError) as exc:
        raise TipError("Kaspersky returned an unreadable sandbox report archive.") from exc
    if not reports:
        raise TipError("Kaspersky returned no readable sandbox report sections.")
    return reports


def related_hashes(data):
    """Collect hashes only from the explicitly requested Similarity result."""
    found = {}

    def visit(node):
        if len(found) >= 50:
            return
        if isinstance(node, dict):
            for key, value in node.items():
                if key.lower() in {"md5", "sha1", "sha256"} and isinstance(value, str):
                    if re.fullmatch(r"[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", value):
                        found[value.lower()] = None
                elif isinstance(value, (dict, list)):
                    visit(value)
        elif isinstance(node, list):
            for value in node:
                visit(value)

    visit(data)
    return list(found)[:50]


def analyze_file(path, key, technology, update, *, timeout=900):
    if technology not in {"sandbox", "similarity"}:
        raise ValueError("Unsupported Kaspersky analysis technology")
    with path.open("rb") as sample:
        created = request("/threat-analysis/tasks/upload-exec-file", key, method="POST", timeout=180,
                          params={"original_file_name": path.name, "technologies": technology}, body=sample)
    try:
        task_id = str(uuid.UUID(created["id"]))
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise TipError("Kaspersky did not return a valid analysis task ID.") from exc
    update("running", "Submitted to Kaspersky TIP", {"task_id": task_id})
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = request(f"/sandbox/tasks/file/{task_id}", key)
        state = result.get("status")
        if state in {"failed", "discarded"}:
            raise TipError(f"Kaspersky analysis ended with status {state}.")
        if state in {"completed", "completed-with-error"}:
            break
        update("running", "Kaspersky TIP is still analyzing")
        time.sleep(10)
    else:
        raise TipError("Kaspersky analysis did not finish before the polling timeout.", 504)
    if technology == "sandbox":
        return {"task_id": task_id, "status": state, "sections": _sandbox_report(task_id, key)}
    base = f"/threat-analysis/tasks/{task_id}/reports/similarity"
    found = {"original_file": request(base + "/original-file/similar-files", key, params={"skip": 0, "count": 25})}
    if (result.get("similarity") or {}).get("unpacked_file_similarity_count"):
        found["unpacked_file"] = request(base + "/unpacked-file/similar-files", key, params={"skip": 0, "count": 25})
    return {"task_id": task_id, "status": state, **found}


def download_sample(task_id, kind, md5, key):
    task_id = str(uuid.UUID(task_id))
    if kind not in {"drop_file", "transferred_file"} or not re.fullmatch(r"[a-fA-F0-9]{32}", md5):
        raise TipError("Select a dropped or transferred sample and provide its MD5.", 400)
    data = request(f"/sandbox/tasks/{task_id}/{kind}/{md5}", key, binary=True)
    if not zipfile.is_zipfile(io.BytesIO(data)):
        raise TipError("Kaspersky did not return a sample archive.")
    return data
