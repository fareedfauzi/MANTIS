"""Details for one CVE, loaded when an analyst opens it.

NVD supplies weaknesses, affected products, tagged references and the change
history. VulnCheck KEV is used only with the user's own key and adds
exploitation reports that the CISA catalog does not have. Answers are saved for
a day, so opening the same CVE again makes no request. NVD is public, so
everybody shares its answers. An answer of VulnCheck belongs to the account and
key that asked and ends with them; answers that earlier versions saved without
an owner are not read.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import html
import logging
import os
import re
import shutil
import threading
from typing import Any, Dict, List

import requests

import auth_service
import persistent_snapshot

logger = logging.getLogger("mantis.cve_enrichment")
NVD = "https://services.nvd.nist.gov/rest/json/"
VULNCHECK = "https://api.vulncheck.com/v3/index/vulncheck-kev"
KEEP_SECONDS = 24 * 3600
PRIVATE = "vulncheck_kev"  # one folder for each account
PRIVATE_DAYS = 30
_CVE = re.compile(r"CVE-\d{4}-\d{4,19}")
_locks: Dict[str, threading.Lock] = {}
_guard = threading.Lock()
REMEDIATION = {"Patch", "Mitigation", "Vendor Advisory", "Release Notes"}


def _get(url: str, params: Dict[str, str], headers: Dict[str, str]) -> Any:
    response = requests.get(url, params=params, headers={"User-Agent": "MANTIS", **headers}, timeout=20, allow_redirects=False)
    response.raise_for_status()
    if response.status_code != 200:
        raise ValueError("unexpected response")
    return response.json()


def _problem(exc: Exception, provider: str) -> str:
    code = getattr(getattr(exc, "response", None), "status_code", 0)
    if code == 401 and provider == "VulnCheck":
        return "VulnCheck rejected the API key. Check it in Settings."
    if code in {402, 403} and provider == "VulnCheck":
        return "VulnCheck denied access. Your key or plan does not include this data."
    if code in {403, 429}:
        return f"The request limit of {provider} was reached. Try again in a minute."
    if isinstance(exc, requests.exceptions.Timeout):
        return f"{provider} did not answer in time."
    return f"{provider} could not be reached."


def _private_folder(owner: str) -> str:
    return os.path.join(PRIVATE, auth_service.credential_owner(owner, "vulncheck"))


def _key_changed(user_id: str, provider: str | None) -> None:
    """A replaced or removed key and a deleted account end the access to the saved answers."""
    if provider in {None, "vulncheck"}:
        shutil.rmtree(os.path.join(persistent_snapshot.DATA_DIR, _private_folder(user_id)), ignore_errors=True)


auth_service.on_key_change(_key_changed)


def _cached(name: str, cve: str, fetch, refresh: bool, owner: str = "", scope: str = "") -> Dict[str, Any]:
    """Saved answer, or a new one. When the provider fails, the last answer is returned with the reason, except when it denied access."""
    key = {"scope": scope, "cve": cve} if scope else {"provider": name, "cve": cve}
    folder = _private_folder(owner) if scope else "cve_enrichment"
    with _guard:
        lock = _locks.setdefault(f"{name}|{cve}|{scope}", threading.Lock())
    with lock:
        saved = persistent_snapshot.load(folder, key)
        if saved and not refresh and not (name == "NVD details" and _old_ranges(saved["data"])):
            when = datetime.fromisoformat(str(saved["fetched_at"]).replace("Z", "+00:00"))
            when = when if when.tzinfo else when.replace(tzinfo=timezone.utc)
            if (datetime.now(timezone.utc) - when).total_seconds() < KEEP_SECONDS:
                return {"data": saved["data"], "fetched_at": saved["fetched_at"], "error": ""}
        try:
            data = fetch()
        except (requests.exceptions.RequestException, ValueError, KeyError, TypeError, AttributeError) as exc:
            logger.warning("%s did not return details for %s: %s", name, cve, type(exc).__name__)
            if scope and getattr(getattr(exc, "response", None), "status_code", 0) in {401, 402, 403}:
                shutil.rmtree(os.path.join(persistent_snapshot.DATA_DIR, folder), ignore_errors=True)
                saved = None
            return {"data": saved["data"] if saved else None, "fetched_at": saved["fetched_at"] if saved else "", "error": _problem(exc, name.split(" ")[0])}
        if scope:
            persistent_snapshot.prune_latest(folder, PRIVATE_DAYS * 86400)
        return {"data": data, "fetched_at": persistent_snapshot.save(folder, key, data, daily=not scope)["fetched_at"], "error": ""}


def _version(text: str) -> str:
    return "" if text in {"*", "-", ""} else text


def affected_products(configurations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Vulnerable products with their version ranges, grouped by product."""
    products: Dict[tuple, List[str]] = {}
    for config in configurations or []:
        for node in config.get("nodes") or []:
            for match in node.get("cpeMatch") or []:
                parts = re.split(r"(?<!\\):", match.get("criteria") or "")
                if not match.get("vulnerable") or len(parts) < 7:
                    continue
                clean = lambda v: re.sub(r"\\(.)", r"\1", v).replace("_", " ")
                low = match.get("versionStartIncluding") and f"from {match['versionStartIncluding']}" or match.get("versionStartExcluding") and f"after {match['versionStartExcluding']}"
                high = match.get("versionEndExcluding") and f"before {match['versionEndExcluding']}" or match.get("versionEndIncluding") and f"up to {match['versionEndIncluding']}"
                exact = " ".join(filter(None, (_version(clean(parts[5])), _version(clean(parts[6])))))
                text = " ".join(filter(None, (low, high))) or exact or ("no version stated" if parts[5] == "-" else "all versions")
                versions = products.setdefault((clean(parts[3]), clean(parts[4])), [])
                if text not in versions:
                    versions.append(text)
    return [{"vendor": vendor, "product": product, "versions": versions[:60], "total": len(versions)} for (vendor, product), versions in products.items()]


RANGES_FORMAT = 2  # version 1 lost what one AND node requires and what a configuration excludes


def _old_ranges(data: Any) -> bool:
    return bool((data or {}).get("found")) and data.get("ranges_format") != RANGES_FORMAT


def version_ranges(configurations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The same products with limits that can be compared. `needs` names what must be present as well, such as an operating system.
    `unclear` marks a configuration that NVD states as an exclusion, which a version alone cannot decide."""
    out: List[Dict[str, Any]] = []
    for config in configurations or []:
        nodes = config.get("nodes") or []
        sides = [node.get("cpeMatch") or [] for node in nodes]
        name = lambda m: ":".join(p[2:5]) if len(p := re.split(r"(?<!\\):", m.get("criteria") or "")) > 4 else ""
        joined = lambda entry: str(entry.get("operator") or "").upper() == "AND"
        for at, side in enumerate(sides):
            others = [m for other, found in enumerate(sides) if other != at for m in found] if joined(config) else []
            unclear = bool(config.get("negate") or nodes[at].get("negate") or (joined(config) and any(n.get("negate") for n in nodes)))
            for match in side:
                needs = [n for m in [*others, *(side if joined(nodes[at]) else [])] if (n := name(m)) and n != name(match)]
                parts = re.split(r"(?<!\\):", match.get("criteria") or "")
                if not match.get("vulnerable") or len(parts) < 13:
                    continue
                limits = {"from": match.get("versionStartIncluding"), "after": match.get("versionStartExcluding"), "before": match.get("versionEndExcluding"), "up_to": match.get("versionEndIncluding")}
                exact = "" if any(limits.values()) or parts[5] in ("*", "-") else re.sub(r"\\(.)", r"\1", parts[5]) + ("" if parts[6] in ("*", "-") else re.sub(r"\\(.)", r"\1", parts[6]))
                out.append({"part": parts[2], "vendor": parts[3], "product": parts[4], **{k: v for k, v in limits.items() if v}, **({"exact": exact} if exact else {}), **({"no_version": True} if parts[5] == "-" else {}),
                            **({"platform": parts[10]} if parts[10] not in ("*", "-") else {}), **({"needs": sorted(set(needs))[:20]} if needs else {}), **({"unclear": True} if unclear else {})})
    return out[:2000]


def saved_ranges(cve: str) -> List[Dict[str, Any]] | None:
    """Version ranges from an earlier NVD answer on this computer. Sends no request; None when NVD was not asked yet."""
    data = (persistent_snapshot.load("cve_enrichment", {"provider": "NVD details", "cve": cve}) or {}).get("data") or {}
    return None if _old_ranges(data) else data.get("ranges")


def _nvd(cve: str, headers: Dict[str, str]) -> Dict[str, Any]:
    found = _get(NVD + "cves/2.0", {"cveId": cve}, headers).get("vulnerabilities") or []
    if not found:
        return {"found": False}
    item = found[0]["cve"]
    weaknesses: Dict[str, List[str]] = {}
    for weakness in item.get("weaknesses") or []:
        for text in weakness.get("description") or []:
            if re.fullmatch(r"CWE-\d+", text.get("value") or ""):
                source = "NVD" if weakness.get("source") == "nvd@nist.gov" else "CVE publisher"
                known = weaknesses.setdefault(text["value"], [])
                if source not in known:
                    known.append(source)
    vectors = []
    for kind, metrics in (item.get("metrics") or {}).items():
        for metric in metrics if kind.startswith("cvssMetric") else []:
            data = metric.get("cvssData") or {}
            if data.get("vectorString"):
                vectors.append({"version": data.get("version"), "score": data.get("baseScore"), "vector": data["vectorString"], "source": "NVD" if metric.get("source") == "nvd@nist.gov" else "CVE publisher"})
    references: Dict[str, List[str]] = {}
    for ref in item.get("references") or []:
        tags = [t for t in ref.get("tags") or [] if t in REMEDIATION]
        if tags and str(ref.get("url")).startswith(("https://", "http://")):
            references[ref["url"]] = sorted(set(references.get(ref["url"], []) + tags))
    return {"found": True, "status": item.get("vulnStatus") or "", "published": item.get("published") or "", "modified": item.get("lastModified") or "", "weaknesses": [{"id": k, "sources": v} for k, v in weaknesses.items()],
            "vectors": vectors, "products": affected_products(item.get("configurations")), "ranges": version_ranges(item.get("configurations")), "ranges_format": RANGES_FORMAT, "remediation": [{"url": url, "tags": tags} for url, tags in references.items()]}


def _change_text(value: Any) -> str:
    """NVD puts HTML links and, for SSVC, a Python dictionary into the change text."""
    text = html.unescape(re.sub(r"</?[a-zA-Z][^>]*>", "", str(value or "")))
    if text.startswith("{") and "'options'" in text:
        names = {"exploitation": "exploitation", "automatable": "automatable", "technicalImpact": "technical impact"}
        found = [f"{names[k]} {v}" for k, v in re.findall(r"'(exploitation|automatable|technicalImpact)': '([^']+)'", text)]
        text = ", ".join(found) or text
    return re.sub(r"\s+", " ", text).strip()[:600]


def _history(cve: str, headers: Dict[str, str]) -> Dict[str, Any]:
    body = _get(NVD + "cvehistory/2.0", {"cveId": cve}, headers)
    events = []
    for change in (entry.get("change") or {} for entry in body.get("cveChanges") or []):
        details = [{"action": d.get("action") or "", "type": d.get("type") or "", "old": _change_text(d.get("oldValue")), "new": _change_text(d.get("newValue"))} for d in change.get("details") or []]
        events.append({"event": change.get("eventName") or "", "date": change.get("created") or "", "details": details[:20], "more": max(0, len(details) - 20)})
    events.sort(key=lambda e: e["date"], reverse=True)
    return {"events": events[:60], "total": int(body.get("totalResults") or len(events))}


def _vulncheck(cve: str, key: str) -> Dict[str, Any]:
    rows = _get(VULNCHECK, {"cve": cve}, {"Authorization": f"Bearer {key}", "Accept": "application/json"}).get("data") or []
    # Several entries can exist for one CVE; every report is kept once.
    reports = {r["url"]: r.get("date_added") or "" for row in rows for r in row.get("vulncheck_reported_exploitation") or [] if str(r.get("url")).startswith(("https://", "http://"))}
    dates = sorted(filter(None, (row.get("date_added") for row in rows)))
    return {"listed": bool(rows), "date_added": dates[0] if dates else "", "cisa_date_added": next((row["cisa_date_added"] for row in rows if row.get("cisa_date_added")), ""),
            "ransomware": any(row.get("knownRansomwareCampaignUse") == "Known" for row in rows), "canaries": any(row.get("reported_exploited_by_vulncheck_canaries") for row in rows),
            "reports": [{"url": url, "date": date} for url, date in sorted(reports.items(), key=lambda r: r[1], reverse=True)][:40], "report_count": len(reports), "exploits": sum(len(row.get("vulncheck_xdb") or []) for row in rows)}


def enrich(cve: str, nvd_key: str = "", vulncheck_key: str = "", refresh: bool = False, owner: str = auth_service.WORKSTATION_USER_ID) -> Dict[str, Any]:
    cve = (cve or "").strip().upper()
    if not _CVE.fullmatch(cve):
        raise ValueError("Enter a CVE number such as CVE-2024-3400.")
    headers = {"apiKey": nvd_key.strip()} if nvd_key.strip() else {}
    jobs = {"nvd": ("NVD details", lambda: _nvd(cve, headers)), "history": ("NVD history", lambda: _history(cve, headers))}
    private = {}
    if vulncheck_key.strip():
        jobs["vulncheck"] = ("VulnCheck KEV", lambda: _vulncheck(cve, vulncheck_key.strip()))
        private["vulncheck"] = {"owner": owner, "scope": auth_service.credential_scope(owner, "vulncheck", vulncheck_key.strip())}
    with ThreadPoolExecutor(max_workers=3) as pool:
        waiting = {name: pool.submit(_cached, label, cve, fetch, refresh, **private.get(name, {})) for name, (label, fetch) in jobs.items()}
        return {"cve": cve, "vulncheck": None, **{name: job.result() for name, job in waiting.items()}}
