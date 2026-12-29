"""Routes of the commercial providers. Every answer belongs to the account that asks, and none of them is written to disk."""
import re
from typing import Any, Callable, Dict, List

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

import deployment_config
import enterprise_crowdstrike as crowdstrike
import enterprise_gti as gti
import enterprise_providers as ep
import enterprise_recorded_future as recorded_future
import external_providers as external

INTELLIGENCE = {"gti": gti, "crowdstrike_intel": crowdstrike, "recorded_future_intel": recorded_future}
ADAPTERS = {**INTELLIGENCE, **external.ADAPTERS}


class Credentials(BaseModel):
    values: Dict[str, str] = Field(default_factory=dict, max_length=10)


class SharedCredentials(Credentials):
    license_confirmed: bool = False


class Lookup(BaseModel):
    type: str = Field("", max_length=20)
    indicator: str = Field("", max_length=4096)
    vt_key: str = Field("", max_length=4096)


class Pivot(Lookup):
    pivot: str = Field(..., max_length=40)
    id: str = Field("", max_length=2100)
    ids: List[str] = Field(default_factory=list, max_length=20)
    cursor: str = Field("", max_length=2000)


class Profile(BaseModel):
    kind: str = Field(..., max_length=20)
    name: str = Field(..., min_length=1, max_length=200)
    aliases: List[str] = Field(default_factory=list, max_length=60)
    vt_key: str = Field("", max_length=4096)


class Related(BaseModel):
    kind: str = Field(..., max_length=20)
    id: str = Field(..., min_length=1, max_length=300)
    relation: str = Field(..., max_length=40)
    name: str = Field("", max_length=200)
    cursor: str = Field("", max_length=2000)
    vt_key: str = Field("", max_length=4096)


class Reports(BaseModel):
    query: str = Field("", max_length=200)
    cursor: str = Field("", max_length=2000)
    vt_key: str = Field("", max_length=4096)


# The feature behind each kind of profile, for the rules of its records.
FEATURES = {"gti": {"actor": "gti_collections", "malware": "gti_collections", "vulnerability": "gti_vulnerabilities", "file": "gti_assessment"},
            "crowdstrike_intel": {"actor": "actors", "malware": "malware_families", "vulnerability": "vulnerabilities", "file": "indicators"},
            "recorded_future_intel": {"actor": "threat_actors", "malware": "malware", "vulnerability": "vulnerabilities", "file": "enrichment"}}


def _subject(kind: str, name: str) -> str:
    name = " ".join(name.split())
    if kind == "vulnerability":
        name = name.upper()
        if not re.fullmatch(r"CVE-\d{4}-\d{4,19}", name):
            raise HTTPException(status_code=400, detail="This is not a CVE ID.")
    elif kind == "file":
        return _indicator("hash", name)
    if not name or not name.isprintable():
        raise HTTPException(status_code=400, detail="This is not a valid name.")
    return name


def _provider(name: str, needs: str = "") -> str:
    """`needs`: the function that the adapter must have. Only providers for threat intelligence have profiles and reports."""
    if name not in ADAPTERS or needs and not hasattr(ADAPTERS[name], needs):
        raise HTTPException(status_code=404, detail="Unknown provider.")
    return name


def _indicator(kind: str, text: str) -> str:
    import intel_query
    import ioc_text
    normal, valid = {"ip": (intel_query.normalize_ip, intel_query.is_ip), "domain": (intel_query.normalize_domain, intel_query.is_domain),
                     "url": (intel_query.normalize_url, intel_query.is_url), "hash": (lambda v: v.strip().lower(), intel_query.is_hash)}.get(kind, (None, None))
    value = normal(ioc_text.refang_ioc(text)) if normal else ""
    if not value or not valid(value):
        raise HTTPException(status_code=400, detail="This is not a valid indicator of this type.")
    return value


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(prefix="/api/enterprise", tags=["Enterprise Threat Intelligence"])

    def state(user: dict, vt_key: str = "") -> Dict[str, Any]:
        rows = ep.status(user["id"], vt_key)
        others = [{**row, "state": ep.external_state(row), "regions": list(ep.PROVIDERS[row["provider"]].get("choices", {}).get("region", ()))} for row in rows if row["group"] != "intelligence"]
        rows = [row for row in rows if row["group"] == "intelligence"]
        for row in rows:
            adapter = ADAPTERS[row["provider"]]
            row["profiles"] = {kind: next(f["shown"] for f in row["features"] if f["id"] == FEATURES[row["provider"]][kind]) for kind in adapter.PROFILES}
            row["related"], row["reports"] = adapter.RELATED, next(f["shown"] for f in row["features"] if f["id"] == adapter.REPORTS)
        return {"live": ep.live(), "providers": rows, "external": others, "regions": list(ep.CROWDSTRIKE_REGIONS), "can_share": user.get("role") == "admin" and deployment_config.is_server_mode()}

    @router.get("/providers/status")
    def provider_status(x_vt_key: str = Header("", alias="x-vt-key"), user: dict = Depends(get_current_user)):
        """Which commercial providers MANTIS supports and what is known about this account. Sends no request and holds no secrets."""
        return state(user, x_vt_key)

    @router.put("/{provider}/credentials")
    def save(provider: str, body: Credentials, user: dict = Depends(get_current_user)):
        """Saves the credentials of this account, encrypted. An empty field keeps its value."""
        _provider(provider)
        try:
            if provider == "crowdstrike_intel":
                crowdstrike.revoke(user["id"])
            ep.save_credentials(user["id"], provider, body.values)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        return state(user)

    @router.delete("/{provider}/credentials")
    def remove(provider: str, user: dict = Depends(get_current_user)):
        """Removes the credentials, and with them the answers in memory and the access token."""
        import auth_service
        if _provider(provider) == "crowdstrike_intel":
            crowdstrike.revoke(user["id"])
        auth_service.delete_user_api_key(user["id"], provider)
        return state(user)

    @router.put("/{provider}/shared-credentials")
    def save_shared(provider: str, body: SharedCredentials, admin: dict = Depends(require_admin_user)):
        """Credentials for every account of a Team Server that has none of its own. Only an administrator can save them, and nobody can read them."""
        if not body.license_confirmed:
            raise HTTPException(status_code=400, detail="Confirm that your license covers the accounts of this server.")
        try:
            ep.save_shared(admin["id"], _provider(provider), body.values)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        ep.audit(user_id=str(admin["id"]), provider=provider, credentials="shared", operation="shared_saved", status="ok")
        return state(admin)

    @router.delete("/{provider}/shared-credentials")
    def remove_shared(provider: str, admin: dict = Depends(require_admin_user)):
        """Removes the shared credentials, and with them the answers in memory of every account that used them."""
        ep.remove_shared(_provider(provider))
        ep.audit(user_id=str(admin["id"]), provider=provider, credentials="shared", operation="shared_removed", status="ok")
        return state(admin)

    @router.get("/opened")
    def opened(user: dict = Depends(get_current_user)):
        """References of the records that this account opened in the last day. Sends no request."""
        return {"items": ep.opened(user)}

    def read(user: dict, provider: str, operation: str, subject: str, fetch: Callable, vt_key: str) -> Dict[str, Any]:
        return ep.answer(user, provider, operation, subject, fetch, given_key=vt_key if provider == "gti" else "")

    @router.post("/{provider}/profile")
    def profile(provider: str, body: Profile, user: dict = Depends(get_current_user)):
        """What the provider says about an actor, a malware family, a CVE or a file hash. Records with a similar name are marked and never merged."""
        adapter = ADAPTERS[_provider(provider, "PROFILES")]
        if body.kind not in adapter.PROFILES:
            raise HTTPException(status_code=400, detail="Unknown kind of record.")
        name, aliases = _subject(body.kind, body.name), sorted({a.strip()[:200] for a in body.aliases if a.strip()})
        answer = read(user, provider, f"profile:{body.kind}:{ep.digest_text(aliases)}", name, lambda session: adapter.lookup_profile(session, body.kind, name, aliases), body.vt_key)
        if not answer.get("lookup_status"):
            ep.note_opened(user, provider, FEATURES[provider][body.kind], body.kind, [r for r in answer["items"] if r["match"] != "similar"])
        return answer

    @router.post("/{provider}/related")
    def related(provider: str, body: Related, user: dict = Depends(get_current_user)):
        """Reports, names or indicators that the provider links with one of its own records."""
        adapter = ADAPTERS[_provider(provider, "RELATED")]
        if body.relation not in adapter.RELATED.get(body.kind, {}):
            raise HTTPException(status_code=400, detail="Unknown request.")
        answer = read(user, provider, f"related:{body.kind}:{body.relation}:{ep.digest_text([body.name, body.cursor])}", body.id, lambda session: adapter.related(session, body.kind, body.id, body.relation, body.name, body.cursor), body.vt_key)
        if not answer.get("lookup_status") and body.relation in ("reports", "notes"):
            ep.note_opened(user, provider, adapter.REPORTS, "report", answer["items"])
        return answer

    @router.post("/{provider}/reports")
    def reports(provider: str, body: Reports, user: dict = Depends(get_current_user)):
        """Titles, dates and links of reports, newest first. The text of a report stays at the provider."""
        adapter, query = ADAPTERS[_provider(provider, "REPORTS")], " ".join(body.query.split())
        if not query.isprintable():
            raise HTTPException(status_code=400, detail="The search holds control characters.")
        answer = read(user, provider, f"reports:{ep.digest_text([body.cursor])}", query, lambda session: adapter.reports(session, query, body.cursor), body.vt_key)
        if not answer.get("lookup_status"):
            ep.note_opened(user, provider, adapter.REPORTS, "report", answer["items"])
        return answer

    @router.post("/{provider}/probe")
    def probe(provider: str, body: Lookup, user: dict = Depends(get_current_user)):
        """Asks the provider what this account may use. Only when the user starts it."""
        given = body.vt_key if _provider(provider) == "gti" else ""
        result = ep.answer(user, provider, "probe", "", ADAPTERS[provider].probe, cache_seconds=0, given_key=given)
        return {**state(user, given), "result": result}

    @router.post("/{provider}/lookup")
    def lookup(provider: str, body: Lookup, user: dict = Depends(get_current_user)):
        """One indicator. Google Threat Intelligence has no own lookup, because its assessment is a part of the VirusTotal answer."""
        if provider == "gti":
            raise HTTPException(status_code=400, detail="Use the VirusTotal lookup.")
        _provider(provider, "lookup")
        value = _indicator(body.type, body.indicator)
        return {provider: ep.answer(user, provider, f"lookup:{body.type}", value, lambda session: ADAPTERS[provider].lookup(session, body.type, value))}

    @router.post("/{provider}/pivot")
    def pivot(provider: str, body: Pivot, user: dict = Depends(get_current_user)):
        """More records about one indicator, when the user opens them."""
        adapter = ADAPTERS[_provider(provider, "PIVOTS")]
        if body.pivot not in adapter.PIVOTS:
            raise HTTPException(status_code=400, detail="Unknown request.")
        value = _indicator(body.type, body.indicator)
        operation = ":".join((body.pivot, body.type, *sorted(body.ids), body.id, body.cursor))
        if provider == "crowdstrike_intel":
            fetch = lambda session: adapter.pivot(session, body.pivot, body.ids, value)
        elif provider in ("gti", "securitytrails"):
            fetch = lambda session: adapter.pivot(session, body.pivot, body.type, value, body.id, body.cursor)
        else:
            fetch = lambda session: adapter.pivot(session, body.pivot, body.type, value, body.id)
        return ep.answer(user, provider, operation, value, fetch, given_key=body.vt_key if provider == "gti" else "")

    return router
