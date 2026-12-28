"""Routes of the commercial providers. Every answer belongs to the account that asks, and none of them is written to disk."""
from typing import Any, Callable, Dict, List

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel, Field

import enterprise_crowdstrike as crowdstrike
import enterprise_gti as gti
import enterprise_providers as ep
import enterprise_recorded_future as recorded_future

ADAPTERS = {"gti": gti, "crowdstrike_intel": crowdstrike, "recorded_future_intel": recorded_future}


class Credentials(BaseModel):
    values: Dict[str, str] = Field(default_factory=dict, max_length=10)


class Lookup(BaseModel):
    type: str = Field("", max_length=20)
    indicator: str = Field("", max_length=4096)
    vt_key: str = Field("", max_length=4096)


class Pivot(Lookup):
    pivot: str = Field(..., max_length=40)
    id: str = Field("", max_length=2100)
    ids: List[str] = Field(default_factory=list, max_length=20)
    cursor: str = Field("", max_length=2000)


def _provider(name: str) -> str:
    if name not in ADAPTERS:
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
        return {"live": ep.live(), "providers": ep.status(user["id"], vt_key), "regions": list(ep.CROWDSTRIKE_REGIONS)}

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
        if not ep.PROVIDERS[_provider(provider)]["fields"]:
            raise HTTPException(status_code=400, detail="This provider uses the VirusTotal key.")
        if provider == "crowdstrike_intel":
            crowdstrike.revoke(user["id"])
        auth_service.delete_user_api_key(user["id"], provider)
        return state(user)

    @router.post("/{provider}/probe")
    def probe(provider: str, body: Lookup, user: dict = Depends(get_current_user)):
        """Asks the provider what this account may use. Only when the user starts it."""
        given = body.vt_key if _provider(provider) == "gti" else ""
        result = ep.answer(user, provider, "probe", "", ADAPTERS[provider].probe, cache_seconds=0, given_key=given)
        return {**state(user, given), "result": result}

    @router.post("/{provider}/lookup")
    def lookup(provider: str, body: Lookup, user: dict = Depends(get_current_user)):
        """One indicator. Google Threat Intelligence has no own lookup, because its assessment is a part of the VirusTotal answer."""
        if _provider(provider) == "gti":
            raise HTTPException(status_code=400, detail="Use the VirusTotal lookup.")
        value = _indicator(body.type, body.indicator)
        return {provider: ep.answer(user, provider, f"lookup:{body.type}", value, lambda session: ADAPTERS[provider].lookup(session, body.type, value))}

    @router.post("/{provider}/pivot")
    def pivot(provider: str, body: Pivot, user: dict = Depends(get_current_user)):
        """More records about one indicator, when the user opens them."""
        adapter = ADAPTERS[_provider(provider)]
        if body.pivot not in adapter.PIVOTS:
            raise HTTPException(status_code=400, detail="Unknown request.")
        value = _indicator(body.type, body.indicator)
        operation = ":".join((body.pivot, body.type, *sorted(body.ids), body.id, body.cursor))
        if provider == "crowdstrike_intel":
            fetch = lambda session: adapter.pivot(session, body.pivot, body.ids, value)
        elif provider == "gti":
            fetch = lambda session: adapter.pivot(session, body.pivot, body.type, value, body.id, body.cursor)
        else:
            fetch = lambda session: adapter.pivot(session, body.pivot, body.type, value, body.id)
        return ep.answer(user, provider, operation, value, fetch, given_key=body.vt_key if provider == "gti" else "")

    return router
