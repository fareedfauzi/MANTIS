"""API of Asset & Exposure Management. Every function of `aem` checks who may open the organization."""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from aem import applicability, catalog, db, findings, imports, inventory, relevance

Texts = List[str]
User = Dict[str, Any]


class OrganizationIn(BaseModel):
    name: str = Field(max_length=200)
    aliases: Texts = Field(default_factory=list, max_length=200)
    sector: str = Field("", max_length=120)
    country: str = Field("", max_length=120)
    regions: Texts = Field(default_factory=list, max_length=200)
    domains: Texts = Field(default_factory=list, max_length=200)
    networks: Texts = Field(default_factory=list, max_length=200)
    interests: Texts = Field(default_factory=list, max_length=200)
    notes: str = Field("", max_length=10000)
    is_lab: bool = False
    is_shared: bool = False
    expected: Optional[str] = None


class TechnologyIn(BaseModel):
    asset_id: Optional[int] = None
    vendor: str = Field("", max_length=200)
    product: str = Field("", max_length=200)
    version: str = Field("", max_length=80)
    cpe: str = Field("", max_length=300)
    ecosystem: str = Field("", max_length=40)


class AssetIn(BaseModel):
    type: str = Field("", max_length=40)
    value: str = Field(max_length=500)
    name: str = Field("", max_length=200)
    criticality: str = "medium"
    exposure: str = "unknown"
    platform: str = ""
    owner: str = Field("", max_length=200)
    vendor: str = Field("", max_length=200)
    product: str = Field("", max_length=200)
    version: str = Field("", max_length=80)
    cpe: str = Field("", max_length=300)
    ecosystem: str = Field("", max_length=40)


class AssetPatch(BaseModel):
    name: Optional[str] = Field(None, max_length=200)
    criticality: Optional[str] = None
    exposure: Optional[str] = None
    platform: Optional[str] = None
    owner: Optional[str] = Field(None, max_length=200)
    shared_network: Optional[bool] = None


class ApprovalIn(BaseModel):
    approval: Literal["approved", "excluded", "pending"]


class ConflictIn(BaseModel):
    technology_id: int


class OverrideIn(BaseModel):
    state: str = ""
    justification: str = ""
    note: str = Field("", max_length=2000)


class FindingIn(BaseModel):
    title: str = Field(max_length=300)
    category: str = "configuration_weakness"
    severity: str = "medium"
    cve: str = ""
    asset_id: Optional[int] = None
    recommended_action: str = Field("", max_length=2000)


class FindingPatch(BaseModel):
    status: Optional[str] = None
    dismissal_reason: Optional[str] = None
    reason: str = Field("", max_length=2000)
    severity: Optional[str] = None
    owner: Optional[str] = Field(None, max_length=200)
    due_date: Optional[str] = None
    accepted_until: Optional[str] = None
    notes: Optional[str] = Field(None, max_length=10000)
    recommended_action: Optional[str] = Field(None, max_length=2000)
    expected: Optional[str] = None


class RelevanceRun(BaseModel):
    days: int = Field(30, ge=1, le=365)


class RelevancePatch(BaseModel):
    status: str
    note: str = Field("", max_length=2000)


def _run(call: Callable, *args: Any, **kwargs: Any) -> Any:
    try:
        return call(*args, **kwargs)
    except db.NotFound as exc:
        raise HTTPException(404, str(exc)) from exc
    except db.NotAllowed as exc:
        raise HTTPException(403, str(exc)) from exc
    except db.Conflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(prefix="/api/aem", tags=["asset-exposure"])
    user_of, page = Depends(get_current_user), Query(50, ge=1, le=200)

    @router.get("/options")
    def options(user: User = user_of):
        return {"asset_types": inventory.TYPES, "origins": inventory.ORIGINS, "exposures": inventory.EXPOSURES, "platforms": inventory.PLATFORMS, "levels": db.LEVELS, "formats": imports.FORMATS, "severities": findings.SEVERITIES,
                "categories": findings.CATEGORIES, "states": findings.STATES, "vex": applicability.VEX, "justifications": applicability.JUSTIFICATIONS, "sectors": sorted(relevance.SECTORS), "sources": relevance.SOURCES}

    # ---- Organizations ----
    @router.get("/orgs")
    def list_orgs(user: User = user_of):
        return {"items": db.organizations(user)}

    @router.post("/orgs", status_code=201)
    def create_org(body: OrganizationIn, user: User = user_of):
        return _run(db.save_organization, body.model_dump(), user)

    @router.get("/orgs/{org_id}")
    def get_org(org_id: int, user: User = user_of):
        def read():
            with db.connect() as conn:
                return db.organization(conn, org_id, user)
        return _run(read)

    @router.put("/orgs/{org_id}")
    def update_org(org_id: int, body: OrganizationIn, user: User = user_of):
        return _run(db.save_organization, body.model_dump(), user, org_id)

    @router.delete("/orgs/{org_id}", status_code=204)
    def delete_org(org_id: int, user: User = user_of):
        _run(db.delete_organization, org_id, user)

    @router.get("/orgs/{org_id}/audit")
    def audit(org_id: int, limit: int = page, offset: int = Query(0, ge=0), user: User = user_of):
        return _run(db.audit_log, org_id, user, limit, offset)

    @router.get("/orgs/{org_id}/overview")
    def overview(org_id: int, user: User = user_of):
        return _run(relevance.overview, org_id, user)

    # ---- Inventory ----
    @router.get("/orgs/{org_id}/assets")
    def list_assets(org_id: int, q: str = Query("", max_length=200), type: str = "", origin: str = "", approval: str = "", exposure: str = "", criticality: str = "", conflicts: bool = False, limit: int = page, offset: int = Query(0, ge=0), user: User = user_of):
        return _run(inventory.assets, org_id, user, q, type, origin, approval, exposure, criticality, conflicts, limit, offset)

    @router.post("/orgs/{org_id}/assets", status_code=201)
    def add_asset(org_id: int, body: AssetIn, user: User = user_of):
        return _run(inventory.add_asset, org_id, body.model_dump(), user)

    @router.get("/orgs/{org_id}/assets/export.csv")
    def export_assets(org_id: int, user: User = user_of):
        return Response(_run(inventory.export_csv, org_id, user), media_type="text/csv; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="assets.csv"'})

    @router.get("/orgs/{org_id}/assets/{asset_id}")
    def get_asset(org_id: int, asset_id: int, user: User = user_of):
        return _run(inventory.asset, org_id, asset_id, user)

    @router.patch("/orgs/{org_id}/assets/{asset_id}")
    def change_asset(org_id: int, asset_id: int, body: AssetPatch, user: User = user_of):
        return _run(inventory.change_asset, org_id, asset_id, body.model_dump(exclude_unset=True), user)

    @router.delete("/orgs/{org_id}/assets/{asset_id}", status_code=204)
    def delete_asset(org_id: int, asset_id: int, user: User = user_of):
        _run(inventory.delete_asset, org_id, asset_id, user)

    @router.post("/orgs/{org_id}/assets/{asset_id}/approval")
    def approve_asset(org_id: int, asset_id: int, body: ApprovalIn, user: User = user_of):
        return _run(inventory.decide, org_id, asset_id, body.approval, user)

    @router.post("/orgs/{org_id}/assets/{asset_id}/resolve-conflict")
    def resolve(org_id: int, asset_id: int, body: ConflictIn, user: User = user_of):
        return _run(inventory.resolve_conflict, org_id, asset_id, body.technology_id, user)

    @router.get("/orgs/{org_id}/technologies")
    def list_technologies(org_id: int, user: User = user_of):
        return {"items": _run(inventory.technologies, org_id, user)}

    @router.post("/orgs/{org_id}/technologies", status_code=201)
    def add_technology(org_id: int, body: TechnologyIn, user: User = user_of):
        return {"id": _run(inventory.add_technology, org_id, body.model_dump(), user)}

    @router.delete("/orgs/{org_id}/technologies/{technology_id}", status_code=204)
    def delete_technology(org_id: int, technology_id: int, user: User = user_of):
        _run(inventory.delete_technology, org_id, technology_id, user)

    # ---- Imports and the assessment library ----
    @router.get("/orgs/{org_id}/imports")
    def list_imports(org_id: int, user: User = user_of):
        return {"items": _run(imports.history, org_id, user)}

    @router.post("/orgs/{org_id}/imports", status_code=201)
    def import_file(org_id: int, format: str = Form(...), target: str = Form("", max_length=500), file: UploadFile = File(...), user: User = user_of):
        return _run(imports.run, org_id, format, file.filename or "", file.file.read(imports.MAX_BYTES + 1), user, target)

    @router.get("/catalog")
    def search_catalog(q: str = Query("", max_length=200), source: str = "", org_id: int = 0, limit: int = page, offset: int = Query(0, ge=0), user: User = user_of):
        return _run(catalog.search, user, q, source, org_id, limit, offset)

    @router.post("/catalog", status_code=201)
    def load_catalog(source: str = Form(...), file: UploadFile = File(...), user: User = Depends(require_admin_user)):
        return {"entries": _run(catalog.load, source, file.file.read(catalog.MAX_BYTES + 1))}

    # ---- Applicability ----
    @router.post("/orgs/{org_id}/applicability/evaluate")
    def evaluate(org_id: int, user: User = user_of):
        return _run(applicability.evaluate, org_id, user)

    @router.get("/orgs/{org_id}/applicability")
    def list_applicability(org_id: int, q: str = Query("", max_length=200), state: str = "", kev: bool = False, limit: int = page, offset: int = Query(0, ge=0), user: User = user_of):
        return _run(applicability.rows, org_id, user, q, state, kev, limit, offset)

    @router.get("/orgs/{org_id}/applicability/vex.json")
    def export_vex(org_id: int, user: User = user_of):
        return JSONResponse(_run(applicability.vex, org_id, user), headers={"Content-Disposition": 'attachment; filename="vex.cdx.json"'})

    @router.patch("/orgs/{org_id}/applicability/{row_id}")
    def override(org_id: int, row_id: int, body: OverrideIn, user: User = user_of):
        return _run(applicability.override, org_id, row_id, body.state, body.justification, body.note, user)

    # ---- Findings ----
    @router.get("/orgs/{org_id}/findings")
    def list_findings(org_id: int, q: str = Query("", max_length=200), status: str = "", category: str = "", tier: str = "", asset_id: int = 0, assigned: bool = False, limit: int = page, offset: int = Query(0, ge=0), user: User = user_of):
        return _run(findings.findings, org_id, user, q, status, category, tier, asset_id, assigned, limit, offset)

    @router.post("/orgs/{org_id}/findings", status_code=201)
    def add_finding(org_id: int, body: FindingIn, user: User = user_of):
        return _run(findings.add, org_id, body.model_dump(), user)

    @router.get("/orgs/{org_id}/findings/{finding_id}")
    def get_finding(org_id: int, finding_id: int, user: User = user_of):
        return _run(findings.finding, org_id, finding_id, user)

    @router.patch("/orgs/{org_id}/findings/{finding_id}")
    def change_finding(org_id: int, finding_id: int, body: FindingPatch, user: User = user_of):
        return _run(findings.change, org_id, finding_id, body.model_dump(exclude_unset=True), user)

    # ---- Threat relevance ----
    @router.post("/orgs/{org_id}/relevance/run")
    def run_relevance(org_id: int, body: RelevanceRun, user: User = user_of):
        return _run(relevance.run, org_id, user, body.days)

    @router.get("/orgs/{org_id}/relevance")
    def list_relevance(org_id: int, view: str = "tier1", q: str = Query("", max_length=200), limit: int = page, offset: int = Query(0, ge=0), user: User = user_of):
        return _run(relevance.items, org_id, user, view, q, limit, offset)

    @router.get("/orgs/{org_id}/relevance/{item_id}")
    def get_relevance(org_id: int, item_id: int, user: User = user_of):
        return _run(relevance.assessment, org_id, item_id, user)

    @router.patch("/orgs/{org_id}/relevance/{item_id}")
    def decide_relevance(org_id: int, item_id: int, body: RelevancePatch, user: User = user_of):
        return _run(relevance.decide, org_id, item_id, body.status, body.note, user)

    @router.post("/orgs/{org_id}/relevance/{item_id}/create-finding", status_code=201)
    def finding_from_relevance(org_id: int, item_id: int, user: User = user_of):
        return _run(relevance.to_finding, org_id, item_id, user)

    return router
