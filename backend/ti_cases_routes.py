"""Authenticated API for the shared TI case manager."""
import csv
import io
import json
import re
from typing import Annotated, Any, Callable, Dict
from urllib.parse import quote, urlsplit

import pyzipper
import requests
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel, Field

import auth_service
import malware_db
import ti_cases as store
import ti_report
import visualizations_store


MAX_IMPORT = 5000


class CaseIn(BaseModel):
    name: str
    description: str = ""
    status: str = "Open"
    visibility: str = "shared"
    notes: str = ""
    tags: list[str] = Field(default_factory=list)
    ttps: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    ioc: Dict[str, Any] | None = None  # first indicator, saved together with the case


class CasePatch(BaseModel):
    name: str | None = None
    description: str | None = None
    status: str | None = None
    visibility: str | None = None
    notes: str | None = None
    tags: list[str] | None = None
    ttps: list[str] | None = None
    references: list[str] | None = None
    expected: Dict[str, Any] | None = None  # field values that the editor had loaded


class IOCIn(BaseModel):
    value: str
    type: str = "auto"
    description: str = ""
    assessment: str = "Unknown"
    confidence: str = "Low"
    first_seen: str | None = None
    last_seen: str | None = None
    tags: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    allow_other_type: bool = False  # the analyst confirmed that the same text of another type is a different indicator


class IOCUpdate(IOCIn):
    expected: Dict[str, Any] | None = None


class LinkIn(IOCIn):
    ioc_id: int | None = None
    value: str | None = None
    note: str = ""


class InspectIn(BaseModel):
    value: str = Field(max_length=4096)
    type: str = "auto"


class EvidenceIn(BaseModel):
    kind: str = "reference"
    title: str = ""
    source: str = ""
    record_id: str = ""
    url: str = ""
    published_at: str = ""
    collected_at: str = ""
    verified: bool = False
    note: str = ""
    ttps: list[str] = Field(default_factory=list)
    snapshot: Dict[str, Any] = Field(default_factory=dict)


class EvidencePatch(BaseModel):
    title: str | None = None
    note: str | None = None
    verified: bool | None = None
    ttps: list[str] | None = None
    expected: Dict[str, Any] | None = None


class AnalysisRef(BaseModel):
    job_id: str = Field(max_length=100)
    sample_index: int = Field(0, ge=0)
    evidence_indexes: list[int] = Field(default_factory=list, max_length=50)


class AddIn(BaseModel):
    case_id: int | None = None
    name: str = ""
    description: str = ""
    note: str = ""
    iocs: list[LinkIn] = Field(default_factory=list, max_length=500)
    evidence: list[EvidenceIn] = Field(default_factory=list, max_length=50)
    samples: list[str] = Field(default_factory=list, max_length=50)
    analysis: AnalysisRef | None = None
    visualization_id: int | None = None


class ReportIn(BaseModel):
    sections: list[str] | None = None
    defang: bool = True
    include_empty: bool = False
    visualizations: list[int] | None = None


class RelationIn(BaseModel):
    related_id: int
    reason: str = ""


class CaseIOCNoteIn(BaseModel):
    note: str | None = None
    case_assessment: str | None = None
    case_confidence: str | None = None
    expected: str | None = None


class BulkIOCIn(BaseModel):
    ioc_ids: list[int] = Field(default_factory=list, max_length=500)
    action: str
    tags: list[str] = Field(default_factory=list, max_length=50)
    assessment: str = ""
    confidence: str = ""
    target_case_id: int | None = None
    expected: dict[int, dict[str, Any]] = Field(default_factory=dict, max_length=500)


class CaseEntityIn(BaseModel):
    entity_kind: str
    entity_id: str
    entity_name: str
    confidence: str = ""
    note: str = ""


class IOCEnrichmentIn(BaseModel):
    save: bool = False
    add_tags: bool = False
    add_references: bool = False


class MWDBConfig(BaseModel):
    url: str
    api_key: str = ""
    clear_api_key: bool = False


def validate_mwdb_url(url: str) -> str:
    try:
        parsed = urlsplit(url)
        local_http = parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1", "::1")
        if (not (parsed.scheme == "https" or local_http) or not parsed.hostname or
                parsed.username or parsed.password or parsed.path not in ("", "/") or
                parsed.query or parsed.fragment or parsed.port == 0):
            raise ValueError()
    except ValueError as exc:
        raise HTTPException(400, "Use an HTTPS MWDB origin (HTTP is allowed only for localhost)") from exc
    return url.rstrip("/")


def commercial_evidence(row: Dict[str, Any], user: Dict) -> Dict[str, Any] | None:
    """A record of a commercial provider that this account opened. The case gets what MANTIS holds of it, not what the browser sent."""
    import enterprise_providers as enterprise
    if row.get("source") not in enterprise.PROVIDERS or ":" not in row["record_id"]:
        return None
    if row["note"] or row["ttps"]:
        raise HTTPException(422, "The license of this provider does not allow copying its records into a case.")
    kind, identifier = row["record_id"].split(":", 1)
    try:
        kept = enterprise.case_record(user, row["source"], kind, identifier, row["snapshot"].get("keep_assessment") is True)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if not kept:
        raise HTTPException(409, "MANTIS no longer holds this record. Open it again at the provider's section, then add it to the case.")
    return {"kind": "intelligence", "verified": False, "note": "", "ttps": [], "snapshot": {}, **kept}


def shared_evidence(row: Dict[str, Any]) -> Dict[str, Any]:
    """A case on a Team Server is read by all analysts. Details of a provider whose terms do not clearly allow passing them on stay out.
    Title, link, dates and the note of the analyst are saved, so that a colleague can repeat the lookup with an own key."""
    from ai_provider_normalizers import feed_may_export, may_export
    from deployment_config import is_server_mode
    source, record = str(row.get("source") or ""), str(row.get("record_id") or "")
    if source == "IOC Search" and isinstance(row.get("snapshot"), dict):
        snapshot = row["snapshot"]
        outcomes = snapshot.get("lookup_outcomes")
        if isinstance(outcomes, list):
            row = {**row, "snapshot": {**snapshot, "lookup_outcomes": [
                {"source": item["source"], "outcome": item["outcome"]}
                for item in outcomes[:100] if isinstance(item, dict)
                and isinstance(item.get("source"), str) and may_export(item["source"])
                and item.get("outcome") in ("results", "empty")
            ]}}
    # Articles, rules, vulnerabilities and ransomware claims come from modules that all analysts of the server already read. "IOC Search" holds only names of sources.
    if not row.get("snapshot") or not is_server_mode() or row.get("kind") in ("article", "detection_rule", "vulnerability", "ransomware_claim", "ransomware_group"):
        return row
    # Exposure Management builds its evidence from the assessments and decisions of the organization itself.
    if source == "IOC Search" or (source == "Exposure Management" and record.startswith("aem:")) or (feed_may_export(record.split(":")[1]) if record.startswith("feed:") else may_export(source)):
        return row
    return {**row, "snapshot": {"Details": "Not saved in this shared case, because the terms of the provider do not clearly allow it. Repeat the lookup to see them."}}


def build_router(get_user: Callable, require_admin: Callable) -> APIRouter:
    def apply_offensive_ai_metadata(ioc: Dict, records: list[Dict], body: IOCEnrichmentIn, actor: str):
        if not (body.add_tags or body.add_references):
            return
        tags, references = set(), set()
        for record in records:
            aggregated = record.get("aggregated") or {}
            if body.add_tags:
                tags.update(f"framework:{name}" for name in aggregated.get("frameworks") or [])
            for incident in record.get("curated_incidents") or []:
                if body.add_tags and incident.get("campaign"):
                    tags.add(f"campaign:{incident['campaign']}")
                research = incident.get("research") or {}
                if body.add_references:
                    references.update(value for value in (incident.get("reference"), research.get("url")) if value)
                    references.update(article.get("url") for article in incident.get("supporting_articles") or [] if article.get("url"))
        guard(store.add_ioc_metadata, ioc["id"], tags, references, actor)

    def _who(user: Dict) -> tuple[str, bool]:
        import deployment_config
        actor = str(user.get("username") or "").strip()
        is_admin = (not deployment_config.is_server_mode()) or (user.get("role") == "admin")
        return actor, is_admin

    def guard(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except store.AccessDeniedError as exc:
            raise HTTPException(403, str(exc)) from exc
        except store.TypeExistsError as exc:
            raise HTTPException(409, str(exc), headers={"X-MANTIS-Code": "type-exists"}) from exc
        except store.ConflictError as exc:
            raise HTTPException(409, str(exc)) from exc
        except KeyError as exc:
            raise HTTPException(404, str(exc).strip("'")) from exc
        except (ValueError, OverflowError) as exc:
            raise HTTPException(400, str(exc)) from exc
        except __import__("sqlite3").IntegrityError as exc:
            raise HTTPException(409, "Another IOC already has this normalized value and type") from exc

    def check_case_path(request: Request, user: Dict = Depends(get_user)):
        if request.url.path.startswith("/api/ti/deleted-cases/"):
            return
        actor, is_admin = _who(user)
        for name in ("case_id", "related_id"):
            case_id = request.path_params.get(name)
            if case_id is not None:
                try:
                    case_id = int(case_id)
                except ValueError:
                    continue  # FastAPI reports the path validation error.
                guard(store.require_case_access, case_id, actor, is_admin)

    router = APIRouter(prefix="/api/ti", tags=["Case Manager"], dependencies=[Depends(check_case_path)])

    @router.get("/cases")
    def cases(q: str = "", status: str = "", tag: Annotated[list[str], Query()] = [], limit: int = Query(50, ge=1, le=100),
              offset: int = Query(0, ge=0), sort: str = "updated", user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.list_cases, q, status, tag, limit, offset, sort, actor=actor, is_admin=is_admin)

    @router.get("/cases/stats")
    def case_stats(user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return store.case_summary(actor=actor, is_admin=is_admin)

    @router.post("/cases", status_code=201)
    def create_case(body: CaseIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        fields = body.model_dump()
        return guard(store.save_case, fields, actor, first_ioc=fields.pop("ioc"), is_admin=is_admin)

    @router.get("/cases/{case_id}")
    def get_case(case_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.case_detail, case_id, actor=actor, is_admin=is_admin)

    @router.get("/cases/{case_id}/overview")
    def get_overview(case_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        case = guard(store.case_overview, case_id, actor=actor, is_admin=is_admin)
        case["counts"]["visualizations"] = len(visualizations_store.list_docs("", case_id=case_id))
        return case

    @router.get("/cases/{case_id}/suggestions")
    def case_suggestions(case_id: int, limit: int = Query(10, ge=1, le=25), user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return {"items": guard(store.suggested_related_cases, case_id, actor=actor, is_admin=is_admin, limit=limit)}

    @router.post("/cases/{case_id}/entities", status_code=201)
    def add_entity(case_id: int, body: CaseEntityIn, user: Dict = Depends(get_user)):
        import knowledge_base
        actor, is_admin = _who(user)
        entity = knowledge_base.entity(body.entity_id)
        section = {"threat_actor": "threat-actor", "malware_tool": "malware-tools"}.get(body.entity_kind)
        if not entity or entity["section"] != section or not entity.get("may_share_evidence"):
            raise HTTPException(404, "Shareable knowledge record not found")
        return guard(store.add_case_entity, case_id, {**body.model_dump(), "entity_id": entity["key"], "entity_name": entity["name"]},
                     actor, is_admin=is_admin)

    @router.delete("/cases/{case_id}/entities/{entity_row_id}")
    def delete_entity(case_id: int, entity_row_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.remove_case_entity, case_id, entity_row_id, actor, is_admin=is_admin)

    @router.get("/cases/{case_id}/iocs")
    def case_iocs(case_id: int, q: str = "", type: str = "", assessment: str = "", sort: str = "updated",
                  limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0), user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.case_overview, case_id, actor=actor, is_admin=is_admin)
        return guard(store.list_iocs, q, type, assessment, "", limit, offset, case_id=case_id, sort=sort,
                     actor=actor, is_admin=is_admin)

    @router.post("/cases/{case_id}/iocs/bulk")
    def bulk_case_iocs(case_id: int, body: BulkIOCIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.bulk_update_iocs, body.ioc_ids, actor, case_id=case_id, action=body.action,
                     tags=body.tags, assessment=body.assessment, confidence=body.confidence,
                     target_case_id=body.target_case_id, is_admin=is_admin, expected=body.expected)

    @router.get("/cases/{case_id}/iocs/export")
    def export_case_iocs(case_id: int, format: str = "csv", defang: bool = False,
                         selected: Annotated[list[int], Query(max_length=500)] = [], user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        case = guard(store.case_detail, case_id, actor=actor, is_admin=is_admin)
        return export([i for i in case["iocs"] if not selected or i["id"] in selected], format, case, defang_values=defang)

    @router.get("/cases/{case_id}/activity")
    def case_activity(case_id: int, kind: str = "", since: str = "", until: str = "", limit: int = Query(50, ge=1, le=100),
                      offset: int = Query(0, ge=0), user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.list_activity, case_id, kind, since, until, limit, offset, actor=actor, is_admin=is_admin)

    @router.get("/cases/{case_id}/evidence")
    def case_evidence(case_id: int, q: str = "", kind: str = "", source: str = "", verified: str = "all", sort: str = "newest",
                      user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        from enterprise_providers import redact  # an assessment of a commercial provider is shown only to the account that saved it
        out = redact(guard(store.list_evidence, case_id, q=q, kind=kind, source=source, verified=verified, sort=sort, actor=actor, is_admin=is_admin), user)
        for row in out["items"]:
            if origin := ti_report.exposure_origin(row, user):
                row["origin"] = origin
        return out

    @router.patch("/cases/{case_id}/evidence/{evidence_id}")
    def edit_evidence(case_id: int, evidence_id: int, body: EvidencePatch, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.case_overview, case_id, actor=actor, is_admin=is_admin)
        guard(store.change_evidence, case_id, evidence_id, actor,
              {key: value for key, value in body.model_dump(exclude_unset=True).items() if value is not None})
        return {"ok": True}

    @router.delete("/cases/{case_id}/evidence/{evidence_id}")
    def remove_evidence(case_id: int, evidence_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.case_overview, case_id, actor=actor, is_admin=is_admin)
        guard(store.change_evidence, case_id, evidence_id, actor)
        return {"ok": True}

    @router.get("/cases/{case_id}/samples")
    def case_samples(case_id: int, user: Dict = Depends(get_user)):
        """Linked samples with what the Malware Repository and Binary Lab know about them now."""
        import binary_lab
        samples = guard(store.list_samples, case_id)
        for sample in samples:
            local = malware_db.get_sample(sample["sha256"])
            sample["repository"] = {key: local.get(key) for key in ("original_filename", "file_type", "malware_family", "threat_actor", "is_present_on_disk")} if local else None
            for analysis in sample["metadata"].get("analyses", []):
                try:
                    analysis["status"] = binary_lab.job_record(analysis["job_id"])["status"]
                except ValueError:
                    analysis["status"] = "deleted"
        return {"items": samples}

    @router.get("/techniques")
    def techniques(q: str = Query("", max_length=100), ids: str = Query("", max_length=4000), user: Dict = Depends(get_user)):
        if ids:
            known = store.known_techniques()
            return {"available": bool(known), "items": [known[key] for key in ids.split(",") if key in known]}
        return store.find_techniques(q)

    @router.get("/analysis/{job_id}/{sample_index}")
    def analysis_preview(job_id: str, sample_index: int, user: Dict = Depends(get_user)):
        return binary_lab_sample(user, job_id, sample_index, True)

    @router.post("/add")
    def add_records(body: AddIn, user: Dict = Depends(get_user)):
        """Add records that the analyst selected in another module to a case, all or none of them."""
        samples = []
        for sha256 in body.samples:
            sample = malware_db.get_sample(sha256)
            if not sample:
                raise HTTPException(404, f"Sample {sha256[:64]} is not in the Malware Repository")
            samples.append(sample)
        analysis = binary_lab_sample(user, body.analysis.job_id, body.analysis.sample_index) if body.analysis else None
        evidence = [commercial_evidence(row.model_dump(), user) or shared_evidence(row.model_dump()) for row in body.evidence]
        if body.analysis and body.analysis.evidence_indexes:
            from binary_lab import case_evidence as lab_evidence
            records = guard(lab_evidence, body.analysis.job_id, body.analysis.sample_index)["observations"]
            for index in dict.fromkeys(body.analysis.evidence_indexes):
                if not 0 <= index < len(records):
                    raise HTTPException(422, "An analysis evidence selection is no longer available.")
                row = records[index]
                evidence.append({
                    "kind": "reference",
                    "title": f"{row['type']}: {row['value']}"[:500],
                    "source": "Binary Lab",
                    "record_id": f"{analysis['job_id']}:{analysis['sample_index']}:{index}",
                    "note": row["statement"],
                    "verified": row["confidence"] == "observed",
                    "snapshot": {"type": row["type"], "value": row["value"][:1000],
                                 "confidence": row["confidence"], **row["provenance"]},
                })
        doc = None
        if body.visualization_id is not None:
            try:
                doc = visualizations_store.get_doc(body.visualization_id, user["username"], user.get("role") == "admin")
            except PermissionError as exc:
                raise HTTPException(403, "Only the owner of a visualization can link it") from exc
            if not doc:
                raise HTTPException(404, "Visualization not found")
            if doc.get("case_id") is not None:
                guard(store.require_case_access, doc["case_id"], *_who(user))
        result = guard(store.add_to_case, {"case_id": body.case_id, "name": body.name, "description": body.description, "empty": bool(doc)}, user["username"],
                       body.note, [ioc.model_dump() for ioc in body.iocs], evidence, samples, analysis, is_admin=_who(user)[1])
        if doc:
            try:
                changed = visualizations_store.update_doc(
                    doc["id"], user["username"], user.get("role") == "admin", case_id=result["id"],
                    expected_updated_at=doc["updated_at"],
                )
                if not changed:
                    raise KeyError("Visualization not found")
            except Exception as exc:
                if not body.case_id:  # a new case is not left behind empty
                    store.delete_case(result["id"], user["username"])
                raise HTTPException(409, "The visualization could not be linked. Nothing was saved.") from exc
            if doc["case_id"] != result["id"]:
                if doc["case_id"]:
                    store.log_visualization(doc["case_id"], user["username"], doc["title"], False)
                store.log_visualization(result["id"], user["username"], doc["title"], True)
            result["added"]["visualizations"] = int(doc["case_id"] != result["id"])
            result["already"] += doc["case_id"] == result["id"]
        return result

    def report_case(case_id, user, chosen=None):
        actor, is_admin = _who(user)
        store.require_case_access(case_id, actor, is_admin)
        docs = [visualizations_store.get_doc(row["id"], "", shared=True) for row in visualizations_store.list_docs("", case_id=case_id)
                if chosen is None or row["id"] in chosen]
        return ti_report.load(case_id, [doc for doc in docs if doc and doc["case_id"] == case_id], actor=actor, is_admin=is_admin)

    @router.post("/cases/{case_id}/report")
    def report(case_id: int, body: ReportIn, user: Dict = Depends(get_user)):
        """Report from the case content. It does not use AI and saves nothing."""
        case = guard(report_case, case_id, user, body.visualizations)
        return ti_report.build(case, body.sections, body.defang, body.include_empty)

    @router.get("/cases/{case_id}/visualization-inputs")
    def visualization_inputs(case_id: int, user: Dict = Depends(get_user)):
        from ai_provider_normalizers import has_restrictions

        actor, is_admin = _who(user)
        case = guard(store.case_detail, case_id, actor=actor, is_admin=is_admin)
        evidence = guard(store.list_evidence, case_id, actor=actor, is_admin=is_admin)["items"]
        activity = guard(store.list_activity, case_id, actor=actor, is_admin=is_admin, limit=100)["items"]

        def select(records, fields, limit):
            return [{key: row[key] for key in fields if key in row}
                    for row in records if not store._licensed_evidence(row)][:limit]

        return {
            "case_id": case["case_id"],
            "name": case["name"],
            "iocs": select(case["iocs"], ("id", "value", "type", "case_assessment", "case_confidence"), 30),
            "samples": select(case["samples"], ("id", "sha256", "filename", "created_at"), 20),
            "related_cases": select((row for row in case["related_cases"] if row["visibility"] != "private"), ("id", "name", "reason"), 15),
            "ttps": [item for item in case["ttps"] if item in store.known_techniques()][:20],
            "evidence": select(evidence, ("id", "source", "title", "record_id", "published_at", "collected_at", "verified"), 60),
            "activity": select(activity, ("id", "created_at", "action"), 100),
        }

    @router.post("/cases/{case_id}/report/draft")
    def report_draft(case_id: int, body: ReportIn, user: Dict = Depends(get_user)):
        """AI draft of the summary and conclusions from the selected sections. Runs only when the analyst asks for it."""
        import ai_service as ai
        from ai_providers import storage
        case = guard(report_case, case_id, user, [])
        try:
            return ti_report.ai_draft(case, body.sections or list(ti_report.SECTIONS), storage.resolve_scope_id(user), storage.is_admin_user(user))
        except (ai.AIUnavailable, ValueError) as exc:
            raise HTTPException(400, str(exc)) from exc
        except TimeoutError as exc:
            raise HTTPException(504, "The AI provider did not answer in time. The report is unchanged.") from exc
        except Exception as exc:
            raise HTTPException(502, "The AI provider could not write the draft. The report is unchanged.") from exc

    @router.put("/cases/{case_id}")
    def update_case(case_id: int, body: CaseIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.save_case, body.model_dump(exclude={"ioc"}), actor, case_id, is_admin=is_admin)

    @router.patch("/cases/{case_id}")
    def patch_case(case_id: int, body: CasePatch, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        fields = body.model_dump(exclude_unset=True)
        expected = fields.pop("expected", None)
        return guard(store.save_case, fields, actor, case_id, expected, is_admin=is_admin)

    @router.delete("/cases/{case_id}")
    def delete_case(case_id: int, admin: Dict = Depends(require_admin)):
        return {"ok": True, **guard(store.delete_case, case_id, admin["username"])}

    @router.post("/deleted-cases/{case_id}/retry-cleanup")
    def retry_case_cleanup(case_id: int, admin: Dict = Depends(require_admin)):
        return guard(store.retry_case_cleanup, case_id)

    @router.get("/iocs")
    def iocs(q: str = "", type: str = "", assessment: str = "", tag: Annotated[list[str], Query()] = [], confidence: str = "", case_id: int | None = None,
             seen_from: str = "", seen_to: str = "", sort: str = "updated",
             limit: int = Query(50, ge=1, le=100), offset: int = Query(0, ge=0),
             user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.list_iocs, q, type, assessment, tag, limit, offset, confidence, case_id, seen_from, seen_to, sort,
                     actor=actor, is_admin=is_admin)

    @router.get("/iocs/stats")
    def ioc_stats(user: Dict = Depends(get_user)):
        return store.ioc_summary()

    @router.get("/iocs/normalization-conflicts")
    def normalization_conflicts(user: Dict = Depends(get_user)):
        """Read-only: stored indicators that today's recognition rules would type or write differently."""
        return store.normalization_conflicts()

    @router.get("/iocs/export")
    def export_registry(q: str = "", type: str = "", assessment: str = "", tag: Annotated[list[str], Query()] = [], confidence: str = "", case_id: int | None = None,
                        seen_from: str = "", seen_to: str = "", sort: str = "updated", format: str = "csv", defang: bool = False,
                        selected: Annotated[list[int], Query(max_length=500)] = [], user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        if case_id is not None:
            guard(store.case_overview, case_id, actor=actor, is_admin=is_admin)
        rows = guard(store.list_iocs, q, type, assessment, tag, -1, 0, confidence, case_id, seen_from, seen_to, sort,
                     actor=actor, is_admin=is_admin)["items"]
        return export([i for i in rows if not selected or i["id"] in selected], format, defang_values=defang)

    @router.post("/iocs/bulk")
    def bulk_registry_iocs(body: BulkIOCIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.bulk_update_iocs, body.ioc_ids, actor, case_id=None, action=body.action,
                     tags=body.tags, assessment=body.assessment, confidence=body.confidence,
                     target_case_id=body.target_case_id, is_admin=is_admin, expected=body.expected)

    @router.post("/iocs/inspect")
    def inspect_ioc(body: InspectIn, user: Dict = Depends(get_user)):
        """How a value would be stored, and the record that already exists for it. Saves nothing."""
        return store.inspect_ioc(body.value, body.type, *_who(user))

    @router.get("/iocs/lookup")
    def lookup(value: str, type: str = "auto", user: Dict = Depends(get_user)):
        return {"match": store.lookup(value, type, *_who(user))}

    @router.post("/iocs", status_code=201)
    def create_ioc(body: IOCIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.save_ioc, body.model_dump(), actor, is_admin=is_admin)

    @router.get("/iocs/{ioc_id}")
    def get_ioc(ioc_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.ioc_detail, ioc_id, actor=actor, is_admin=is_admin)

    @router.post("/iocs/{ioc_id}/offensive-ai-intel")
    def enrich_ioc_offensive_ai(ioc_id: int, body: IOCEnrichmentIn, user: Dict = Depends(get_user)):
        import offensive_ai_intel
        ioc = guard(store.ioc_detail, ioc_id)
        result = offensive_ai_intel.lookup(ioc["value"], ioc["type"])
        if body.save:
            records = result.get("matches") or []
            for record in records:
                aggregated = record.get("aggregated") or {}
                guard(store.save_ioc_enrichment, ioc_id, offensive_ai_intel.SOURCE_NAME,
                      aggregated.get("feed_version") or result.get("synchronized_at") or "",
                      aggregated.get("feed_published_at") or "",
                      record, user["username"])
            apply_offensive_ai_metadata(ioc, records, body, user["username"])
        result["saved"] = bool(body.save and result.get("matches"))
        return result

    @router.put("/iocs/{ioc_id}")
    def update_ioc(ioc_id: int, body: IOCUpdate, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        return guard(store.save_ioc, body.model_dump(), actor, ioc_id, body.expected, is_admin=is_admin)

    @router.delete("/iocs/{ioc_id}")
    def delete_ioc(ioc_id: int, admin: Dict = Depends(require_admin)):
        guard(store.delete_ioc, ioc_id, admin["username"])
        return {"ok": True}

    @router.post("/iocs/import")
    def import_iocs(text: str = Form(""), file: UploadFile | None = File(None), case_id: int | None = Form(None),
                    user: Dict = Depends(get_user), ambiguous_as: Annotated[str, Form()] = "", preview: Annotated[bool, Form()] = False):
        if case_id is not None:
            guard(store.require_case_access, case_id, *_who(user))
        values = [line.strip() for line in text.splitlines() if line.strip()]
        if file:
            raw = file.file.read(2 * 1024 * 1024 + 1)
            if len(raw) > 2 * 1024 * 1024:
                raise HTTPException(413, "Import exceeds 2 MB")
            if not file.filename.lower().endswith((".txt", ".csv")):
                raise HTTPException(400, "Only TXT and CSV are supported")
            content = raw.decode("utf-8-sig", errors="replace")
            if file.filename.lower().endswith(".csv"):
                rows = [row for row in csv.reader(io.StringIO(content)) if row]
                heads = [cell.strip().lower() for cell in rows[0]] if rows else []
                column = next((heads.index(name) for name in ("indicator", "ioc", "value") if name in heads), 0)
                values.extend(row[column].strip() for row in rows if len(row) > column and row[column].strip())
            else:
                values.extend(line.strip() for line in content.splitlines() if line.strip())
        values = [value for value in values if value.lower() not in ("ioc", "indicator", "value")]
        if not values:
            raise HTTPException(400, "Provide at least one indicator via form text or a TXT/CSV file")
        if len(values) > MAX_IMPORT:
            raise HTTPException(413, f"Maximum {MAX_IMPORT} indicators per import")
        return guard(store.import_iocs, values, user["username"], case_id, ambiguous_as, preview)

    @router.post("/cases/{case_id}/iocs")
    def add_case_ioc(case_id: int, body: LinkIn, user: Dict = Depends(get_user)):
        if body.ioc_id:
            guard(store.link_ioc, case_id, body.ioc_id, user["username"], body.note)
            return store.ioc_detail(body.ioc_id, *_who(user))
        if not body.value:
            raise HTTPException(400, "IOC ID or value required")
        actor, is_admin = _who(user)
        return guard(store.add_ioc, case_id, body.model_dump(), actor, is_admin=is_admin)

    @router.post("/cases/{case_id}/iocs/{ioc_id}/replace")
    def replace_case_ioc(case_id: int, ioc_id: int, body: IOCIn, user: Dict = Depends(get_user)):
        """Use a corrected indicator in this case only. The shared record that was linked before is not changed."""
        actor, is_admin = _who(user)
        return guard(store.replace_ioc, case_id, ioc_id, body.model_dump(), actor, is_admin=is_admin)

    @router.post("/cases/{case_id}/offensive-ai-intel")
    def enrich_case_offensive_ai(case_id: int, body: IOCEnrichmentIn, user: Dict = Depends(get_user)):
        import offensive_ai_intel
        actor, is_admin = _who(user)
        iocs = guard(store.case_detail, case_id, actor=actor, is_admin=is_admin)["iocs"]
        by_value = {}
        for ioc in iocs:
            by_value.setdefault(ioc["normalized"], []).append(ioc)
        values = list(by_value)
        result = offensive_ai_intel.bulk_lookup(values[:5000])
        for start in range(5000, len(values), 5000):
            part = offensive_ai_intel.bulk_lookup(values[start:start + 5000])
            for key in ("checked", "matched"):
                result[key] += part[key]
            for key in ("matches", "historical_matches"):
                result.setdefault(key, []).extend(part.get(key) or [])
        for match in [*(result.get("matches") or []), *(result.get("historical_matches") or [])]:
            found = by_value.get(match["indicator"]) or []
            if body.save and match.get("feed_version"):
                for ioc in found:
                    for record in match.get("records") or []:
                        guard(store.save_ioc_enrichment, ioc["id"], offensive_ai_intel.SOURCE_NAME, match["feed_version"],
                              (record.get("aggregated") or {}).get("feed_published_at") or "", record, user["username"])
                    apply_offensive_ai_metadata(ioc, match.get("records") or [], body, user["username"])
            if found:
                match["indicator"] = found[0]["value"]
        result["saved"] = bool(body.save and result.get("matches"))
        return result

    @router.post("/cases/{case_id}/netapi")
    def match_case_netapi(case_id: int, save: bool = False, user: Dict = Depends(get_user)):
        """Compare the indicators of the case with the locally saved NetAPI feeds. No request leaves MANTIS."""
        import netapi_service
        actor, is_admin = _who(user)
        iocs = guard(store.case_detail, case_id, actor=actor, is_admin=is_admin)["iocs"]
        result = netapi_service.bulk_match_iocs({"type": ioc["type"], "value": ioc["normalized"]} for ioc in iocs)
        feeds = netapi_service.get_sync_status()["feeds"].values()
        last_sync = max((feed["last_succeeded"] for feed in feeds), default="")
        result["last_synchronized"] = last_sync
        result["failed_feeds"] = [feed["name"] for feed in feeds if feed["error"]]
        if save and result.get("matches"):
            by_norm = {ioc["normalized"]: ioc["id"] for ioc in iocs}
            saved_count = 0
            for m in result.get("matches") or []:
                iid = by_norm.get(str(m.get("value") or m.get("indicator") or "").lower())
                if iid:
                    guard(store.save_ioc_enrichment, iid, "NetAPI", last_sync, m.get("last_seen") or last_sync, m, actor)
                    saved_count += 1
            result["saved"] = saved_count
        return result

    @router.post("/iocs/{ioc_id}/local-feed-observations")
    def local_feed_observations(ioc_id: int, user: Dict = Depends(get_user)):
        """Explicitly save permitted matches from stored feeds, without modifying assessments."""
        import feed_intel
        from ai_provider_normalizers import feed_may_export

        actor, is_admin = _who(user)
        ioc = guard(store.ioc_detail, ioc_id, actor, is_admin)
        lookup = {
            "ip": feed_intel.match_ip, "url": feed_intel.match_url, "domain": feed_intel.match_domain,
            "md5": feed_intel.match_hash, "sha1": feed_intel.match_hash, "sha256": feed_intel.match_hash,
        }.get(ioc["type"])
        if not lookup:
            raise HTTPException(400, "Local feeds do not support this indicator type.")
        candidates = lookup(ioc["normalized"]).get("matches", [])
        eligible = [record for record in candidates if feed_may_export(record.get("source"))]
        for record in eligible:
            fields = ("source", "indicator_type", "value", "category", "confidence", "first_seen", "last_seen", "network")
            data = {key: record[key] for key in fields if key in record}
            guard(store.save_ioc_enrichment, ioc_id, f"feed:{record['source']}", "", record.get("last_seen") or "", data, actor)
        return {"eligible": len(eligible), "withheld": len(candidates) - len(eligible)}

    @router.delete("/cases/{case_id}/iocs/{ioc_id}")
    def remove_case_ioc(case_id: int, ioc_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.case_overview, case_id, actor=actor, is_admin=is_admin)
        guard(store.unlink_ioc, case_id, ioc_id, actor)
        return {"ok": True}

    @router.put("/cases/{case_id}/iocs/{ioc_id}/note")
    def edit_case_ioc_note(case_id: int, ioc_id: int, body: CaseIOCNoteIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.update_case_ioc_note, case_id, ioc_id, body.note, actor, body.expected,
              case_assessment=body.case_assessment, case_confidence=body.case_confidence, is_admin=is_admin)
        return {"ok": True}

    @router.post("/cases/{case_id}/relations")
    def add_relation(case_id: int, body: RelationIn, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.relation, case_id, body.related_id, body.reason, actor, is_admin=is_admin)
        return store.case_detail(case_id, actor, is_admin)

    @router.delete("/cases/{case_id}/relations/{related_id}")
    def remove_relation(case_id: int, related_id: int, user: Dict = Depends(get_user)):
        actor, is_admin = _who(user)
        guard(store.relation, case_id, related_id, "", actor, True, is_admin=is_admin)
        return {"ok": True}

    @router.post("/cases/{case_id}/samples")
    def upload_sample(case_id: int, file: UploadFile = File(...), user: Dict = Depends(get_user)):
        guard(store.case_detail, case_id)
        if not file.filename:
            raise HTTPException(400, "File name required")
        data = file.file.read(100 * 1024 * 1024 + 1)
        if not data or len(data) > 100 * 1024 * 1024:
            raise HTTPException(413, "Sample must be between 1 byte and 100 MB")
        sample = malware_db.add_sample(file_bytes=data, filename=file.filename,
                                       uploaded_by=user["username"])
        store.link_sample(case_id, sample, user["username"])
        return store.case_detail(case_id)["samples"]

    @router.post("/cases/{case_id}/samples/{sha256}")
    def link_local_sample(case_id: int, sha256: str, user: Dict = Depends(get_user)):
        sample = malware_db.get_sample(sha256)
        if not sample:
            raise HTTPException(404, "Sample not found in Malware Repository")
        guard(store.link_sample, case_id, sample, user["username"])
        return store.case_detail(case_id)["samples"]

    @router.delete("/cases/{case_id}/samples/{source}/{sha256}")
    def remove_sample(case_id: int, source: str, sha256: str, user: Dict = Depends(get_user)):
        if source not in ("local", "mwdb", "binary_lab"):
            raise HTTPException(400, "Invalid sample source")
        guard(store.unlink_sample, case_id, sha256, source, user["username"])
        return {"ok": True}

    @router.get("/cases/{case_id}/samples/{sha256}/download")
    def download_sample(case_id: int, sha256: str, user: Dict = Depends(get_user)):
        with store.connect() as db:
            linked = db.execute("SELECT 1 FROM case_samples WHERE case_id=? AND sha256=? AND source='local'",
                                (case_id, sha256)).fetchone()
        if not linked:
            raise HTTPException(404, "Sample is not linked to this case")
        try:
            content, filename = malware_db.build_sample_zip(sha256, password="infected")
        except FileNotFoundError as exc:
            raise HTTPException(404, str(exc)) from exc
        return Response(content=content, media_type="application/zip",
                        headers={"Content-Disposition": f'attachment; filename="{re.sub(r"[^A-Za-z0-9._ -]", "_", filename)}"; '
                                                        f"filename*=UTF-8''{quote(filename)}",
                                 "X-Archive-Password": "infected"})

    def mwdb_settings(user):
        keys = auth_service.get_all_user_api_keys(user["id"], mask=False)
        url = keys.get("ti_mwdb_url", "")
        token = keys.get("ti_mwdb_key", "")
        if not url or not token:
            raise HTTPException(400, "Configure MWDB URL and API key in the Case Manager settings")
        return validate_mwdb_url(url), token

    def export(rows, kind, case=None, defang_values=False):
        if kind not in ("csv", "json", "stix"):
            raise HTTPException(400, "Choose CSV, JSON, or STIX")
        ext = "stix.json" if kind == "stix" else kind
        name = f"{case['case_id'] if case else 'ioc-registry'}-indicators.{ext}"
        content = ti_report.export_iocs(rows, kind, case, defang_values=defang_values)
        omitted = len(rows) - sum(o["type"] in ("indicator", "vulnerability") for o in json.loads(content)["objects"]) if kind == "stix" else 0
        return Response(content,
                        media_type="text/csv; charset=utf-8" if kind == "csv" else "application/json",
                        headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store", "X-MANTIS-Omitted": str(omitted)})

    def binary_lab_sample(user, job_id, index, indicators=False):
        """A finished Binary Lab result as a reference, optionally with the network strings that were found in it."""
        import binary_lab
        from ai_providers.storage import is_admin_user, resolve_scope_id
        try:
            job = binary_lab.require_access(job_id, scope_id=resolve_scope_id(user), is_admin=is_admin_user(user))
        except ValueError as exc:
            raise HTTPException(404, "This Binary Lab analysis does not exist") from exc
        samples = job.get("samples") or []
        if not 0 <= index < len(samples) or not re.fullmatch(r"[a-f0-9]{64}", str(samples[index].get("sha256") or "").lower()):
            raise HTTPException(404, "This analysis has no sample with a SHA-256")
        sample = samples[index]
        result = sample.get("result") if isinstance(sample.get("result"), dict) else {}
        found = {"job_id": job_id, "sample_index": index, "sha256": sample["sha256"].lower(), "name": sample.get("name") or "", "size": sample.get("size") or 0,
                 "status": sample.get("status"), "analyzed_at": result.get("completed_at") or job.get("finished_at") or "",
                 "engine": (job.get("settings") or {}).get("disassembler") or ""}
        if indicators:
            network = {}
            preview = binary_lab.case_evidence(job_id, index)
            found["observations"] = preview["observations"]
            for row in preview["observations"]:
                if row["type"] not in ("ip", "url"):
                    continue
                value = row["value"]
                try:
                    value, kind, normalized = store.normalize(str(value))
                except ValueError:
                    continue
                if kind in ("ip", "domain", "url"):
                    network.setdefault((kind, normalized), {"value": value, "type": kind})
            found["indicators"] = list(network.values())[:200]
            found["indicator_total"] = len(network)
        return found

    @router.get("/mwdb/config")
    def get_mwdb_config(user: Dict = Depends(get_user)):
        keys = auth_service.get_all_user_api_keys(user["id"], mask=False)
        return {"url": keys.get("ti_mwdb_url", ""), "configured": bool(keys.get("ti_mwdb_key"))}

    @router.put("/mwdb/config")
    def set_mwdb_config(body: MWDBConfig, user: Dict = Depends(get_user)):
        clean_url = (body.url or "").strip().rstrip("/")
        if clean_url:
            validate_mwdb_url(clean_url)
        auth_service.save_user_api_key(user["id"], "ti_mwdb_url", clean_url)
        if body.clear_api_key or (not clean_url and not body.api_key):
            auth_service.delete_user_api_key(user["id"], "ti_mwdb_key")
        elif body.api_key:
            auth_service.save_user_api_key(user["id"], "ti_mwdb_key", body.api_key)
        return get_mwdb_config(user)

    @router.get("/mwdb/search/{sha256}")
    def search_mwdb(sha256: str, user: Dict = Depends(get_user)):
        if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
            raise HTTPException(400, "SHA256 required")
        url, token = mwdb_settings(user)
        try:
            response = requests.get(f"{url}/api/file/{sha256.lower()}", headers={"Authorization": f"Bearer {token}"},
                                    timeout=10, allow_redirects=False)
            if response.status_code == 404:
                raise HTTPException(404, "Sample not found in MWDB")
            if 300 <= response.status_code < 400:
                raise HTTPException(502, "MWDB redirect refused")
            response.raise_for_status()
            data = response.json()
            if not isinstance(data, dict):
                raise ValueError("Invalid MWDB response")
            return {"sha256": sha256.lower(), "metadata": data}
        except requests.RequestException as exc:
            raise HTTPException(502, f"MWDB request failed: {type(exc).__name__}") from exc

    @router.post("/cases/{case_id}/mwdb/{sha256}")
    def attach_mwdb(case_id: int, sha256: str, user: Dict = Depends(get_user)):
        guard(store.case_detail, case_id)
        found = search_mwdb(sha256, user)
        metadata = found["metadata"]
        sample = {"sha256": sha256.lower(), "filename": metadata.get("file_name") or metadata.get("name") or sha256,
                  "md5": metadata.get("md5", ""), "sha1": metadata.get("sha1", ""),
                  "size": metadata.get("file_size") or 0,
                  "metadata": {k: metadata.get(k) for k in ("file_type", "tags", "upload_time")}}
        guard(store.link_sample, case_id, sample, user["username"], "mwdb")
        return store.case_detail(case_id)["samples"]

    @router.get("/cases/{case_id}/mwdb/{sha256}/download")
    def download_mwdb(case_id: int, sha256: str, user: Dict = Depends(get_user)):
        if not re.fullmatch(r"[a-fA-F0-9]{64}", sha256):
            raise HTTPException(400, "SHA256 required")
        with store.connect() as db:
            linked = db.execute("SELECT 1 FROM case_samples WHERE case_id=? AND sha256=? AND source='mwdb'",
                                (case_id, sha256)).fetchone()
        if not linked:
            raise HTTPException(404, "Sample is not linked to this case")
        url, token = mwdb_settings(user)
        try:
            response = requests.get(f"{url}/api/file/{sha256}/download", headers={"Authorization": f"Bearer {token}"},
                                    timeout=30, allow_redirects=False, stream=True)
            if 300 <= response.status_code < 400:
                response.close()
                raise HTTPException(502, "MWDB redirect refused")
            response.raise_for_status()
            content = response.raw.read(100 * 1024 * 1024 + 1)
            response.close()
            if len(content) > 100 * 1024 * 1024:
                raise HTTPException(413, "MWDB sample exceeds 100 MB")
            archive = io.BytesIO()  # like every other sample download: never as a plain file
            with pyzipper.AESZipFile(archive, "w", compression=pyzipper.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as zf:
                zf.setpassword(b"infected")
                zf.writestr(f"{sha256}.bin", content)
            return Response(content=archive.getvalue(), media_type="application/zip",
                            headers={"Content-Disposition": f'attachment; filename="{sha256}.zip"',
                                     "X-Archive-Password": "infected", "X-Content-Type-Options": "nosniff"})
        except requests.RequestException as exc:
            raise HTTPException(502, f"MWDB download failed: {type(exc).__name__}") from exc

    return router
