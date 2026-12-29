"""Routes of the optional Hermes integration. On a Team Server only administrators change it, because runs use the login of the server.
Every account sees the state and its own runs. Whether analysts can start analyses is a setting of the administrator."""
from typing import Any, Callable, Dict, List, Literal, Optional

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

import agentic_analysis as analysis
import hermes_capabilities
import hermes_connector as hermes
import hermes_runs as runs
import hermes_skills
import ti_cases


class HermesServer(BaseModel):
    url: str = Field(max_length=300)
    key: str = Field("", max_length=512, repr=False)
    system: str = Field("", max_length=20)
    allow_http: bool = False


class HermesSettings(BaseModel):
    enabled: Optional[bool] = None
    path: Optional[str] = Field(None, max_length=1024)
    connection: Optional[Literal["local", "server"]] = None
    server: Optional[HermesServer] = None
    analysts: Optional[bool] = None


class Target(BaseModel):
    task: Literal["malware_analysis", "threat_attribution"]
    job_id: str = Field("", max_length=80)
    sample_index: int = Field(0, ge=0, le=10_000)
    case_id: Optional[int] = Field(None, ge=1)


class Selection(Target):
    refs: List[str] = Field(max_length=2000)
    note: str = Field("", max_length=5000)
    skills: List[str] = Field(default_factory=list, max_length=10)


class AnalysisIn(Selection):
    approved: str = Field(max_length=1000)
    again: bool = False


class PromoteIn(BaseModel):
    findings: List[str] = Field(default_factory=list, max_length=200)
    indicators: List[str] = Field(default_factory=list, max_length=200)  # findings whose value also becomes an indicator of the case
    case_id: Optional[int] = Field(None, ge=1)
    name: str = Field("", max_length=200)
    description: str = Field("", max_length=20_000)
    note: str = Field("", max_length=5000)


def _refuse(exc: hermes.HermesError) -> HTTPException:
    return HTTPException(status_code=409, detail=exc.message)


def _guard(action: Callable, *args):
    try:
        return action(*args)
    except hermes.HermesError as exc:
        raise _refuse(exc)
    except (PermissionError, ti_cases.AccessDeniedError) as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ti_cases.ConflictError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except KeyError as exc:
        text = str(exc.args[0]) if exc.args else ""
        raise HTTPException(status_code=404, detail=text if " " in text else "This record does not exist.")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


def build_router(get_current_user: Callable, require_admin_user: Callable) -> APIRouter:
    router = APIRouter(prefix="/api/agentic/hermes", tags=["Agentic AI"])

    def state(user: dict) -> Dict[str, Any]:
        admin = user.get("role") == "admin"
        out = {**hermes.status(details=admin), "can_manage": admin, "can_analyze": analysis.may_run(user), "analysts": hermes.settings()["analysts"], "retention": hermes.retention()}
        return {**out, "destination": hermes.destination()} if out["can_run"] and out["can_analyze"] else out

    @router.get("/status")
    def hermes_status(user: dict = Depends(get_current_user)):
        """Whether Hermes can be used. Starts no process and contacts no model."""
        return state(user)

    @router.get("/capabilities")
    def capabilities(user: dict = Depends(get_current_user)):
        """Environment, skills, tools and analysis levels, as the last check found them."""
        return hermes_capabilities.manifest()

    @router.put("/settings")
    def hermes_settings(body: HermesSettings, user: dict = Depends(require_admin_user)):
        """Turns the integration on or off, selects the Hermes program or a Hermes API server, and decides whether analysts can start analyses.
        Turning it off cancels its runs. The key of the server is stored encrypted and never returned."""
        try:
            hermes.save_settings(body.enabled, body.path, body.connection, body.server.model_dump() if body.server else None, body.analysts)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if body.enabled is False:
            runs.cancel_all()
        return state(user)

    @router.delete("/server")
    def forget_server(user: dict = Depends(require_admin_user)):
        """Removes the address and the key of the Hermes API server."""
        hermes.forget_server()
        return state(user)

    @router.post("/check")
    def hermes_check(user: dict = Depends(require_admin_user)):
        """Asks Hermes for its version and functions. For the program on this computer it also prepares the Hermes folder of MANTIS and adds the
        MANTIS skills. Contacts no model."""
        _guard(hermes.check)
        return state(user)

    @router.post("/skills/{name}/restore")
    def restore_skill(name: str, user: dict = Depends(require_admin_user)):
        """Puts the original of one MANTIS skill back. The changed version is kept as a backup."""
        return {"skills": _guard(hermes_skills.install, name)}

    @router.post("/evidence")
    def list_evidence(body: Target, user: dict = Depends(get_current_user)):
        """The evidence of a job or a case that could be sent, item by item. Sends nothing."""
        return _guard(analysis.evidence, body.model_dump(), user)

    @router.post("/preview")
    def preview(body: Selection, user: dict = Depends(get_current_user)):
        """The exact text that an analysis would send. Sends nothing."""
        return _guard(analysis.preview, body.model_dump(), user)

    @router.post("/analyses")
    def start_analysis(body: AnalysisIn, user: dict = Depends(get_current_user)):
        """Sends the selected evidence to Hermes and its model provider. `approved` repeats the destination that the user confirmed."""
        try:
            return _guard(analysis.start, body.model_dump(), user)
        except analysis.Repeated as exc:
            return JSONResponse(status_code=409, content={"detail": str(exc), "repeated": exc.run_id})

    @router.get("/runs")
    def hermes_runs(task: Literal["", "connection_test", "malware_analysis", "threat_attribution"] = "", job_id: str = "", sample_index: Optional[int] = None, case_id: Optional[int] = None,
                    user: dict = Depends(get_current_user)):
        """The latest runs of this account, optionally of one task and one job or case. Administrators see all runs."""
        target = {key: value for key, value in (("job_id", job_id), ("sample_index", sample_index), ("case_id", case_id)) if value not in ("", None)}
        return {"runs": runs.recent(user, 30 if target else 10, task, target)}

    @router.post("/runs")
    def start_run(user: dict = Depends(require_admin_user)):
        """Starts the connection test: one fixed, harmless document goes to the model that is configured in Hermes."""
        return _guard(runs.start, user)

    def owned(action: Callable, run_id: str, user: dict, *more):
        try:
            return action(run_id, *more, user)
        except KeyError as exc:
            if exc.args and exc.args[0] != run_id:
                raise HTTPException(status_code=404, detail=str(exc.args[0]))
            raise HTTPException(status_code=404, detail="This run does not exist.")
        except hermes.HermesError as exc:
            raise _refuse(exc)

    @router.get("/runs/{run_id}")
    def get_run(run_id: str, user: dict = Depends(get_current_user)):
        """Status and progress of a run."""
        return owned(runs.get, run_id, user)

    @router.get("/runs/{run_id}/result")
    def get_result(run_id: str, user: dict = Depends(get_current_user)):
        """The checked result of a completed run."""
        return owned(runs.result, run_id, user)

    @router.post("/runs/{run_id}/cancel")
    def cancel_run(run_id: str, user: dict = Depends(get_current_user)):
        """Stops a run and the work that Hermes does for it."""
        return owned(runs.cancel, run_id, user)

    @router.delete("/runs/{run_id}")
    def delete_run(run_id: str, user: dict = Depends(get_current_user)):
        """Deletes a finished run with its result. Findings that were added to a case stay there."""
        owned(runs.delete, run_id, user)
        return {"deleted": True}

    @router.post("/runs/{run_id}/promote")
    def promote(run_id: str, body: PromoteIn, user: dict = Depends(get_current_user)):
        """Adds selected findings to a case as AI-generated, unverified evidence."""
        return _guard(owned, analysis.promote, run_id, user, body.model_dump())

    return router
