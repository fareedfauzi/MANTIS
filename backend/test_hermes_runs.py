"""Agentic analyses from the request to the case: a stand-in for the Hermes program and one for its API server. No real Hermes, no model."""
import json
import threading
import time

import pytest
import requests
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

import agentic_analysis as analysis
import binary_lab
import hermes_capabilities
import hermes_connector as hermes
import hermes_remote as remote
import hermes_runs as runs
import hermes_skills as skills
import ti_cases
from ai_providers import storage
from routers.agentic_routes import build_router
from test_hermes_connector import ADMIN, ANNA, BEN, fake, finish, wait_for  # noqa: F401  (fake is a fixture)
from test_hermes_support import INJECTION, JOB, KEY, Server, attribution_answer, make_case, make_job, malware_answer

API = "/api/agentic/hermes"


@pytest.fixture
def world(fake, tmp_path, monkeypatch):  # noqa: F811
    for name in ("JOBS_DIR", "OUTPUT_DIR"):
        monkeypatch.setattr(binary_lab, name, tmp_path / name.lower())
    monkeypatch.setattr(ti_cases, "DB", tmp_path / "cases.db")
    ti_cases.init()
    monkeypatch.setattr(ti_cases, "known_techniques", lambda: {"T1547.001": {"id": "T1547.001", "name": "Registry Run Keys"}})
    monkeypatch.setattr(binary_lab.deployment_config, "is_server_mode", lambda: True)
    make_job()
    fake.answer = lambda value: (tmp_path / "answer.txt").write_text(value if isinstance(value, str) else json.dumps(value), encoding="utf-8")
    fake.answer(malware_answer())
    return fake


@pytest.fixture
def server(world, monkeypatch):
    it = Server()
    monkeypatch.setattr(remote, "_POLL_S", 0.05)
    hermes.save_settings(connection="server", server={"url": it.url, "key": KEY, "system": "linux"}, analysts=True)
    hermes.check()
    yield it
    runs.cancel_all(wait_s=20)
    it.close()
    storage.save_integration_secret("hermes_api_server", "")


def ready(world):
    world.ready()
    hermes.save_settings(analysts=True)


def body(user=ANNA, task="malware_analysis", **more):
    out = {"task": task, "job_id": JOB, "sample_index": 0, "case_id": None, "note": "", "skills": [], **more}
    groups = analysis.evidence(out, user)["groups"]
    return {**out, "refs": out.get("refs") or [i["ref"] for g in groups for i in g["items"] if i["default"]], "approved": hermes.destination()}


@pytest.fixture
def api(world):
    app, users = FastAPI(), {"admin": ADMIN, "anna": ANNA, "ben": BEN}

    def current(x_user: str = Header("")):
        if x_user not in users:
            raise HTTPException(401)
        return users[x_user]

    def admin(user=Depends(current)):
        if user["role"] != "admin":
            raise HTTPException(403)
        return user
    app.include_router(build_router(current, admin))
    client = TestClient(app)

    def call(user, method, path, code=200, **json_body):
        answer = client.request(method, API + path, headers={"x-user": user}, **({"json": json_body} if json_body else {}))
        assert answer.status_code == code, answer.text
        return answer.json()
    return call


# ---- The program on this computer ------------------------------------------
def test_a_malware_analysis_runs_with_the_skills_and_is_kept(world):
    ready(world)
    run = finish(analysis.start(body(), ANNA), ANNA)
    assert run["status"] == "completed" and run["skills"][1]["name"] == skills.MALWARE and run["evidence"]["groups"]["Code"] == 4
    args = world.log("runs.log")[-1]["args"]
    assert [args[n + 1] for n, part in enumerate(args) if part == "--skills"] == [skills.STANDARDS, skills.MALWARE]
    result = runs.result(run["run_id"], ANNA)
    assert result["findings"][0]["evidence"] == ["F2", "S2"] and {i["id"] for i in result["evidence"]} >= {"F1", "F2", "S1", "S2"}
    assert not (world.folder / "session.txt").exists() and ["sessions", "optimize"] in world.log("calls.log")  # nothing stays in the Hermes home
    assert runs.recent(ANNA, 5, "malware_analysis", {"job_id": JOB})[0]["run_id"] == run["run_id"] and runs.recent(ANNA, 5, "connection_test") == []


def test_the_sample_and_foreign_data_are_not_sent(world, tmp_path):
    ready(world)
    make_case()
    finish(analysis.start(body(), ANNA), ANNA)
    sent = world.log("runs.log")[-1]["prompt"]
    assert not any(text in sent for text in (str(tmp_path), "missing.bin", "198.51.100.7", "anna@"))
    assert INJECTION in sent


def test_attribution_uses_its_own_skill(world):
    ready(world)
    world.answer(attribution_answer())
    case_id = make_case()
    run = finish(analysis.start(body(task="threat_attribution", case_id=case_id), ANNA), ANNA)
    assert run["status"] == "completed" and [s["name"] for s in run["skills"]] == [skills.STANDARDS, skills.ATTRIBUTION]
    out = runs.result(run["run_id"], ANNA)
    assert out["assessment"]["label"] == "Tentative" and out["findings"][0]["scope_label"] == "Activity cluster"
    assert ti_cases.list_evidence(case_id)["items"].__len__() == 3  # nothing was added by itself


@pytest.mark.parametrize("mode,answer,code", (("ok", "I cannot do that.", "malformed_answer"), ("no_skill", None, "skill_unavailable")))
def test_failures_keep_no_result(world, mode, answer, code):
    ready(world)
    if answer:
        world.answer(answer)
    world.mode(mode)
    run = finish(analysis.start(body(), ANNA), ANNA)
    assert (run["status"], run["error"]["code"]) == ("failed", code)
    with pytest.raises(KeyError):
        runs.result(run["run_id"], ANNA)
    assert hermes.status()["state"] == "unverified"  # a failed analysis says nothing about the connection
    assert not list((world.folder / "runs").glob("*.result.json"))


def test_a_missing_skill_stops_the_run_before_it_starts(world):
    ready(world)
    import shutil
    shutil.rmtree(skills.folder_of(skills.MALWARE))
    with pytest.raises(hermes.HermesError) as error:
        analysis.start(body(), ANNA)
    assert error.value.code == "skill_unavailable" and hermes_capabilities.manifest()["levels"][0]["state"] == "unavailable"
    hermes.check()
    assert hermes_capabilities.manifest()["levels"][0]["state"] == "available"


def test_the_approval_counts_for_one_destination(world):
    ready(world)
    request = body()
    for approved in ("", "somewhere else"):
        with pytest.raises(hermes.HermesError) as error:
            analysis.start({**request, "approved": approved}, ANNA)
        assert error.value.code == "approval_needed"
    world.configure(provider="other", default="new-model")
    with pytest.raises(hermes.HermesError):
        analysis.start(request, ANNA)
    assert world.log("runs.log") == []


def test_a_changed_model_stops_a_waiting_run(world):
    ready(world)
    with runs._SLOT:
        run = analysis.start(body(), ANNA)
        time.sleep(0.3)
        world.configure(provider="other", default="new-model")
    end = finish(run, ANNA)
    assert end["error"]["code"] == "destination_changed" and world.log("runs.log") == []


def test_the_same_evidence_is_not_sent_twice_by_accident(world):
    ready(world)
    world.mode("slow")
    first = analysis.start(body(), ANNA)
    with pytest.raises(hermes.HermesError) as error:
        analysis.start(body(), ANNA)
    assert error.value.code == "busy"
    runs.cancel(first["run_id"], ANNA)
    assert finish(first, ANNA)["status"] == "cancelled"
    world.mode("ok")
    done = finish(analysis.start(body(), ANNA), ANNA)  # a cancelled run does not count
    with pytest.raises(analysis.Repeated) as again:
        analysis.start(body(), ANNA)
    assert again.value.run_id == done["run_id"]
    assert finish(analysis.start({**body(), "again": True}, ANNA), ANNA)["status"] == "completed"


def test_without_hermes_nothing_can_start(world, monkeypatch):
    monkeypatch.setenv("PATH", "")
    hermes.save_settings(analysts=True)
    with pytest.raises(hermes.HermesError):
        analysis.start(body(), ANNA)
    assert analysis.evidence({"task": "malware_analysis", "job_id": JOB}, ANNA)["groups"]


# ---- Case ------------------------------------------------------------------
def test_selected_findings_enter_a_case_once_and_labeled(world):
    ready(world)
    run = finish(analysis.start(body(), ANNA), ANNA)
    case_id = make_case()
    chosen = {"findings": ["capability-1", "technique-1", "indicator-1"], "case_id": case_id}
    assert analysis.promote(run["run_id"], chosen, ANNA)["added"] == {"iocs": 0, "evidence": 3, "samples": 0}
    assert analysis.promote(run["run_id"], chosen, ANNA)["already"] == 3
    rows = {row["record_id"].rsplit(":", 1)[1]: row for row in ti_cases.list_evidence(case_id)["items"] if row["record_id"].startswith("hermes:")}
    row = rows["capability-1"]
    assert row["verified"] is False and row["source"] == "Hermes Agent (AI-generated)" and row["title"].startswith("AI capability:") and row["added_by"] == "anna"
    saved = row["snapshot"]
    assert "0x401000" in saved["Supporting evidence"][0] and JOB in saved["Supporting evidence"][0] and saved["Confidence"] == "high" and "Added by anna on" in saved["Review"]
    assert run["run_id"] in saved["Run"] and any(skills.MALWARE + " 1.0.0" in s for s in saved["Skills"]) and "custom test-model" == saved["Model"] and "not independently verified" in saved["AI-generated"]
    assert rows["technique-1"]["ttps"] == ["T1547.001"] and len(ti_cases.case_detail(case_id)["iocs"]) == 2
    assert [p["finding"] for p in runs.get(run["run_id"], ANNA)["promoted"]] == chosen["findings"]
    done = analysis.promote(run["run_id"], {"indicators": ["indicator-1"], "name": "New case"}, ANNA)
    ioc, = ti_cases.case_detail(done["id"])["iocs"]
    assert (ioc["value"], ioc["assessment"], ioc["confidence"], ioc["tags"]) == ("http://updates.example.test/status", "Unknown", "Low", ["ai-suggested"])


def test_an_added_finding_is_not_new_evidence_for_the_next_analysis(world):
    ready(world)
    run = finish(analysis.start(body(), ANNA), ANNA)
    case_id = make_case()
    analysis.promote(run["run_id"], {"findings": ["behavior-1"], "case_id": case_id}, ANNA)
    group = next(g for g in analysis.evidence({"task": "threat_attribution", "case_id": case_id}, ANNA)["groups"] if g["kind"] == "finding")
    assert group["items"][0]["default"] is False


def test_unsupported_findings_and_foreign_cases_are_refused(world):
    ready(world)
    world.answer(malware_answer(capabilities=[{"title": "Guess", "basis": "observed", "evidence": ["Z9"]}]))
    run = finish(analysis.start(body(), ANNA), ANNA)
    private = make_case(actor="ben", visibility="private")
    for chosen, error in (({"findings": ["capability-1"], "case_id": private}, ValueError), ({"name": "x"}, ValueError), ({"indicators": ["behavior-1"], "name": "x"}, ValueError), ({"findings": ["nope"], "name": "x"}, ValueError), ({"findings": ["behavior-1"], "case_id": private}, ti_cases.AccessDeniedError)):
        with pytest.raises(error):
            analysis.promote(run["run_id"], chosen, ANNA)
    assert len(ti_cases.list_evidence(private)["items"]) == 3


def test_a_run_closes_with_its_case(world):
    ready(world)
    world.answer(attribution_answer())
    case_id = make_case(actor="ben")
    run = finish(analysis.start(body(task="threat_attribution", case_id=case_id), ANNA), ANNA)
    ti_cases.save_case({"visibility": "private"}, "ben", case_id)
    with pytest.raises(KeyError):
        runs.result(run["run_id"], ANNA)
    assert runs.recent(ANNA) == [] and runs.result(run["run_id"], ADMIN)


# ---- HTTP ------------------------------------------------------------------
def test_the_routes_from_evidence_to_case(api, world):
    ready(world)
    groups = api("anna", "POST", "/evidence", task="malware_analysis", job_id=JOB)["groups"]
    request = {"task": "malware_analysis", "job_id": JOB, "refs": [i["ref"] for g in groups for i in g["items"] if i["default"]]}
    seen = api("anna", "POST", "/preview", **request)
    assert "beacon_loop" in seen["request"] and seen["destination"] == api("anna", "GET", "/status")["destination"] and "code" not in seen["skills"][0]
    assert world.log("runs.log") == []
    run = api("anna", "POST", "/analyses", **request, approved=seen["destination"])
    assert finish(run, ANNA)["status"] == "completed"
    assert api("anna", "POST", "/analyses", 409, **request, approved=seen["destination"])["repeated"] == run["run_id"]
    for method, path in (("GET", ""), ("GET", "/result"), ("POST", "/cancel"), ("DELETE", "")):
        api("ben", method, f"/runs/{run['run_id']}{path}", 404)
    api("ben", "POST", f"/runs/{run['run_id']}/promote", 404, findings=["behavior-1"], name="x")
    api("ben", "POST", "/evidence", 404, task="malware_analysis", job_id=JOB)
    assert api("ben", "GET", f"/runs?task=malware_analysis&job_id={JOB}")["runs"] == [] and len(api("anna", "GET", f"/runs?task=malware_analysis&job_id={JOB}&sample_index=0")["runs"]) == 1
    assert api("anna", "POST", f"/runs/{run['run_id']}/promote", findings=["behavior-1"], name="From Hermes")["added"]["evidence"] == 1
    api("anna", "POST", f"/runs/{run['run_id']}/promote", 404, findings=["behavior-1"], case_id=999)
    assert api("anna", "DELETE", f"/runs/{run['run_id']}") == {"deleted": True} and runs.recent(ANNA) == []


def test_analysts_need_the_permission_of_an_administrator(api, world):
    world.ready()
    assert api("anna", "GET", "/status")["can_analyze"] is False and "destination" not in api("anna", "GET", "/status")
    request = {k: v for k, v in body().items() if k != "case_id"}
    api("anna", "POST", "/analyses", 403, **request)
    for path, method in (("/settings", "PUT"), ("/server", "DELETE"), (f"/skills/{skills.MALWARE}/restore", "POST"), ("/check", "POST")):
        api("anna", method, path, 403, **({"analysts": True} if method == "PUT" else {}))
    assert api("admin", "PUT", "/settings", analysts=True)["analysts"] is True
    assert finish(api("anna", "POST", "/analyses", **request), ANNA)["status"] == "completed"


def test_a_disabled_integration_answers_and_starts_nothing(api, world):
    ready(world)
    api("admin", "PUT", "/settings", enabled=False)
    out = api("anna", "GET", "/status")
    assert out["state"] == "disabled" and not out["can_run"]
    assert {row["state"] for row in api("anna", "GET", "/capabilities")["levels"]} == {"unavailable", "unsupported"}
    api("anna", "POST", "/analyses", 409, **{k: v for k, v in body().items() if k != "case_id"})
    assert world.log("runs.log") == []


def test_the_estimate_and_the_disclosure_come_before_the_approval(api, world):
    ready(world)
    found = api("anna", "POST", "/evidence", **{k: v for k, v in body().items() if k not in ("refs", "approved")})
    chosen = body()
    shown = api("anna", "POST", "/preview", **{k: v for k, v in chosen.items() if k != "approved"})
    rows = [i for g in found["groups"] for i in g["items"] if i["default"]]
    estimate = found["size"]["fixed"] + sum(i["chars"] + found["size"]["per_item"] for i in rows)
    assert shown["tokens"] == round((shown["chars"] + 5000) / found["size"]["per_token"], -2) and 0.9 < estimate / (shown["chars"] + 5000) < 1.15
    assert [row["where"] for row in api("anna", "GET", "/status")["retention"]] == ["Hermes on this computer", "Model provider", "MANTIS"]
    world.mode("keeps")
    run = finish(analysis.start(chosen, ANNA), ANNA)
    assert run["status"] == "completed" and run["cleanup"] == "failed"


# ---- Hermes API server -----------------------------------------------------
def test_an_analysis_through_a_server(server):
    assert hermes.status()["state"] == "unverified" and hermes.status()["version"] == "1.1.2"
    run = finish(analysis.start(body(), ANNA), ANNA)
    assert (run["status"], run["provider"], run["model"], run["connection"]) == ("completed", "custom", "server-model", "server")
    call, = server.posts()
    assert call[2]["Idempotency-Key"] == run["run_id"] and "MANTIS-MWA-1.0.0-T8VN" in call[3]["instructions"] and "beacon_loop" in call[3]["input"]
    assert [s["delivery"] for s in run["skills"]] == ["request", "request"] and server.deleted == ["run_0"]
    assert run["usage"] == {"input": 3000, "output": 400, "cost_usd": 0.021} and run["cleanup"] == "done"
    assert KEY not in json.dumps([run, runs.result(run["run_id"], ANNA), hermes.status()]) and hermes.status()["state"] == "available"


def test_the_key_is_encrypted_and_never_returned(server, api, world):
    everything = b"".join(p.read_bytes() for p in world.folder.rglob("*") if p.is_file())
    assert KEY.encode() not in everything
    with open(storage.get_db_path(), "rb") as file:
        assert KEY.encode() not in file.read()
    shown = api("admin", "GET", "/status")
    assert shown["server"]["has_key"] is True and KEY not in json.dumps(shown)
    assert "server" not in api("anna", "GET", "/status")
    with pytest.raises(ValueError):  # another address must not get the saved key
        hermes.save_settings(server={"url": "http://127.0.0.1:1", "key": ""})
    api("admin", "DELETE", "/server")
    assert hermes.server_key() == "" and hermes.status()["state"] == "configuration_required"


def test_a_server_without_a_usable_answer(server, monkeypatch):
    def state():
        out = hermes.check()
        return out["state"], out["problem"], out["text"]
    server.key = "changed"
    assert state()[:2] == ("configuration_required", "key_rejected")
    server.key = KEY
    server.toolsets = [{"name": "terminal", "enabled": True, "tools": ["terminal"]}]
    found = state()
    assert found[:2] == ("configuration_required", "tools_enabled") and "platform_toolsets" in found[2]
    for odd in ([5], [{"name": "x"}], [{"tools": ["a"]}]):
        server.toolsets = odd
        assert state()[1] == "tools_enabled"  # unreadable counts as enabled
    server.toolsets = []
    server.features["runs_idempotency"] = False
    assert state()[0] == "incompatible"
    server.features = "yes"
    assert state()[0] == "incompatible"
    server.redirect = True
    assert state()[0] == "unavailable" and not any(call[1] == "/" for call in server.calls)
    server.close()
    monkeypatch.setattr(remote, "CONNECT_S", 1)
    assert state()[0] == "unavailable"
    with pytest.raises(hermes.HermesError):
        analysis.start({**body(), "approved": hermes.destination()}, ANNA)


@pytest.mark.parametrize("tool", (True, "late"))
def test_a_tool_on_the_server_ends_the_run(server, tool):
    server.tool = tool
    run = finish(analysis.start(body(), ANNA), ANNA)
    assert (run["status"], run["error"]["code"]) == ("failed", "tool_use_blocked")
    assert server.runs["run_0"]["status"] in ("cancelled", "completed") and any(call[1].endswith("/stop") for call in server.calls)


def test_tools_that_were_enabled_after_the_check_stop_the_run_before_it_is_sent(server):
    server.toolsets = [{"name": "terminal", "enabled": True, "tools": ["terminal"]}]
    assert finish(analysis.start(body(), ANNA), ANNA)["error"]["code"] == "tools_enabled" and server.posts() == []


def test_a_lost_answer_does_not_start_a_second_run(server):
    server.lose = 1
    assert finish(analysis.start(body(), ANNA), ANNA)["status"] == "completed"
    assert len(server.posts()) == 2 and len(server.runs) == 1
    server.lose = 9
    run = finish(analysis.start({**body(), "again": True}, ANNA), ANNA)
    assert (run["status"], run["error"]["code"]) == ("unavailable", "status_uncertain") and len(server.runs) == 2
    server.lose = 0
    before = len(server.posts())
    time.sleep(0.5)
    assert len(server.posts()) == before  # nothing is sent again by itself
    with pytest.raises(analysis.Repeated, match="lost its connection"):
        analysis.start(body(), ANNA)


def test_a_server_that_disappears_during_a_run(server, monkeypatch):
    server.hold = True
    monkeypatch.setattr(remote, "LOST_AFTER_S", 0.5)
    monkeypatch.setattr(remote, "CONNECT_S", 0.5)
    run = analysis.start(body(), ANNA)
    wait_for(lambda: server.runs)
    server.http.RequestHandlerClass.handle_any = None
    for name in ("do_GET", "do_POST", "do_DELETE"):
        setattr(server.http.RequestHandlerClass, name, lambda self: self.connection.close())
    end = finish(run, ANNA)
    assert (end["status"], end["error"]["code"]) == ("unavailable", "status_uncertain") and "did not confirm" in end["error"]["message"]


def test_cancel_and_timeout_stop_the_work_on_the_server(server, monkeypatch):
    server.hold = True
    run = analysis.start(body(), ANNA)
    wait_for(lambda: server.runs)
    runs.cancel(run["run_id"], ANNA)
    assert finish(run, ANNA)["status"] == "cancelled" and server.runs["run_0"]["status"] == "cancelled"
    wait_for(lambda: server.deleted == ["run_0"])  # the clean-up follows the end of the run
    monkeypatch.setattr(analysis, "TIMEOUT_S", 1)
    late = finish(analysis.start(body(), ANNA), ANNA)
    assert (late["status"], late["error"]["code"]) == ("failed", "timeout") and server.runs["run_1"]["status"] == "cancelled"


def test_a_run_cancelled_before_its_first_status_leaves_no_conversation(server):
    """QA-068: MANTIS did not know the session yet, so the conversation with the evidence stayed on the server."""
    server.hold = True
    client, cancel, info = remote.Client(server.url, KEY), threading.Event(), {}
    with pytest.raises(hermes.HermesError, match="cancelled"):
        remote.run_prompt(client, "Synthetic question", "", run_key="qa-068", cancel=cancel, progress=lambda state: cancel.set(), timeout_s=30, info=info)
    assert server.runs["run_0"]["status"] == "cancelled" and remote.forget(client, info["session_id"]) and server.deleted == ["run_0"]


def test_a_failure_on_the_server_shows_no_provider_text(server):
    server.fail = "HTTP 401 invalid key sk-live-SECRET1234567890abcdef at https://internal.example"
    run = finish(analysis.start(body(), ANNA), ANNA)
    assert run["error"]["code"] == "login_rejected" and "SECRET" not in json.dumps(run) and "internal.example" not in json.dumps(run)


@pytest.mark.parametrize("url,http,ok", (("http://127.0.0.1:8642", False, True), ("http://localhost:8642/", False, True), ("http://[::1]:8642", False, True), ("http://10.1.2.3:8642", False, False), ("http://10.1.2.3:8642", True, True),
                                         ("https://10.1.2.3", False, True), ("http://8.8.8.8", True, False), ("http://169.254.169.254", True, False), ("https://169.254.169.254", True, False), ("http://0.0.0.0:1", True, False),
                                         ("https://u:p@10.1.2.3", True, False), ("https://10.1.2.3/v1/../x", True, False), ("https://10.1.2.3?a=1", True, False), ("ftp://10.1.2.3", True, False), ("file:///etc/passwd", True, False),
                                         ("http://127.0.0.1:99999", True, False), ("", True, False), ("http://127.0.0.1 .example", True, False)))
def test_addresses(url, http, ok):
    if ok:
        assert remote.validate_url(url, http) == url.rstrip("/")
    else:
        with pytest.raises(ValueError):
            remote.validate_url(url, http)
