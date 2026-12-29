"""The optional Hermes integration against a stand-in program. No test starts a real Hermes or contacts a model."""
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest
import yaml
from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

import hermes_connector as hermes
import hermes_runs as runs
from routers.agentic_routes import build_router

# Behaves like `hermes` for the commands that MANTIS uses. mode.txt in the Hermes home selects the behavior.
FAKE = r'''
import json, os, sys, time
from pathlib import Path
home, args = Path(os.environ["HERMES_HOME"]), sys.argv[1:]
mode = (home.parent / "mode.txt").read_text()
def log(name, value):
    with open(home.parent / name, "a", encoding="utf-8") as f: f.write(json.dumps(value) + "\n")
log("calls.log", args)
if args == ["--version"]:
    if mode == "crash": sys.exit(3)
    print("Hermes Agent v0.9.0 · stable" if mode == "old" else "Something else" if mode == "foreign" else "Hermes Agent v1.1.2 · stable"); sys.exit()
if "--help" in args:
    if args[0] == "gateway": print("--yes"); sys.exit()
    print("--skills --query-file --toolsets --ignore-rules --max-turns --source" + ("" if mode == "old" else " --format {text,stream-json}")); sys.exit()
if args[:2] == ["gateway", "stop"]: sys.exit(1 if mode == "slow_stuck" else 0)
if args[:2] == ["skills", "list"]:
    print("┌──────┬──────┐\n│ Name │ Category │ Source │")
    for path in sorted((home / "skills").glob("*/SKILL.md")): print(f"│ {path.parent.name} │  │ local │ local │ enabled │")
    sys.exit()
if args[:2] == ["sessions", "list"]:
    print("Preview   Src   ID\n────────────────────────────")
    if (home.parent / "session.txt").exists(): print("MANTIS analysis   lab   1m ago   tool   local-" + "ab" * 32)
    sys.exit()
if args[:2] == ["sessions", "delete"]:
    if mode == "keeps" or mode == "lost_turn" and not (home.parent / "discarded.txt").exists(): sys.exit(1)
    (home.parent / "session.txt").unlink(); sys.exit()
if args[:2] == ["sessions", "discard"]:
    if "--yes" not in args or mode == "keeps": sys.exit(1)
    (home.parent / "discarded.txt").write_text("x")
if args[0] == "sessions": sys.exit()
(home.parent / "session.txt").write_text("stored")
prompt = sys.stdin.read()
log("runs.log", {"args": args, "env": dict(os.environ), "cwd": os.getcwd(), "files": os.listdir(), "prompt": prompt})
def out(**event): print(json.dumps(event), flush=True)
def end(text, code=0, **more): out(type="result", session_id="s", exit_code=code, text=text, **more); sys.exit(code)
out(type="system", subtype="init")
for name in [args[n + 1] for n, part in enumerate(args) if part == "--skills"]:
    if mode == "no_skill" or not list((home / "skills").glob(f"**/{name}/SKILL.md")): end("", 1, error="unknown_skill")
if (home.parent / "answer.txt").exists():
    if mode.startswith("slow"): time.sleep(60)
    end((home.parent / "answer.txt").read_text(encoding="utf-8").replace("{run_id}", prompt.split('run_id: exactly "')[1].split('"')[0]))
run_id = prompt.split('run_id: exactly "')[1].split('"')[0]
answer = {"run_id": run_id, "document_id": "PLANTS-001", "title": "OFFICE PLANT REGISTER", "total_pots": 9, "plants": [
    {"name": "Fern", "place": "reception", "pots": 3}, {"name": "Aloe", "place": "kitchen", "pots": 2}, {"name": "Ivy", "place": "meeting room", "pots": 4}]}
if mode.startswith("slow"): time.sleep(60)
if mode == "tool": out(type="tool_use", name="terminal"); time.sleep(60)
if mode == "flood": print("x" * 1_200_000, flush=True); time.sleep(60)
if mode == "silent": sys.exit(0)
if mode == "garbage": print("not json\n[1]\n\"text\""); sys.exit(0)
if mode == "login": end("", 1, error="HTTP 401 invalid key sk-live-SECRET1234567890abcdef at https://internal.example/v1")
if mode == "limit": end("", 1, error="HTTP 429 rate limit")
if mode == "busy": end("", 1, error="HTTP 503: overloaded")
if mode == "error": end("", 1, error="boom C:/Users/somebody/private")
if mode == "prose": end("Sure! Here are your plants.")
if mode == "empty": end(" ")
if mode == "facts": answer["total_pots"] = 10
if mode == "bool": answer["plants"][0]["pots"] = 3.0
if mode == "extra": answer["note"] = "<script>alert(1)</script>"
if mode == "other_run": answer["run_id"] = "hr_0000000000000000"
if mode == "quick_then_wait": time.sleep(1.5)
text = json.dumps(answer)
out(type="text", text=text)
end("```json\n" + text + "\n```" if mode == "fenced" else text, tokens={"input": 812, "output": 96, "total": 908, "cache_read": 0, "cache_write": 0})
'''
ADMIN = {"id": "a1", "username": "admin", "role": "admin"}
ANNA, BEN = ({"id": "u1", "username": "anna", "role": "analyst"}, {"id": "u2", "username": "ben", "role": "analyst"})


class Fake:
    def __init__(self, folder: Path):
        self.folder, self.program = folder, folder / ("hermes.exe" if os.name == "nt" else "hermes")

    def mode(self, name):
        (self.folder / "mode.txt").write_text(name)

    def log(self, name):
        path = self.folder / name
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()] if path.exists() else []

    def configure(self, **model):
        path = self.folder / "home" / "config.yaml"
        config = yaml.safe_load(path.read_text()) if path.exists() else {}
        path.parent.mkdir(exist_ok=True)
        path.write_text(yaml.safe_dump({**config, "model": model or {"provider": "custom", "default": "test-model", "api_key": "sk-home-SECRET1234567890"}}))

    def ready(self):
        hermes.check()
        self.configure()
        assert hermes.status()["state"] == "unverified"


@pytest.fixture
def fake(tmp_path, monkeypatch):
    script = tmp_path / "fake_hermes.py"
    script.write_text(FAKE, encoding="utf-8")
    monkeypatch.setenv("PYTHONUTF8", "1")
    it = Fake(tmp_path)
    it.program.write_text("stand-in")
    it.program.chmod(0o755)
    it.mode("ok")
    monkeypatch.setattr(hermes, "DATA_DIR", tmp_path)
    monkeypatch.setattr(hermes, "_argv", lambda program, *args: [sys.executable, str(script), *args])
    monkeypatch.delenv("MANTIS_HERMES_HOME", raising=False)
    monkeypatch.setenv("PATH", str(tmp_path) + os.pathsep + os.environ.get("PATH", ""))
    yield it
    runs.cancel_all(wait_s=20)
    assert not runs._CANCEL


def finish(run, user=ADMIN, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        now = runs.get(run["run_id"], user)
        if now["status"] not in runs.ACTIVE and run["run_id"] not in runs._CANCEL:
            return now
        time.sleep(0.05)
    raise AssertionError(f"still {now['status']}")


def wait_for(condition, seconds=15):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.05)


# ---- Discovery -------------------------------------------------------------
def test_without_hermes_nothing_is_started_or_written(fake, monkeypatch):
    monkeypatch.setenv("PATH", "")
    state = hermes.status()
    assert (state["state"], state["installed"], state["can_run"]) == ("not_installed", False, False)
    assert hermes.check()["state"] == "not_installed"
    assert fake.log("calls.log") == [] and not (fake.folder / "home").exists()
    with pytest.raises(hermes.HermesError) as error:
        runs.start(ADMIN)
    assert error.value.code == "not_installed"


def test_states_from_detected_to_available(fake):
    assert hermes.status()["state"] == "detected"
    assert fake.log("calls.log") == []  # looking at the state starts no process
    assert hermes.check()["state"] == "configuration_required"
    assert fake.log("runs.log") == []  # a check contacts no model
    fake.configure()
    state = hermes.status()
    assert (state["state"], state["version"], state["provider"], state["model"]) == ("unverified", "1.1.2", "custom", "test-model")
    assert finish(runs.start(ADMIN))["status"] == "completed"
    assert hermes.status()["state"] == "available"
    fake.configure(provider="custom", default="another-model")
    assert hermes.status()["state"] == "unverified"  # the test was for another model
    fake.program.write_text("a new version of the program")
    assert hermes.status()["state"] == "detected"


@pytest.mark.parametrize("mode,state", [("old", "incompatible"), ("foreign", "incompatible"), ("crash", "unavailable")])
def test_unusable_installations(fake, mode, state):
    fake.mode(mode)
    result = hermes.check()
    assert (result["state"], result["can_run"]) == (state, False)
    if mode == "old":
        assert "--format" in result["text"]


def test_a_program_that_hangs_is_unavailable(fake, monkeypatch):
    def hang(*args, **kwargs):
        raise hermes.subprocess.TimeoutExpired("hermes", 1)
    monkeypatch.setattr(hermes, "_call", hang)
    assert hermes.check()["state"] == "unavailable"


def test_the_current_folder_is_not_searched(fake, monkeypatch):
    monkeypatch.chdir(fake.folder)
    monkeypatch.setenv("PATH", "." + os.pathsep + "")
    assert hermes.find_program() == ""


@pytest.mark.parametrize("model", [{"provider": "auto", "default": "m"}, {"provider": "custom"}, {"default": "m"}, {"provider": " ", "default": "m"}, {"provider": ["x"], "default": "m"}])
def test_a_model_must_be_named(fake, model):
    hermes.check()
    fake.configure(**model)
    assert hermes.status()["state"] == "configuration_required"


@pytest.mark.parametrize("text", ["model: [", "- a\n- b", "\x00"])
def test_a_broken_configuration_is_reported_and_kept(fake, text):
    hermes.check()
    path = fake.folder / "home" / "config.yaml"
    path.write_text(text)
    state = hermes.status()
    assert state["state"] == "configuration_required" and "config.yaml" in state["text"]
    with pytest.raises(hermes.HermesError):
        hermes.check()
    assert path.read_text() == text


def test_paths_are_validated(fake, tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    for path in ("hermes", str(tmp_path / "missing" / fake.program.name), str(fake.folder / "fake_hermes.py"), str(tmp_path / "hermes.cmd")):
        with pytest.raises(ValueError):
            hermes.save_settings(path=path)
    copy = other / fake.program.name
    copy.write_text("x")
    copy.chmod(0o755)
    hermes.check()
    hermes.save_settings(path=f'"{copy}"')
    assert hermes.status()["path"] == str(copy) and hermes.status()["state"] == "detected"
    copy.unlink()
    assert hermes.status()["state"] == "not_installed" and "saved path" in hermes.status()["text"]
    hermes.save_settings(path="")
    assert hermes.status()["installed"]


# ---- Boundaries ------------------------------------------------------------
@pytest.mark.parametrize("inside", ["", "profiles/mantis", ".."])
def test_a_personal_home_is_refused(fake, monkeypatch, inside):
    personal = Path.home() / ".hermes"
    monkeypatch.setenv("MANTIS_HERMES_HOME", str(personal / inside))
    with pytest.raises(hermes.HermesError):
        hermes.prepare_home()
    state = hermes.status()
    assert not state["can_run"] and state["home"] == "" and state["setup_command"] == ""


def test_restrictions_come_back_before_a_run_and_the_model_stays(fake):
    fake.ready()
    path = fake.folder / "home" / "config.yaml"
    config = yaml.safe_load(path.read_text())
    config["agent"] = {"disabled_toolsets": [], "other": 1, "api_max_retries": 3, "auto_recovery_cycles": 5}
    config["hooks_auto_accept"] = True
    path.write_text(yaml.safe_dump(config))
    assert finish(runs.start(ADMIN))["status"] == "completed"
    now = yaml.safe_load(path.read_text())
    assert "terminal" in now["agent"]["disabled_toolsets"] and now["agent"]["other"] == 1 and now["hooks_auto_accept"] is False
    assert (now["agent"]["api_max_retries"], now["agent"]["auto_recovery_cycles"], now["agent"]["offline_wait_minutes"]) == (1, 0, 0)  # evidence is sent once
    assert now["model"]["default"] == "test-model" and now["model"]["api_key"]


def test_hermes_gets_no_tools_no_files_and_no_keys(fake, monkeypatch):
    for name in ("VT_API_KEY", "OPENAI_API_KEY", "MANTIS_SECRET_KEY", "ANTHROPIC_API_KEY", "HERMES_PROFILE", "HERMES_YOLO_MODE"):
        monkeypatch.setenv(name, "sk-env-SECRET1234567890")
    fake.ready()
    assert finish(runs.start(ADMIN))["status"] == "completed"
    seen, = fake.log("runs.log")
    args = seen["args"]
    assert args[args.index("--toolsets") + 1] == hermes.NO_TOOLS and "--ignore-rules" in args
    assert not {"-z", "--oneshot", "--yolo", "--profile", "--accept-hooks"} & set(args)
    assert "SECRET" not in json.dumps(seen) and seen["env"]["HERMES_HOME"] == str(fake.folder / "home")
    assert not {"HERMES_PROFILE", "HERMES_YOLO_MODE"} & set(seen["env"])
    assert seen["files"] == [] and not os.path.exists(seen["cwd"])
    assert "PLANTS-001" in seen["prompt"] and "PLANTS-001" not in json.dumps(args)


def test_no_key_is_shown_or_stored_by_mantis(fake):
    fake.ready()
    run = finish(runs.start(ADMIN))
    shown = json.dumps([hermes.status(), run, runs.result(run["run_id"], ADMIN)])
    stored = "".join(p.read_text(encoding="utf-8") for p in [fake.folder / "settings.json", *(fake.folder / "runs").iterdir()])
    assert "SECRET" not in shown + stored


# ---- Lifecycle -------------------------------------------------------------
def test_a_result_is_checked_saved_and_opened_again(fake):
    fake.ready()
    run = finish(runs.start(ADMIN))
    assert [e["stage"] for e in run["events"]] == list(runs.STAGES)
    result = runs.result(run["run_id"], ADMIN)
    assert result["result"] == runs.EXPECTED and result["run_id"] == run["run_id"]
    assert runs.recent(ADMIN)[0] == run and "owner_id" not in run
    path = runs._path(run["run_id"]).with_suffix(".result.json")
    path.write_text(path.read_text().replace("Fern", "Oak"))
    with pytest.raises(hermes.HermesError) as error:
        runs.result(run["run_id"], ADMIN)
    assert error.value.code == "result_changed"


@pytest.mark.parametrize("mode,cleanup", (("ok", "done"), ("lost_turn", "done"), ("keeps", "failed"), ("login", "done")))
def test_the_end_of_the_conversation_is_recorded(fake, mode, cleanup):
    fake.ready()
    fake.mode(mode)
    run = finish(runs.start(ADMIN))
    assert run["cleanup"] == cleanup
    assert run.get("usage", {}) == ({} if mode == "login" else {"input": 812, "output": 96})  # a zero is no measurement


def test_an_interrupted_clean_up_is_not_reported_as_done(fake):
    fake.ready()
    run = finish(runs.start(ADMIN))
    runs._change(run["run_id"], cleanup="pending")
    assert runs.get(run["run_id"], ADMIN)["cleanup"] == "unknown"


@pytest.mark.parametrize("value,usage", ((None, {}), ({"input": True, "output": -4, "total": "9"}, {}), ({"input_tokens": 5, "output_tokens": 2.0, "estimated_cost_usd": 0.0123}, {"input": 5, "output": 2, "cost_usd": 0.0123}),
                                         ({"actual_cost_usd": 0.5, "estimated_cost_usd": 0.4}, {"cost_usd": 0.5})))
def test_reported_usage(value, usage):
    assert hermes.usage_of(value) == usage


def test_what_stays_is_said_for_the_selected_connection(fake):
    local = {row["where"]: row["text"] for row in hermes.retention()}
    assert set(local) == {"Hermes on this computer", "Model provider", "MANTIS"} and "no secure deletion" in local["Hermes on this computer"]
    hermes.save_settings(connection="server", server={"url": "http://127.0.0.1:8642", "key": "k" * 20, "system": ""})
    server = {row["where"]: row["text"] for row in hermes.retention()}
    assert "24 hours" in server["Hermes server"] and "cannot check" in server["Hermes server"]


def test_a_code_block_around_the_answer_is_accepted(fake):
    fake.ready()
    fake.mode("fenced")
    assert finish(runs.start(ADMIN))["status"] == "completed"


@pytest.mark.parametrize("mode,code", [("prose", "malformed_answer"), ("extra", "malformed_answer"), ("facts", "wrong_facts"), ("bool", "wrong_facts"), ("other_run", "wrong_run"),
                                       ("empty", "empty_answer"), ("silent", "malformed_output"), ("garbage", "malformed_output"), ("flood", "output_too_large"),
                                       ("tool", "tool_use_blocked"), ("login", "login_rejected"), ("limit", "limit_reached"), ("busy", "provider_unavailable"), ("error", "run_failed")])
def test_failures_are_reported_without_the_text_of_hermes_and_a_new_run_works(fake, mode, code):
    fake.ready()
    fake.mode(mode)
    run = finish(runs.start(ADMIN))
    assert (run["status"], run["error"]["code"]) == ("failed", code)
    record = runs._path(run["run_id"]).read_text(encoding="utf-8")
    assert not any(word in record for word in ("SECRET", "internal.example", "somebody", "<script>", "Sure!"))
    with pytest.raises(KeyError):
        runs.result(run["run_id"], ADMIN)
    assert hermes.status()["state"] == "execution_failure" and hermes.status()["text"] == run["error"]["message"]
    fake.mode("ok")
    assert finish(runs.start(ADMIN))["status"] == "completed"
    assert hermes.status()["state"] == "available"


def test_a_late_run_ends_and_stops_the_gateway(fake, monkeypatch):
    monkeypatch.setattr(hermes, "RUN_TIMEOUT_S", 2)
    fake.ready()
    fake.mode("slow")
    run = finish(runs.start(ADMIN))
    assert (run["status"], run["error"]["code"]) == ("failed", "timeout")
    assert ["gateway", "stop", "--yes"] in fake.log("calls.log") and "may continue" not in run["error"]["message"]


@pytest.mark.parametrize("mode", ["slow", "slow_stuck"])
def test_cancel_stops_the_process_and_the_gateway(fake, mode):
    fake.ready()
    fake.mode(mode)
    run = runs.start(ADMIN)
    wait_for(lambda: fake.log("runs.log"))
    assert runs.cancel(run["run_id"], ADMIN)["status"] == "cancelling"
    done = finish(run)
    assert done["status"] == "cancelled" and done["duration_s"] < 20
    assert ["gateway", "stop", "--yes"] in fake.log("calls.log")
    assert ("may continue" in done["error"]["message"]) is (mode == "slow_stuck")
    assert hermes.status()["state"] == "unverified"  # cancelling says nothing about the connection
    assert runs.cancel(run["run_id"], ADMIN)["status"] == "cancelled"


def test_runs_wait_for_each_other_and_an_account_has_one(fake):
    fake.ready()
    fake.mode("slow")
    first = runs.start(ANNA)
    wait_for(lambda: fake.log("runs.log"))
    second = runs.start(BEN)
    with pytest.raises(hermes.HermesError) as error:
        runs.start(ANNA)
    assert error.value.code == "busy"
    time.sleep(0.5)
    assert runs.get(second["run_id"], BEN)["status"] == "queued" and len(fake.log("runs.log")) == 1
    runs.cancel(second["run_id"], BEN)
    assert finish(second, BEN)["status"] == "cancelled" and len(fake.log("runs.log")) == 1
    assert runs.get(first["run_id"], ANNA)["status"] == "running"  # not affected
    fake.mode("ok")
    third = runs.start(BEN)
    runs.cancel(first["run_id"], ANNA)
    assert finish(third, BEN)["status"] == "completed"


def test_turning_off_blocks_runs_and_checks(fake):
    fake.ready()
    hermes.save_settings(enabled=False)
    assert hermes.status()["state"] == "disabled"
    for call in (lambda: runs.start(ADMIN), hermes.check):
        with pytest.raises(hermes.HermesError) as error:
            call()
        assert error.value.code == "disabled"
    hermes.save_settings(enabled=True)
    assert hermes.status()["state"] == "unverified"


def test_a_run_of_an_ended_mantis_is_marked(fake):
    fake.ready()
    run = finish(runs.start(ADMIN))
    path = runs._path(run["run_id"])
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "status": "running"}), encoding="utf-8")
    assert runs.get(run["run_id"], ADMIN)["status"] == "interrupted"
    assert finish(runs.start(ADMIN))["status"] == "completed"  # does not block a new one


def test_old_runs_are_removed_with_their_results(fake, monkeypatch):
    monkeypatch.setattr(runs, "KEEP_PER_OWNER", 2)
    fake.ready()
    other = finish(runs.start(BEN), BEN)
    mine = [finish(runs.start(ANNA), ANNA)["run_id"] for _ in range(4)]
    kept = {r["run_id"] for r in runs.recent(ANNA)}
    assert mine[0] not in kept and mine[-1] in kept and not runs._path(mine[0]).with_suffix(".result.json").exists()
    assert runs.get(other["run_id"], BEN)["status"] == "completed"


def test_damaged_records_do_not_break_the_list(fake):
    fake.ready()
    run = finish(runs.start(ADMIN))
    (fake.folder / "runs" / "hr_00000000000000aa.json").write_text("{")
    (fake.folder / "runs" / "hr_wrong.json").write_text("{}")
    assert [r["run_id"] for r in runs.recent(ADMIN)] == [run["run_id"]]


# ---- Routes ----------------------------------------------------------------
@pytest.fixture
def api(fake):
    users = {"admin": ADMIN, "anna": ANNA, "ben": BEN}

    def current(x_user: str = Header("")):
        if x_user not in users:
            raise HTTPException(401)
        return users[x_user]

    def admin(user: dict = Depends(current)):
        if user["role"] != "admin":
            raise HTTPException(403)
        return user

    app = FastAPI()
    app.include_router(build_router(current, admin))
    client = TestClient(app)
    return lambda method, path, user="", **kw: client.request(method, f"/api/agentic/hermes/{path}", headers={"x-user": user}, **kw)


def test_routes_need_an_account_and_changes_an_administrator(api, fake):
    run = "runs/hr_00000000000000aa"
    changes = [("PUT", "settings"), ("POST", "check"), ("POST", "runs")]
    for method, path in [*changes, ("GET", "status"), ("GET", "runs"), ("GET", run), ("GET", f"{run}/result"), ("POST", f"{run}/cancel")]:
        assert api(method, path, json={}).status_code == 401, path
    for method, path in changes:
        assert api(method, path, "anna", json={}).status_code == 403, path
    assert fake.log("calls.log") == []


def test_analysts_see_the_state_without_folders(api, fake):
    fake.ready()
    shown = api("GET", "status", "anna").json()
    assert shown["state"] == "unverified" and not shown["can_manage"] and not {"path", "home", "setup_command", "custom_path"} & set(shown)
    assert str(fake.folder) not in json.dumps(shown)
    assert "config.yaml" not in json.dumps(shown) and api("GET", "status", "admin").json()["home"]


def test_runs_belong_to_their_account(api, fake):
    fake.ready()
    run = finish(runs.start(ANNA), ANNA)
    path = f"runs/{run['run_id']}"
    unknown = api("GET", "runs/hr_00000000000000aa", "ben")
    for method, target in (("GET", path), ("GET", f"{path}/result"), ("POST", f"{path}/cancel")):
        answer = api(method, target, "ben")
        assert (answer.status_code, answer.json()) == (404, unknown.json())
        assert api(method, target, "anna").status_code == 200 and api(method, target, "admin").status_code == 200
    assert api("GET", "runs", "ben").json() == {"runs": []} and len(api("GET", "runs", "anna").json()["runs"]) == 1
    for bad in ("runs/..%2f..%2fsettings", "runs/settings", "runs/hr_00000000000000AA", f"{path}.result"):
        assert api("GET", bad, "admin").status_code == 404


def test_the_whole_flow_over_http(api, fake):
    assert api("GET", "status", "admin").json()["state"] == "detected"
    assert api("POST", "runs", "admin").status_code == 409
    assert api("POST", "check", "admin").json()["state"] == "configuration_required"
    fake.configure()
    # Nothing that a request holds reaches Hermes.
    run = api("POST", "runs", "admin", json={"prompt": "INJECTED", "toolsets": "terminal"}).json()
    assert finish(run)["status"] == "completed" and "INJECTED" not in json.dumps(fake.log("runs.log"))
    assert api("GET", f"runs/{run['run_id']}/result", "admin").json()["result"]["total_pots"] == 9
    assert api("PUT", "settings", "admin", json={"path": "relative"}).status_code == 400
    fake.mode("slow")
    run = api("POST", "runs", "admin").json()
    wait_for(lambda: len(fake.log("runs.log")) == 2)
    assert api("PUT", "settings", "admin", json={"enabled": False}).json()["state"] == "disabled"
    assert finish(run)["status"] == "cancelled"
    assert api("POST", "check", "admin").status_code == 409


def test_a_check_runs_once_at_a_time(fake):
    assert hermes._CHECKING.acquire(blocking=False)
    try:
        with pytest.raises(hermes.HermesError) as error:
            hermes.check()
        assert error.value.code == "busy"
    finally:
        hermes._CHECKING.release()
