"""Skills, evidence selection, the check of answers and the capability manifest. No Hermes, no model, no real evidence."""
import json
import re

import pytest

import agentic_contract as contract
import agentic_packet as packet
import binary_lab
import hermes_capabilities as capabilities
import hermes_connector as hermes
import hermes_skills as skills
import malware_db
import ti_cases
from ai_providers import storage
from test_hermes_support import INJECTION, JOB, SHA, attribution_answer, make_case, make_job, malware_answer

ANNA, BEN = ({"id": "u1", "username": "anna", "role": "analyst"}, {"id": "u2", "username": "ben", "role": "analyst"})


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(hermes, "DATA_DIR", tmp_path)
    monkeypatch.delenv("MANTIS_HERMES_HOME", raising=False)
    return tmp_path


@pytest.fixture
def data(tmp_path, monkeypatch):
    for name in ("JOBS_DIR", "OUTPUT_DIR"):
        monkeypatch.setattr(binary_lab, name, tmp_path / name.lower())
    monkeypatch.setattr(ti_cases, "DB", tmp_path / "cases.db")
    ti_cases.init()
    monkeypatch.setattr(ti_cases, "known_techniques", lambda: {"T1547.001": {"id": "T1547.001", "name": "Registry Run Keys"}, "T1071": {"id": "T1071", "name": "Application Layer Protocol"}})
    return tmp_path


def defaults(found):
    return [item["ref"] for item in found["items"] if item["default"]]


def malware_items():
    found = packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)
    return packet.select(found, defaults(found) + [i["ref"] for i in found["items"] if i["kind"] == "import"])


def case_items(case_id):
    found = packet.candidates({"task": "threat_attribution", "case_id": case_id}, ANNA)
    return packet.select(found, defaults(found))


PLAN = {"malware_analysis": {"skills": [{"name": n, "version": "1.0.0", "state": "installed", "sha256": "0" * 64, "delivery": "hermes", "code": c} for n, c in ((skills.STANDARDS, "MANTIS-STD-1.0.0-R4KD"), (skills.MALWARE, "MANTIS-MWA-1.0.0-T8VN"))], "extra": [], "references": []},
        "threat_attribution": {"skills": [{"name": n, "version": "1.0.0", "state": "installed", "sha256": "0" * 64, "delivery": "hermes", "code": c} for n, c in ((skills.STANDARDS, "MANTIS-STD-1.0.0-R4KD"), (skills.ATTRIBUTION, "MANTIS-ATT-1.1.0-Q7NF"))], "extra": [], "references": []}}


def checked(task, answer, items):
    return contract.check_answer(task, answer if isinstance(answer, str) else json.dumps(answer), "hr_1", items, PLAN[task])


# ---- Skills ----------------------------------------------------------------
def test_the_skills_are_portable_and_complete():
    for name in skills.NAMES:
        folder = skills.SOURCE / name
        found = skills.describe(folder)
        assert found["name"] == name and found["code"] and re.fullmatch(r"\d+\.\d+\.\d+", found["version"]) and found["version"] in found["code"]
        body = (folder / "SKILL.md").read_text(encoding="utf-8")
        assert len(body) < 4000
        named, present = set(re.findall(r"references/([a-z-]+\.md)", body)), {p.name for p in (folder / "references").iterdir()}
        assert named == present
        everything = "".join(p.read_text(encoding="utf-8") for p in folder.rglob("*.md"))
        assert not re.search(r"/root/|/opt/|/home/|[A-Z]:\\\\|/usr/bin|#!/", everything, re.I)


def test_skills_are_installed_updated_and_never_overwritten(home, monkeypatch):
    assert {row["state"] for row in skills.states()} == {"missing"}
    assert {row["state"] for row in skills.install()} == {"installed"}
    file = skills.folder_of(skills.MALWARE) / "SKILL.md"
    file.write_text(file.read_text(encoding="utf-8") + "\nMy own rule.\n", encoding="utf-8")
    assert skills.state_of(skills.MALWARE) == "modified"
    skills.install()
    assert "My own rule." in file.read_text(encoding="utf-8")
    skills.install(skills.MALWARE)
    assert "My own rule." not in file.read_text(encoding="utf-8")
    kept, = (home / "skill-backups").iterdir()
    assert "My own rule." in (kept / "SKILL.md").read_text(encoding="utf-8")
    with pytest.raises(KeyError):
        skills.install("../../x")


def test_an_unchanged_old_version_is_updated(home):
    skills.install()
    folder = skills.folder_of(skills.STANDARDS)
    (folder / "references" / "old.md").write_text("old", encoding="utf-8")
    receipt = json.loads((home / "skills.json").read_text())
    receipt[skills.STANDARDS] = skills._files(folder)
    (home / "skills.json").write_text(json.dumps(receipt))
    assert skills.state_of(skills.STANDARDS) == "outdated"
    skills.install()
    assert skills.state_of(skills.STANDARDS) == "installed" and not (folder / "references" / "old.md").exists()


@pytest.mark.parametrize("text", ["", "no header", "---\nname: [\n---\n", "---\nname: mantis-malware-analysis\ndescription: x\n---\nno code\n", "---\nname: other\ndescription: x\n---\nActivation code: `ABC-1.0.0-ZZZZ`\n"])
def test_an_unusable_skill_is_reported_and_blocks_a_run(home, text):
    skills.install()
    (skills.folder_of(skills.MALWARE) / "SKILL.md").write_text(text, encoding="utf-8")
    assert skills.state_of(skills.MALWARE) == "incompatible"
    with pytest.raises(hermes.HermesError) as error:
        skills.plan("malware_analysis", {"function"}, True)
    assert error.value.code == "skill_unavailable"


def test_only_needed_references_are_attached(home):
    skills.install()
    assert skills.references_for("malware_analysis", {"metadata"}) == []
    assert skills.references_for("malware_analysis", {"function"}) == ["mantis-malware-analysis/references/capability-evidence.md", "mantis-analysis-standards/references/attack-mapping.md"]
    every = {f"{p.parent.parent.name}/references/{p.name}" for p in skills.SOURCE.rglob("references/*.md")}
    used = set(skills.references_for("malware_analysis", packet.GROUPS)) | set(skills.references_for("threat_attribution", packet.GROUPS))
    assert used == every  # no file is dead weight
    with pytest.raises(KeyError):
        skills.text_of("mantis-malware-analysis/../../x", True)


def test_own_skills_are_offered_only_when_hermes_lists_them(home):
    folder = home / "home" / "skills" / "research" / "my-notes"
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text("---\nname: my-notes\ndescription: Mine\n---\nText\n", encoding="utf-8")
    skills.install()
    assert skills.extra() == []
    hermes._save(check={"local_skills": ["my-notes", skills.MALWARE, "gone", "../x", 5]})
    assert [row["name"] for row in skills.extra()] == ["my-notes"]
    assert skills.plan("malware_analysis", {"metadata"}, True, ["my-notes"])["extra"] == [{"name": "my-notes", "delivery": "hermes"}]
    for local, more in ((True, ["gone"]), (False, ["my-notes"])):
        with pytest.raises(hermes.HermesError):
            skills.plan("malware_analysis", {"metadata"}, local, more)


# ---- Evidence --------------------------------------------------------------
def test_a_job_becomes_numbered_evidence_with_its_origin(data):
    make_job()
    items = {item["id"]: item for item in malware_items()}
    assert items["F1"]["title"].startswith("beacon_loop") and items["F2"]["title"].startswith("install_autostart")  # ranked functions first
    assert items["F1"]["origin"] == {"type": "malware_analysis", "job_id": JOB, "sample_index": 0, "sha256": SHA, "address": "0x401200"} and "Ghidra" == items["F1"]["source"]
    assert "http://updates.example.test/status" in items["S1"]["text"] and "RegSetValueExW" in items["I1"]["text"] + items["I2"]["text"]
    assert not any("missing.bin" in item["text"] or str(data) in json.dumps(item) for item in items.values())  # no path of the host


def test_the_packet_leaves_out_repeated_and_leading_text(data):
    make_job()
    folder = next(binary_lab.OUTPUT_DIR.rglob("AI Workspace"))
    code = "/* beacon_loop @ 0x401200 | module 01_network_c2 | Binary Lab */\n#include \"../../headers/omni_types.h\"\n\nint beacon_loop(void)\n{\n    " + " ".join(f"call_{n}(v{n}, {n});" for n in range(40)) + "\n}\n"
    (folder / "src" / "beacon_loop_401200.c").write_text(code, encoding="utf-8")
    (folder / "src" / "helper_401600.c").write_text(code.replace("0x401200", "0x401600"), encoding="utf-8")
    strings = json.loads((folder / "catalog" / "strings.json").read_text())
    strings["strings"] += [{"address": "405000", "value": name, "categories": ["useragent"]} for name in ("WinHttpSendRequest", "winhttp.dll", "ADVAPI32.dll")]
    (folder / "catalog" / "strings.json").write_text(json.dumps(strings))
    found = packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)
    text = json.dumps(found["items"])
    assert "network_c2" not in text and "omni_types" not in text  # a guess of MANTIS is no evidence
    assert not [i for i in found["items"] if i["kind"] == "string" and i["title"].lower() in ("winhttpsendrequest", "winhttp.dll", "advapi32.dll")]
    assert not [i for i in found["items"] if i["kind"] == "indicator"]  # the same address is there as a string
    copy = next(i for i in found["items"] if i["title"].startswith("helper"))
    assert not copy["default"] and copy["detail"].startswith("Repeats beacon_loop")


def test_a_dotnet_sample_offers_its_code_and_strings(data):
    make_job(catalogs=False)
    folder = next(binary_lab.OUTPUT_DIR.rglob("AI Workspace"))
    (folder / "src" / "App").mkdir(parents=True)
    (folder / "src" / "Properties").mkdir()
    (folder / "src" / "App" / "Data.cs").write_text("class Data { int a; }" * 20, encoding="utf-8")
    (folder / "src" / "App" / "Startup.cs").write_text("class Startup { void Check() { Registry.CurrentUser.OpenSubKey(path); } }", encoding="utf-8")
    (folder / "src" / "Properties" / "AssemblyInfo.cs").write_text("[assembly: X]", encoding="utf-8")
    (folder / "catalog" / "strings.json").write_text(json.dumps(["Usage: app <folder>", "ab"]), encoding="utf-8")
    found = packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)
    code = [i for i in found["items"] if i["kind"] == "function"]
    assert [(i["title"], i["source"], i["origin"]["file"]) for i in code] == [("App/Startup.cs", "ILSpy", "App/Startup.cs"), ("App/Data.cs", "ILSpy", "App/Data.cs")]
    assert [i["title"] for i in found["items"] if i["kind"] == "string"] == ["Usage: app <folder>"]


def test_the_preselection_is_bounded_and_keeps_short_facts(data, monkeypatch):
    make_job()
    monkeypatch.setattr(packet, "DEFAULT_CHARS", 700)
    chosen = [i for i in packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)["items"] if i["default"]]
    assert sum(len(i["text"]) for i in chosen) <= 700 and {"metadata", "string"} <= {i["kind"] for i in chosen}


def test_foreign_and_unknown_jobs_look_the_same(data, monkeypatch):
    monkeypatch.setattr(binary_lab.deployment_config, "is_server_mode", lambda: True)
    make_job()
    texts = set()
    for job, user in ((JOB, BEN), ("bl_ffffffffffffffff", ANNA), ("../x", ANNA)):
        with pytest.raises(KeyError) as error:
            packet.candidates({"task": "malware_analysis", "job_id": job, "sample_index": 0}, user)
        texts.add(str(error.value))
    assert len(texts) == 1
    assert packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)["items"]


def test_a_job_without_code_still_works(data):
    make_job(catalogs=False)
    found = packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)
    assert {item["kind"] for item in found["items"]} == {"metadata"} and packet.select(found, defaults(found))


def test_case_evidence_leaves_out_what_may_not_be_sent(data):
    case_id = make_case()
    ti_cases.add_to_case({"case_id": case_id}, "anna", iocs=[{"value": "203.0.113.9", "type": "ip", "tags": ["TLP:RED"]}], evidence=[
        {"kind": "intelligence", "title": "Logins", "source": "Credential Stealer", "record_id": "x", "snapshot": {"password": "hunter2"}},
        {"kind": "article", "title": "An article", "source": "News", "record_id": "a", "snapshot": {"title": "An article", "content_text": "PAID TEXT"}}])
    found = packet.candidates({"task": "threat_attribution", "case_id": case_id}, ANNA)
    sent = json.dumps(found["items"])
    assert not any(word in sent for word in ("hunter2", "PAID TEXT", "Restricted vendor record", "203.0.113.9"))
    assert {row["title"] for row in found["withheld"]} == {"Restricted vendor record", "Logins", "203.0.113.9"}
    assert packet.grouped(found)["withheld_total"] == 3 and "text" not in packet.grouped(found)["groups"][0]["items"][0]


def test_private_and_red_cases_are_refused(data, monkeypatch):
    monkeypatch.setattr(binary_lab.deployment_config, "is_server_mode", lambda: True)
    private, red = make_case(visibility="private"), make_case(name="Red", tags=["tlp:red"])
    with pytest.raises(KeyError):
        packet.candidates({"task": "threat_attribution", "case_id": private}, BEN)
    assert packet.candidates({"task": "threat_attribution", "case_id": private}, ANNA)["items"]
    with pytest.raises(packet.PacketError, match="TLP:RED"):
        packet.candidates({"task": "threat_attribution", "case_id": red}, ANNA)


def test_a_red_sample_is_refused(data, monkeypatch):
    make_job()
    monkeypatch.setattr(malware_db, "get_sample", lambda sha: {"tlp": "red", "tags": []})
    with pytest.raises(packet.PacketError, match="TLP:RED"):
        packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)


def test_a_selection_is_exact_and_bounded(data, monkeypatch):
    make_job()
    found = packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)
    chosen = packet.select(found, ["metadata:facts"], "Look at the loop. key sk-abcdefghijklmnopqrstuvwxyz", "anna")
    assert [item["id"] for item in chosen] == ["M1", "A1"] and "sk-abc" not in chosen[1]["text"]
    for refs, text in (([], "at least one"), (["function:999"], "Load the evidence again")):
        with pytest.raises(packet.PacketError, match=text):
            packet.select(found, refs, "only a note")
    monkeypatch.setattr(packet, "MAX_CHARS", 10)
    with pytest.raises(packet.PacketError, match="At most 10"):
        packet.select(found, ["metadata:facts"])


# ---- Request ---------------------------------------------------------------
@pytest.mark.parametrize("local", (True, False))
def test_the_request_holds_the_evidence_as_data(home, data, local):
    make_job()
    skills.install()
    items = malware_items()
    plan = skills.plan("malware_analysis", {i["kind"] for i in items}, local)
    prompt, instructions = contract.build("malware_analysis", "hr_1", items, plan, local)
    mark = re.search(r"<<<EVIDENCE ([0-9a-f]{16})\n", prompt).group(1)
    block = prompt.split(f"<<<EVIDENCE {mark}\n")[1].split(f"\nEVIDENCE {mark}>>>")[0]
    rows = [json.loads(line) for line in block.splitlines()]
    assert [row["id"] for row in rows] == [item["id"] for item in items]  # a line break in evidence cannot end the block
    usual = re.search(r"A record without a source comes from: ([^\n]+?)\. A record", prompt).group(1)
    assert [row.get("source", usual) for row in rows] == [item["source"] for item in items]
    assert all(row.get("title") or item["title"] in row["text"] or json.dumps(item["title"])[1:-1] in row["text"] for row, item in zip(rows, items))
    assert INJECTION in block and INJECTION not in prompt.replace(block, "")
    codes = [row["code"] for row in plan["skills"]]
    assert not any(code in prompt for code in codes)  # otherwise an answer could copy them without the skill
    assert all(code in instructions for code in codes) is not local
    assert prompt[:90] == contract._OPENING[:90] and len(contract._OPENING) > 80  # Hermes logs the first characters
    other = contract.build("malware_analysis", "hr_1", items, plan, local)[0]
    assert mark not in other


# ---- Answers ---------------------------------------------------------------
def test_a_good_malware_answer_keeps_its_evidence(data):
    make_job()
    out = checked("malware_analysis", malware_answer("hr_1"), malware_items())
    assert [(f["id"], f["basis"], f["can_add"]) for f in out["findings"]][:3] == [("capability-1", "observed", True), ("capability-2", "derived", True), ("behavior-1", "inferred", True)]
    assert out["findings"][-1]["title"] == "T1547.001 Registry Run Keys" and out["warnings"] == [] and all(row["confirmed"] for row in out["skills"])
    assert "code" not in out["skills"][0]


def test_invented_evidence_and_unsupported_claims_are_marked(data):
    make_job()
    answer = malware_answer("hr_1", capabilities=[{"title": "Steals browser logins", "basis": "observed", "evidence": ["F99", "X1"], "explanation": "", "confidence": "high"}, {"title": "No reference", "basis": "observed", "confidence": "high"}, "text", {"basis": "observed"}],
                            indicators=[{"value": "203.0.113.200", "evidence": ["S1"]}, {"value": "hxxp://updates[.]example[.]test/status", "evidence": ["F1"], "type": "url"}],
                            attack=[{"id": "T9999", "evidence": ["F1"]}, {"id": "T1071", "evidence": ["I2"], "confidence": "high", "basis": "observed"}], families=[{"name": "ExampleBot", "evidence": [], "confidence": "high"}])
    out = checked("malware_analysis", answer, malware_items())
    by_title = {f["title"]: f for f in out["findings"]}
    for name in ("Steals browser logins", "No reference", "ExampleBot"):
        assert (by_title[name]["basis"], by_title[name]["confidence"], by_title[name]["can_add"]) == ("unsupported", "low", False)
    assert "203.0.113.200" not in by_title and "T9999" not in json.dumps(out)
    defanged = by_title["hxxp://updates[.]example[.]test/status"]
    assert defanged["evidence"] and defanged["evidence"][0] == "S1" and defanged["confidence"] == ""
    assert by_title["T1071 Application Layer Protocol"]["confidence"] == "low"  # one import alone
    assert any("never sent" in w for w in out["warnings"]) and any("left out" in w for w in out["warnings"])


def test_a_note_is_not_an_observation(data):
    make_job()
    found = packet.candidates({"task": "malware_analysis", "job_id": JOB, "sample_index": 0}, ANNA)
    items = packet.select(found, ["metadata:facts"], "I think it is ransomware", "anna")
    out = checked("malware_analysis", malware_answer("hr_1", capabilities=[{"title": "Encrypts files", "basis": "observed", "evidence": ["A1"], "confidence": "high"}], behavior=[], indicators=[], attack=[]), items)
    assert out["findings"][0]["basis"] == "inferred" and out["findings"][0]["notes"]


@pytest.mark.parametrize("answer", ["", "Sure, here is my analysis.", "[1, 2]", "{\"run_id\": \"hr_1\"", "null", "{" * 5000, json.dumps(malware_answer("hr_2")), json.dumps({"run_id": "hr_1"})])
def test_unusable_answers_give_no_result(data, answer):
    make_job()
    with pytest.raises(contract.AnswerError):
        checked("malware_analysis", answer, malware_items())


def test_an_incomplete_answer_is_shown_as_incomplete(data):
    make_job()
    out = checked("malware_analysis", "Here it is:\n```json\n" + json.dumps({"run_id": "hr_1", "summary": "Short.", "capabilities": "none", "unknowns": [3, None, "x"]}) + "\n```", malware_items())
    assert out["findings"] == [] and out["unknowns"] == ["3", "x"] and out["defensive_steps"] == []
    assert any('no part "behavior"' in w for w in out["warnings"]) and any('"capabilities" could not be read' in w for w in out["warnings"])
    assert any("did not acknowledge" in w for w in out["warnings"]) and not any(row["confirmed"] for row in out["skills"])


def claim(scope="threat_actor", support=("R1", "R2"), **more):
    return {"scope": scope, "subject": "Example Spider", "statement": "It operated the sample.", "support": list(support), "against": [], "explanation": "", "confidence": "high", **more}


def attribution(case_id, *claims, outcome="supported", **more):
    return checked("threat_attribution", attribution_answer("hr_1", claims=list(claims), assessment={"outcome": outcome, "confidence": "high", "explanation": "x"}, **more), case_items(case_id))


@pytest.mark.parametrize("support", (["C1", "C2"], ["T1", "A1"], ["R2"], ["R2", "T1", "A1"], ["R1", "C1"]))
def test_shared_infrastructure_techniques_and_names_do_not_carry_an_actor(data, support):
    out = attribution(make_case(), claim(support=support))
    assert (out["findings"][0]["standing"], out["findings"][0]["confidence"]) == ("insufficient", "low")
    assert out["assessment"]["outcome"] == "insufficient" and out["assessment"]["notes"]


def test_an_actor_needs_separate_sources_and_alternatives(data):
    case_id = make_case()
    good = attribution(case_id, claim())
    assert (good["findings"][0]["standing"], good["assessment"]["outcome"], good["assessment"]["confidence"]) == ("supported", "supported", "high")
    alone = attribution(case_id, claim(), alternatives=[])
    assert alone["findings"][0]["standing"] == "tentative" and alone["assessment"]["outcome"] == "insufficient" and any("no alternative" in w for w in alone["warnings"])
    contested = attribution(case_id, claim(against=["C1", "R2"]))
    assert contested["findings"][0]["confidence"] == "moderate" and contested["assessment"]["confidence"] == "moderate" and any("for and against" in n for n in contested["findings"][0]["notes"])


def reports(case_id, *rows):
    """Adds case evidence and returns its IDs in the packet, in the given order."""
    ti_cases.add_to_case({"case_id": case_id}, "anna", evidence=[{"kind": "reference", "title": title, "source": source, "record_id": title, "url": url, "snapshot": {"text": text}} for title, source, url, text in rows])
    ids = {item["title"]: item["id"] for item in case_items(case_id)}
    return [ids[row[0]] for row in rows]


ORIGINAL = "Example Research saw the group Example Spider use the loader PLANTLOAD against three logistics companies in March 2026 and named the server updates.example.test."


@pytest.mark.parametrize("rows,why", (
    ((("Post one", "News One", "https://one.example.test/a", "According to Example Lab, the group used PLANTLOAD."), ("Post two", "News Two", "https://two.example.test/b", "The findings published by Example Lab name the same group.")), "same cited source"),
    ((("Original", "Example Lab", "https://lab.example.test/report-1", ORIGINAL), ("Copy", "News Two", "https://two.example.test/b", "Update: " + ORIGINAL + " We will follow this.")), "largely the same text"),
    ((("Original", "Example Lab", "https://lab.example.test/report-1", "The group ran PLANTLOAD."), ("Link", "News Two", "https://two.example.test/b", "Read https://lab.example.test/report-1 for the attribution.")), "links to"),
    ((("Original", "Example Lab", "https://lab.example.test/report-1", "The group ran PLANTLOAD."), ("Blog", "A Blog", "https://three.example.test/c", "This post is based on research from Example Lab.")), "cites"),
    ((("Part 1", "Vendor A", "https://www.vendor.example.test/1", "The group ran PLANTLOAD."), ("Part 2", "Vendor A Labs", "https://vendor.example.test/2", "It also rented a server.")), "same website"),
))
def test_repeated_reports_are_one_source(data, rows, why):
    case_id = make_case()
    one, two = reports(case_id, *rows)
    # The model claims two origins. MANTIS sees that they are one, and that counts.
    stated = [{"evidence": [one], "origin": "First observer", "reliability": "B", "credibility": "2"}, {"evidence": [two], "origin": "Second observer", "reliability": "B", "credibility": "2"}]
    out = attribution(case_id, claim(support=[one, two]), claim("campaign", [one, two]), claim("malware_family", [one, two]), sources=stated)
    actor, campaign, family = out["findings"]
    assert (actor["standing"], actor["confidence"], actor["origins"]) == ("insufficient", "low", 1) and why in actor["notes"][0]
    assert (campaign["standing"], campaign["confidence"]) == ("tentative", "moderate") and family["confidence"] == "moderate"
    assert next(g for g in out["origins"] if one in g["evidence"])["evidence"].count(two) == 1


def test_only_known_and_different_origins_confirm_each_other(data):
    case_id = make_case()
    one, two = reports(case_id, ("Lab report", "Example Lab", "https://lab.example.test/1", "We recovered PLANTLOAD from a server that the group rented."), ("Police notice", "Example Police", "https://police.example.test/2", "Seized accounts show who paid for the server."))
    row = lambda name, origin: {"evidence": [name], "origin": origin, "reliability": "B", "credibility": "2"}
    judge = lambda *rows: attribution(case_id, claim(support=[one, two]), sources=list(rows))["findings"][0]
    assert (judge(row(one, "Example Lab"), row(two, "Example Police"))["standing"], judge(row(one, "Example Lab"), row(two, "Example Police"))["origins"]) == ("supported", 2)
    for rows in ((), (row(one, "Example Lab"),), (row(one, "Example Lab"), row(two, "unknown")), (row(one, "Example Lab"), row(two, "Not stated in the text"))):
        assert judge(*rows)["standing"] == "insufficient" and "is not known" in judge(*rows)["notes"][0]
    same = judge(row(one, "Example Lab"), row(two, "example lab."))
    assert same["standing"] == "insufficient" and "according to the model" in same["notes"][0]


def test_a_record_without_a_publisher_never_confirms(data):
    case_id = make_case()
    one, two = reports(case_id, ("Lab report", "Example Lab", "https://lab.example.test/1", "We recovered PLANTLOAD."), ("Loose text", "", "", "Somebody says it was them."))
    out = attribution(case_id, claim(support=[one, two]), sources=[{"evidence": [one], "origin": "Example Lab"}, {"evidence": [two], "origin": "Example Police"}])
    assert out["findings"][0]["standing"] == "insufficient"


@pytest.mark.parametrize("scope", ("organization", "state_sponsorship"))
def test_state_responsibility_is_never_established(data, scope):
    out = attribution(make_case(), claim(scope))
    assert (out["findings"][0]["standing"], out["findings"][0]["confidence"], out["assessment"]["outcome"]) == ("reported", "low", "insufficient")


def test_family_and_actor_are_separate_claims(data):
    out = attribution(make_case(), claim("malware_family", ["R2"], confidence="moderate"), claim(support=["R2"]))
    assert [f["standing"] for f in out["findings"]] == ["supported", "insufficient"] and out["assessment"]["outcome"] == "tentative"


def test_unresolved_is_a_valid_result(data):
    out = attribution(make_case(), outcome="insufficient")
    assert out["findings"] == [] and out["assessment"]["label"] == "Not enough evidence" and len(out["alternatives"]) == 1
    odd = checked("threat_attribution", attribution_answer("hr_1", assessment="APT", claims=[{"scope": "country", "subject": "X"}, {"scope": "campaign"}], sources=[{"evidence": ["R1"], "reliability": "Z", "credibility": 9}]), case_items(make_case(name="Two")))
    assert odd["assessment"]["outcome"] == "unresolved" and odd["findings"] == [] and odd["sources"][0]["reliability"] == "F" and odd["sources"][0]["credibility"] == "6"


def test_control_characters_do_not_reach_the_page(data):
    make_job()
    out = checked("malware_analysis", malware_answer("hr_1", summary="a\u202eb\x00c <img src=x onerror=alert(1)>"), malware_items())
    assert out["summary"] == "a b c <img src=x onerror=alert(1)>"  # plain text here, the page escapes it


# ---- Environment and capabilities ------------------------------------------
READY = [{"name": n, "state": "installed", "usable": True} for n in skills.NAMES]
LOCAL, SERVER = ({"connection": "local", "can_run": True, "state": "available", "version": "1.1.2"}, {"connection": "server", "can_run": True, "state": "available", "version": "1.1.2"})
OK = {"preload": True}


@pytest.mark.parametrize("system,release,name", (("Linux", "Linux version 6.8 (gcc)", "linux"), ("Linux", "Linux version 5.15.167.4-microsoft-standard-WSL2", "wsl"), ("Windows", "", "windows"), ("Darwin", "", "macos"), ("Plan9", "", "")))
def test_the_system_of_mantis(system, release, name):
    assert capabilities.local_system(system, release, "x86_64")["system"] == name


def test_client_and_host_are_told_apart():
    windows = capabilities.local_system("Windows", "", "AMD64")
    unknown = capabilities.build(SERVER, OK, READY, [], here=windows)
    assert (unknown["mantis"]["system"], unknown["hermes"]["system"], unknown["hermes"]["known_from"], unknown["hermes"]["label"]) == ("windows", "", "unknown", "Not reported by Hermes")
    assert unknown["hermes"]["architecture"] == ""
    stated = capabilities.build(SERVER, OK, READY, [], stated="linux", here=windows)
    assert (stated["hermes"]["system"], stated["hermes"]["known_from"], stated["mantis"]["system"]) == ("linux", "stated", "windows")
    here = capabilities.build(LOCAL, OK, READY, [], stated="linux", here=windows)
    assert (here["hermes"]["system"], here["hermes"]["known_from"]) == ("windows", "measured")


def levels(*args, **more):
    return {row["id"]: row["state"] for row in capabilities.build(*args, **more)["levels"]}


def test_levels_follow_what_was_validated():
    engines = [{"id": "ida", "label": "IDA Pro", "state": "not_configured"}, {"id": "ghidra", "label": "Ghidra", "state": "verified"}, {"id": "goresym", "label": "GoReSym", "state": "detected"}]
    assert levels(LOCAL, OK, READY, engines) == {"basic": "available", "enhanced": "available", "advanced": "unsupported"}
    assert levels(LOCAL, OK, READY, engines[:1] + engines[2:]) == {"basic": "available", "enhanced": "unavailable", "advanced": "unsupported"}  # found is not validated
    assert levels(LOCAL, OK, READY, []) == {"basic": "available", "enhanced": "unavailable", "advanced": "unsupported"}  # evidence only
    assert set(levels({**LOCAL, "can_run": False, "text": "x"}, OK, READY, engines).values()) == {"unavailable", "unsupported"}
    assert levels(LOCAL, OK, READY[:2] + [{"name": "x", "state": "missing", "usable": False}], engines)["basic"] == "unavailable"
    assert levels(LOCAL, {}, READY, engines)["basic"] == "unavailable"  # an old Hermes without --skills
    tools = {t["name"]: t for t in capabilities.build(LOCAL, OK, READY, engines, extra=[{"name": "malware-re"}])["tools"]}
    assert (tools["IDA Pro"]["state"], tools["IDA Pro"]["licensed"], tools["GoReSym"]["state"], tools["malware-re"]["state"]) == ("unavailable", True, "installed", "manual_only")


@pytest.mark.parametrize("bad", (None, [], "text", {"toolsets": "terminal", "skills": {"a": 1}}, {"toolsets": [1, None, "terminal"], "preload": "yes"}))
def test_malformed_facts_never_become_available(bad):
    out = capabilities.build({**LOCAL, "can_run": "yes"}, bad, [None, "x"], [None, 5, {"id": "ida"}, {"label": "Odd", "state": {"a": 1}}], extra="abc")
    assert {row["state"] for row in out["levels"]} == {"unavailable", "unsupported"} and all(tool["state"] in capabilities.TOOL_STATES for tool in out["tools"])
    assert not any(tool["state"] == "validated" for tool in out["tools"])
