"""Agentic Malware Analysis and Agentic Threat Attribution: evidence that an analyst selected goes to Hermes, a checked result comes back,
and the analyst decides what enters a case. Nothing is added to a case, a sample or a job by itself."""
import hashlib
import json
from typing import Any, Dict, List

import agentic_contract as contract
import agentic_packet as packet
import deployment_config
import hermes_connector as hermes
import hermes_runs as runs
import hermes_skills
import ti_cases

TASKS = {"malware_analysis": "Agentic Malware Analysis", "threat_attribution": "Agentic Threat Attribution"}
TIMEOUT_S = 900
_BASIS = {"observed": "Observed in the evidence, stated by AI", "derived": "Derived by AI from the evidence", "inferred": "Inferred by AI"}
_KIND = {"capability": "Capability", "behavior": "Behavior", "indicator": "Indicator", "family": "Malware family", "technique": "ATT&CK technique", "claim": "Attribution claim"}
_IOC_TYPES = {"ip", "domain", "url", "hash"}


def may_run(user: Dict[str, Any]) -> bool:
    """Runs use the login of the server at the provider. On a Team Server an administrator decides whether analysts can use it."""
    return not deployment_config.is_server_mode() or user.get("role") == "admin" or hermes.settings()["analysts"]


def target_of(body: Dict[str, Any]) -> Dict[str, Any]:
    task = body.get("task")
    if task not in TASKS:
        raise packet.PacketError("Unknown analysis.")
    if task == "malware_analysis":
        out = {"job_id": str(body.get("job_id") or ""), "sample_index": int(body.get("sample_index") or 0)}
        return {**out, "case_id": int(body["case_id"])} if body.get("case_id") else out
    return {"case_id": int(body.get("case_id") or 0)}


def evidence(body: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    target = target_of(body)
    out = packet.grouped(packet.candidates({"task": body["task"], **target}, user))
    kinds = {group["kind"] for group in out["groups"]}
    local = hermes.settings()["connection"] == "local"
    try:
        texts = contract.build(body["task"], "hr_0000000000000000", [], hermes_skills.plan(body["task"], kinds, local), local)
        skills = sum(len(hermes_skills.text_of(f"{name}/SKILL.md", True)) for name in hermes_skills.TASK_SKILLS[body["task"]]) if local else 0
        fixed = sum(map(len, texts)) + skills + packet.HERMES_CHARS
    except hermes.HermesError:
        fixed = 0  # the page says why no run is possible
    return {**out, "size": {"fixed": fixed, "per_item": packet.ITEM_OVERHEAD, "per_token": packet.CHARS_PER_TOKEN}}


def _prepared(body: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    task, target = body["task"], target_of(body)
    found = packet.candidates({"task": task, **target}, user)
    items = packet.select(found, body.get("refs") or [], str(body.get("note") or ""), user.get("username", ""))
    local = hermes.settings()["connection"] == "local"
    plan = hermes_skills.plan(task, {item["kind"] for item in items}, local, body.get("skills"))
    return {"task": task, "target": target, "info": found["info"], "items": items, "plan": plan, "local": local}


def _loaded(ready: Dict[str, Any]) -> int:
    """Characters of the skills that the local Hermes adds by itself."""
    return sum(len(hermes_skills.text_of(f"{row['name']}/SKILL.md", True)) for row in ready["plan"]["skills"]) if ready["local"] else 0


def preview(body: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    """The exact text of a request. The run ID and the random marker are the only parts that differ later."""
    ready = _prepared(body, user)
    prompt, instructions = contract.build(ready["task"], "hr_0000000000000000", ready["items"], ready["plan"], ready["local"])
    return {"destination": hermes.destination(), "request": prompt, "instructions": instructions, "items": len(ready["items"]), "chars": (chars := len(prompt) + len(instructions) + _loaded(ready)), "tokens": packet.tokens(chars + packet.HERMES_CHARS),
            "skills": [{k: v for k, v in row.items() if k != "code"} for row in ready["plan"]["skills"]], "extra": ready["plan"]["extra"], "references": ready["plan"]["references"]}


def start(body: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    if not may_run(user):
        raise PermissionError("Only administrators can start agentic analyses on this server. An administrator can allow it in Settings, Agentic AI.")
    if body.get("approved") != hermes.destination():
        raise hermes.HermesError("approval_needed", "Confirm where the selected evidence goes. The connection or the model may have changed since you opened this page.")
    ready = _prepared(body, user)
    task, items, plan = ready["task"], ready["items"], ready["plan"]
    digest = hashlib.sha256(json.dumps([task, ready["target"], [[i["kind"], i["text"]] for i in items], [(s["name"], s["sha256"]) for s in plan["skills"]], [e["name"] for e in plan["extra"]], body["approved"]],
                                       sort_keys=True, ensure_ascii=False).encode()).hexdigest()
    if not body.get("again"):
        same = next((run for run in runs.recent(user, 200, task, ready["target"]) if run.get("digest") == digest and run["owner"] == user.get("username", "") and run["status"] in ("completed", "unavailable")), None)
        if same:
            raise Repeated(same)

    def check(answer: str, run_id: str) -> Dict[str, Any]:
        try:
            result = contract.check_answer(task, answer, run_id, items, plan)
        except contract.AnswerError as exc:
            raise hermes.HermesError("malformed_answer", str(exc)) from None
        return {**result, "evidence": items}

    work = runs.Work(lambda run_id: contract.build(task, run_id, items, plan, ready["local"]), check, TIMEOUT_S, [row["name"] for row in (*plan["skills"], *plan["extra"])] if ready["local"] else [])
    counts: Dict[str, int] = {}
    for item in items:
        counts[packet.GROUPS[item["kind"]][0]] = counts.get(packet.GROUPS[item["kind"]][0], 0) + 1
    return runs.start(user, task, work, {
        "target": ready["target"], "title": ready["info"]["title"], "sha256": ready["info"].get("sha256", ""), "case": ready["info"].get("case", ""), "destination": body["approved"], "digest": digest,
        "evidence": {"items": len(items), "chars": sum(len(i["text"]) for i in items), "groups": counts}, "references": plan["references"], "extra_skills": [e["name"] for e in plan["extra"]],
        "skills": [{k: row[k] for k in ("name", "version", "sha256", "delivery", "state")} for row in plan["skills"]], "promoted": []})


class Repeated(Exception):
    """The same evidence was already analyzed, or a run of it has an unknown end."""

    def __init__(self, run: Dict[str, Any]):
        uncertain = run["status"] == "unavailable"
        super().__init__("A run with the same evidence lost its connection. It may have finished at the provider. Starting again can cost a second request." if uncertain
                         else "You already analyzed exactly this evidence with the same skills. Starting again costs another request.")
        self.run_id = run["run_id"]


# ---- Review and promotion --------------------------------------------------
def _record(run: Dict[str, Any], result: Dict[str, Any], finding: Dict[str, Any], reviewer: str) -> Dict[str, Any]:
    """One finding as case evidence: labeled as AI output, not verified, and with the way back to its evidence."""
    items = {item["id"]: item for item in result["evidence"]}

    def cited(ids: List[str]) -> List[str]:
        out = []
        for ref in ids[:20]:
            item, origin = items[ref], items[ref]["origin"]
            place = " ".join(str(origin[key]) for key in ("job_id", "address", "file", "case", "record_id", "technique") if origin.get(key))
            out.append(f"{ref}: {item['title'][:160]} ({', '.join(filter(None, (item['source'][:80], place[:160], str(origin.get('collected_at') or '')[:40])))})")
        return out

    snapshot = {
        "Finding": (finding.get("statement") or finding["title"])[:1500], "Kind": _KIND[finding["kind"]] + (f", {finding['scope_label']}" if finding.get("scope_label") else ""),
        "Basis": _BASIS.get(finding["basis"], "Inferred by AI"), "Confidence": finding.get("confidence") or "Not rated", "Explanation": finding["explanation"][:3000], "Supporting evidence": cited(finding["evidence"]),
        "Contradicting evidence": cited(finding.get("against") or []), "Notes of MANTIS": finding["notes"],
        "Alternatives": [row["title"][:200] for row in result.get("alternatives") or []][:8] if finding["kind"] == "claim" else [],
        "AI-generated": "Yes. An analyst selected this for the case. It is not independently verified.", "Review": f"Added by {reviewer} on {hermes.now()}",
        "Run": f"{run['run_id']}, {TASKS[run['task']]}, finished {run['finished_at']}", "Model": " ".join(filter(None, (run.get("provider"), run.get("model")))) or "Selected on the Hermes server",
        "Hermes version": run.get("hermes_version") or "Unknown", "Skills": [f"{row['name']} {row['version']} ({row['sha256'][:12]}){', receipt acknowledged' if row['confirmed'] else ', receipt not acknowledged'}" for row in result["skills"]],
        "Result SHA-256": run["result_sha256"],
    }
    if finding.get("standing"):
        snapshot["Standing"] = {"supported": "Supported by the cited evidence", "tentative": "Tentative", "reported": "Reported by a source, not established", "insufficient": "Not enough evidence for this scope"}.get(finding["standing"], "")
    title = f"AI {_KIND[finding['kind']].lower() if finding['kind'] != 'technique' else 'ATT&CK technique'}: {finding['title']}"[:500]
    return {"kind": "intelligence", "title": title, "source": packet.AI_SOURCE, "record_id": f"hermes:{run['run_id']}:{finding['id']}", "collected_at": run["finished_at"], "verified": False,
            "ttps": [finding["technique"]] if finding.get("technique") else [], "snapshot": {k: v for k, v in snapshot.items() if v}}


def promote(run_id: str, body: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    """Adds findings that the analyst selected to a case. A second time changes nothing, because each finding has a fixed record ID."""
    run, result = runs.get(run_id, user), runs.result(run_id, user)
    if run["task"] not in TASKS:
        raise KeyError(run_id)
    indicators = list(dict.fromkeys(body.get("indicators") or []))
    wanted = list(dict.fromkeys([*(body.get("findings") or []), *indicators]))
    findings = {finding["id"]: finding for finding in result["findings"]}
    if not wanted or any(name not in findings for name in wanted):
        raise ValueError("Select at least one finding of this result.")
    if any(not findings[name]["can_add"] for name in wanted):
        raise ValueError("A finding without valid evidence cannot be added to a case.")
    if any(findings[name]["kind"] != "indicator" or findings[name].get("type") not in _IOC_TYPES for name in indicators):
        raise ValueError("Only IP addresses, domains, URLs and hashes can be added as indicators.")
    who = packet.case_actor(user)
    evidence_rows = [_record(run, result, findings[name], who["actor"]) for name in wanted]
    # A separate choice, because the IOC Registry is shared by all cases.
    iocs = [{"value": findings[name]["title"], "type": "auto", "assessment": "Unknown", "confidence": "Low", "tags": ["ai-suggested"],
             "note": f"Suggested by {TASKS[run['task']]}, run {run_id}. The value stands in the submitted evidence. Its use was not observed."}
            for name in indicators]
    target = {"case_id": body["case_id"]} if body.get("case_id") else {"name": body.get("name"), "description": body.get("description") or ""}
    out = ti_cases.add_to_case(target, who["actor"], str(body.get("note") or ""), iocs, evidence_rows, is_admin=who["is_admin"])
    runs.note_promotion(run_id, [{"finding": name, "case_id": out["id"], "case": out["case_id"], "by": who["actor"], "at": hermes.now()} for name in wanted])
    return out
