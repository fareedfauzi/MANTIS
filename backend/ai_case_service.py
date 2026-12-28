import hashlib
import io
import json
import os
import re
import sqlite3
import time
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Tuple

from ai_case_agent import analyze_case_hypotheses, discover_candidate_pivots, generate_case_assessment
from ai_pivot_policy import classify_action, filter_actions as filter_pivot_actions, validate_candidate_pivot
from ai_pivot_registry import resolve_sources_for_pivot
from ai_provider_normalizers import classify_noise, normalize_case_findings, normalize_provider, without_restricted
from ai_source_router import plan_next_step, source_skill_inventory
from intel_query import is_domain, is_hash, is_ip, is_url, normalize_domain, normalize_ip, normalize_url


DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
CASE_DB_PATH = os.environ.get("MANTIS_AI_CASE_DB") or os.path.join(DATA_DIR, "mantis_ai_cases.db")

HASH_RE = re.compile(r"\b[a-fA-F0-9]{32}\b|\b[a-fA-F0-9]{40}\b|\b[a-fA-F0-9]{64}\b|\b[a-fA-F0-9]{96}\b|\b[a-fA-F0-9]{128}\b")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9-]{1,63}\.)+[a-zA-Z]{2,63}\b")
URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


def sync_case_from_context(context: Dict[str, Any], note: str = "", *, observations=None) -> Dict[str, Any]:
    from ai_provider_normalizers import withhold_restricted
    context = withhold_restricted(context)  # what a case stores is read by the AI later
    init_db()
    root_type, root_value = root_from_context(context)
    case_id = case_id_for(root_type, root_value)
    now = _now()
    with _connect() as db:
        db.execute(
            """
            INSERT INTO cases(case_id, root_type, root_value, title, status, created_at, updated_at)
            VALUES(?, ?, ?, ?, 'open', ?, ?)
            ON CONFLICT(case_id) DO UPDATE SET updated_at=excluded.updated_at, title=excluded.title
            """,
            (case_id, root_type, root_value, f"{root_type}: {root_value}", now, now),
        )
        _record_timeline(db, case_id, "acquire", "Case evidence synced", note or "Updated case from current MANTIS context.", "mantis_ui", "complete", {"root_type": root_type, "root_value": root_value})
        _store_source_snapshots(db, case_id, context)
        _store_observations(db, case_id, context)
        for item in observations or ():
            _insert_observation(
                db, case_id, item["type"], item["value"], "binary_lab",
                item["statement"], item["confidence"], item["provenance"], now,
                pivot_value=False,
            )
        _store_candidate_pivots(db, case_id, context)
    return get_case(case_id)


def get_case(case_id: str) -> Dict[str, Any]:
    init_db()
    with _connect() as db:
        row = db.execute("SELECT * FROM cases WHERE case_id=?", (case_id,)).fetchone()
        if not row:
            raise ValueError("Unknown MANTIS AI case.")
        case = {
            "case_id": row["case_id"],
            "root": {"type": row["root_type"], "value": row["root_value"]},
            "title": row["title"],
            "status": row["status"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "source_health": _rows(db, "SELECT source, status, count, error, updated_at FROM source_health WHERE case_id=? ORDER BY updated_at DESC", (case_id,)),
            "observations": _json_rows(db, "SELECT evidence_id, evidence_type, obs_type, value, source, statement, confidence, pivot_value, noise_reason, raw_json, created_at FROM observations WHERE case_id=? ORDER BY created_at DESC LIMIT 120", (case_id,), "raw_json"),
            "claims": _json_rows(db, "SELECT evidence_id, evidence_type, claim_type, value, source, statement, confidence, pivot_value, noise_reason, raw_json, created_at FROM claims WHERE case_id=? ORDER BY created_at DESC LIMIT 120", (case_id,), "raw_json"),
            "relationships": _json_rows(db, "SELECT source_entity, source_type, source_value, relation, target_entity, target_type, target_value, evidence_source, evidence_ids, raw_json, created_at FROM relationships WHERE case_id=? ORDER BY created_at DESC LIMIT 120", (case_id,), "raw_json", "evidence_ids"),
            "candidate_actions": _json_rows(db, "SELECT action_json, reason, status, source, score, created_at FROM candidate_actions WHERE case_id=? ORDER BY score DESC, created_at DESC LIMIT 40", (case_id,), "action_json"),
            "rejected_pivots": _json_rows(db, "SELECT action_json, reason, tags_json, artifact_json, created_at FROM rejected_pivots WHERE case_id=? ORDER BY created_at DESC LIMIT 40", (case_id,), "action_json", "tags_json", "artifact_json"),
            "timeline": _json_rows(db, "SELECT phase, title, detail, source, status, data_json, created_at FROM timeline WHERE case_id=? ORDER BY id DESC LIMIT 80", (case_id,), "data_json"),
            "ai_assessment": _json_rows(db, "SELECT * FROM ai_assessments WHERE case_id=? ORDER BY version DESC LIMIT 1", (case_id,), "contradictions_json", "open_questions_json", "mitre_json"),
            "pivots": _json_rows(db, "SELECT pivot_id, parent_evidence, pivot_type, value, reason, decision, decision_reason, provider, depth, created_at FROM pivots WHERE case_id=? ORDER BY created_at ASC", (case_id,), "parent_evidence"),
            "hypotheses": _json_rows(db, "SELECT hypothesis_id, hypothesis_type, subject, hypothesis, evidence_strength, supporting_evidence_ids, contradicting_evidence_ids, gaps, created_at FROM hypotheses WHERE case_id=? ORDER BY created_at DESC", (case_id,), "supporting_evidence_ids", "contradicting_evidence_ids", "gaps"),
        }
    for h in case.get("hypotheses") or []:
        h.setdefault("name", h.get("subject"))
        h.setdefault("type", h.get("hypothesis_type"))
        h.setdefault("summary", h.get("hypothesis"))
    case["assessment"] = assess_case(case)
    case["next_step"] = plan_next_step(case)
    return case


def list_cases(limit: int = 30) -> Dict[str, Any]:
    init_db()
    limit = max(1, min(int(limit or 30), 100))
    with _connect() as db:
        cases = _rows(db, "SELECT case_id, root_type, root_value, title, status, created_at, updated_at FROM cases ORDER BY updated_at DESC LIMIT ?", (limit,))
    return {"cases": cases}


def case_step(payload: Dict[str, Any]) -> Dict[str, Any]:
    context = payload.get("page_context") if isinstance(payload.get("page_context"), dict) else {}
    case_id = str(payload.get("case_id") or "").strip()
    if case_id:
        case = get_case(case_id)
    else:
        case = sync_case_from_context(context, note="Case step requested.")
        case_id = case["case_id"]
    selected_sources = payload.get("selected_sources") if isinstance(payload.get("selected_sources"), list) else []
    next_step = plan_next_step(case, selected_sources=selected_sources)
    with _connect() as db:
        _record_timeline(
            db,
            case_id,
            next_step.get("phase") or "enrich",
            "AEAD next step planned",
            next_step.get("reason") or "",
            "source_router",
            "planned",
            next_step,
        )
    out = get_case(case_id)
    out["next_step"] = next_step
    return out


def run_case_next_source(payload: Dict[str, Any]) -> Dict[str, Any]:
    from ai_case_agent import plan_agent_next_step

    context = payload.get("page_context") if isinstance(payload.get("page_context"), dict) else {}
    case_id = str(payload.get("case_id") or "").strip()
    if case_id:
        case = get_case(case_id)
    else:
        case = sync_case_from_context(context, note="Case execution requested.")
        case_id = case["case_id"]
    selected_sources = payload.get("selected_sources") if isinstance(payload.get("selected_sources"), list) else []
    keys = payload.get("keys") if isinstance(payload.get("keys"), dict) else {}
    github_repos = payload.get("github_repos") if isinstance(payload.get("github_repos"), list) else []
    try:
        max_sources = max(1, min(int(payload.get("max_sources") or 1), 3))
    except (TypeError, ValueError):
        max_sources = 1
    next_step = plan_next_step(case, selected_sources=selected_sources)
    
    agent_decision = plan_agent_next_step(case, allowed_sources=next_step.get("recommended_sources") or [])
    
    executions = []
    if agent_decision.get("decision") != "run_tool":
        with _connect() as db:
            _record_timeline(db, case_id, "stop", "Agent stopped investigation", agent_decision.get("stop_reason") or "", "ai_agent", "skipped", agent_decision)
        out = get_case(case_id)
        out["executions"] = executions
        out["next_step"] = next_step
        out["agent_decision"] = agent_decision
        return out
        
    source_id = agent_decision.get("tool")
    if not source_id or source_id not in [s.get("source_id") for s in (next_step.get("recommended_sources") or [])]:
        # Fallback to deterministic if agent hallucinated a source
        recommendations = (next_step.get("recommended_sources") or [])[:max_sources]
    else:
        recommendations = [{"source_id": source_id}]
        with _connect() as db:
            _record_timeline(db, case_id, "plan", "Agent selected pivot", agent_decision.get("reason") or "", "ai_agent", "success", agent_decision)
    
    if not recommendations:
        with _connect() as db:
            _record_timeline(db, case_id, "assess", "No source execution available", next_step.get("reason") or "", "source_router", "skipped", next_step)
        out = get_case(case_id)
        out["executions"] = executions
        out["next_step"] = next_step
        return out
    root = case.get("root") if isinstance(case.get("root"), dict) else {}
    root_type = str(root.get("type") or "keyword").lower()
    root_value = str(root.get("value") or "").strip()
    for recommendation in recommendations:
        source_id = str(recommendation.get("source_id") or "").strip()
        if not source_id:
            continue
        started = time.perf_counter()
        try:
            result = _run_single_source(root_type, root_value, source_id, keys, github_repos)
            payload_for_source = _provider_payload(result, source_id)
            status, count, error = _provider_status(payload_for_source, result)
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            result_context = {
                "page": root_type,
                "query": {"value": root_value},
                "providers": [{"provider": source_id, "status": status, "count": count, "error": error}],
                "findings": {source_id: payload_for_source if payload_for_source is not None else result},
                "artifacts": [{"type": root_type, "value": root_value, "sources": [source_id]}] if root_type in {"hash", "domain", "ip", "url"} else [],
            }
            sync_case_from_context(result_context, note=f"Executed {source_id} for AEAD case enrichment.")
            execution = {"source_id": source_id, "status": status, "count": count, "error": error, "duration_ms": elapsed_ms}
            executions.append(execution)
            with _connect() as db:
                _record_timeline(
                    db,
                    case_id,
                    "enrich",
                    f"Executed source: {source_id}",
                    error or f"Stored {count} normalized result item(s).",
                    source_id,
                    status,
                    {"execution": execution, "recommendation": recommendation},
                )
        except Exception as exc:
            elapsed_ms = int((time.perf_counter() - started) * 1000)
            execution = {"source_id": source_id, "status": "error", "count": 0, "error": str(exc)[:500], "duration_ms": elapsed_ms}
            executions.append(execution)
            with _connect() as db:
                _record_timeline(db, case_id, "enrich", f"Source execution failed: {source_id}", execution["error"], source_id, "error", {"execution": execution})
    out = get_case(case_id)
    out["executions"] = executions
    out["next_step"] = plan_next_step(out, selected_sources=selected_sources)
    return out


def run_case_auto(payload: Dict[str, Any]) -> Dict[str, Any]:
    try:
        max_steps = max(1, min(int(payload.get("max_steps") or 3), 10))
    except (TypeError, ValueError):
        max_steps = 3
    case_id = str(payload.get("case_id") or "").strip()
    context = payload.get("page_context") if isinstance(payload.get("page_context"), dict) else {}
    if not case_id:
        case = sync_case_from_context(context, note="Auto-run requested.")
        case_id = case["case_id"]
    executions = []
    current_payload = dict(payload)
    current_payload["case_id"] = case_id
    for _ in range(max_steps):
        case = get_case(case_id)
        next_step = plan_next_step(case, selected_sources=payload.get("selected_sources") if isinstance(payload.get("selected_sources"), list) else [])
        if next_step.get("phase") == "assess" or not next_step.get("recommended_sources"):
            break
        step = run_case_next_source(current_payload)
        executions.extend(step.get("executions") or [])
        if not step.get("executions"):
            break
    
    with _connect() as db:
        _record_timeline(db, case_id, "assess", "Auto-run completed", f"Executed {len(executions)} source step(s).", "case_agent", "complete", {"executions": executions})
        
    try:
        generate_case_assessment_db(case_id)
    except Exception as e:
        import logging
        logging.getLogger(__name__).error(f"Auto-assessment failed for {case_id}: {e}")
        
    return get_case(case_id) | {"executions": executions}


def case_for_export(case_id: str) -> Dict[str, Any]:
    """The case without commercial Kaspersky records. Cases of earlier versions can contain them, and the database keeps them."""
    return without_restricted(get_case(case_id))


def draft_case_report(case_id: str) -> Dict[str, Any]:
    case = case_for_export(case_id)
    root = case["root"]
    assessment = case.get("assessment") or {}
    ai_assessment = (case.get("ai_assessment") or [{}])[0]
    
    lines = [
        f"# MANTIS Intelligence Report",
        f"**Target:** `{root.get('type', 'artifact')}: {root.get('value', '')}`",
        f"**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "## Executive Summary",
        ai_assessment.get("assessment_text") or _executive_summary(case),
        "",
        "## Key Findings"
    ]
    facts = [obs for obs in case.get("observations", []) if obs.get("obs_type") in {"hash", "domain", "ip", "url", "cve", "certificate_fingerprint"}]
    claims = case.get("claims") or []
    
    if facts:
        for item in facts[:15]:
            lines.append(f"- **{item.get('obs_type', 'artifact').upper()}**: `{item.get('value')}` observed via {item.get('source') or 'MANTIS context'}.")
    else:
        lines.append("- *No normalized technical observations recorded.*")
        
    if claims:
        lines.extend(["", "## Provider Claims"])
        for item in claims[:15]:
            lines.append(f"- {item.get('statement') or item.get('value')} (Source: **{item.get('source') or 'unknown'}**)")
            
    contradictions = assessment.get("contradictions") or []
    if contradictions:
        lines.extend(["", "## Contradictions"])
        for c in contradictions:
            lines.append(f"- {c}")
            
    open_questions = assessment.get("open_questions") or []
    if open_questions:
        lines.extend(["", "## Open Questions / Gaps"])
        for q in open_questions:
            lines.append(f"- {q}")

    rejected = case.get("rejected_pivots") or []
    if rejected:
        lines.extend(["", "## Rejected Leads"])
        for item in rejected[:10]:
            tool_name = item.get("action_json", {}).get("tool", "tool") if isinstance(item.get("action_json"), dict) else "tool"
            lines.append(f"- Suppressed `{tool_name}`: {item.get('reason')}")

    lines.extend([
        "",
        "## Source Health",
        f"- **Sources with findings:** {assessment.get('sources_with_findings', 0)}",
        f"- **Source errors:** {assessment.get('source_errors', 0)}"
    ])
    
    report_text = "\n".join(lines)
    with _connect() as db:
        _record_timeline(db, case_id, "report", "Generated analyst report", f"{len(facts)} facts, {len(claims)} claims.", "analyst_ui", "success", {})
        
    return {"case": get_case(case_id), "report": report_text}


def export_case_markdown(case_id: str) -> Dict[str, Any]:
    report = draft_case_report(case_id)
    case = without_restricted(report["case"])
    root = case.get("root") or {}
    lines = [
        f"# MANTIS Intelligence Report",
        "",
        f"- **Case:** `{case.get('case_id')}`",
        f"- **Root:** `{root.get('type')}` `{root.get('value')}`",
        f"- **Updated:** `{case.get('updated_at')}`",
        f"- **Confidence:** `{(case.get('assessment') or {}).get('confidence')}`",
        "",
        "## Executive Summary",
        "",
        (case.get("ai_assessment") or [{}])[0].get("assessment_text") or _executive_summary(case),
        "",
        "## Source Health",
        "",
        "| Source | Status | Count | Error |",
        "| --- | --- | ---: | --- |",
    ]
    for src in (case.get("source_health") or [])[:80]:
        lines.append(f"| {_md(src.get('source'))} | {_md(src.get('status'))} | {src.get('count') or 0} | {_md(src.get('error'))} |")
    lines.extend(["", "## Observed Technical Facts", "", "| Type | Value | Source |", "| --- | --- | --- |"])
    for obs in (case.get("observations") or [])[:80]:
        lines.append(f"| {_md(obs.get('obs_type'))} | `{_md(obs.get('value'))}` | {_md(obs.get('source'))} |")
    lines.extend(["", "## Provider Claims", "", "| Type | Claim | Source |", "| --- | --- | --- |"])
    for claim in (case.get("claims") or [])[:80]:
        lines.append(f"| {_md(claim.get('claim_type'))} | {_md(claim.get('value'))} | {_md(claim.get('source'))} |")
    lines.extend(["", "## Evidence Relationships", "", "| Source | Relation | Target | Evidence Source |", "| --- | --- | --- | --- |"])
    for rel in (case.get("relationships") or [])[:80]:
        lines.append(f"| `{_md(rel.get('source_type'))}:{_md(rel.get('source_value'))}` | {_md(rel.get('relation'))} | `{_md(rel.get('target_type'))}:{_md(rel.get('target_value'))}` | {_md(rel.get('evidence_source'))} |")
    contradictions = (case.get("assessment") or {}).get("contradictions") or []
    if contradictions:
        lines.extend(["", "## Contradictions", ""])
        for item in contradictions:
            lines.append(f"- **{_md(item.get('severity'))}:** {_md(item.get('statement'))}")
    lines.extend(["", "## Recommended Next Step", "", f"- {_md((case.get('next_step') or {}).get('reason'))}"])
    filename = f"mantis_{case_id}.md"
    return {"case": case, "filename": filename, "markdown": "\n".join(lines)}


def export_case_workspace(case_id: str) -> Dict[str, Any]:
    exported = export_case_markdown(case_id)
    case = exported["case"]
    safe_case_id = re.sub(r"[^A-Za-z0-9._-]+", "_", case_id).strip("._") or "case"
    root_dir = f"mantis-workspace-{safe_case_id}"
    buffer = io.BytesIO()

    catalogs = {
        "source_health": case.get("source_health") or [],
        "observations": case.get("observations") or [],
        "claims": case.get("claims") or [],
        "relationships": case.get("relationships") or [],
        "timeline": case.get("timeline") or [],
        "pivots": case.get("pivots") or [],
        "hypotheses": case.get("hypotheses") or [],
        "candidate_actions": case.get("candidate_actions") or [],
        "rejected_pivots": case.get("rejected_pivots") or [],
        "assessment": case.get("assessment") or {},
        "next_step": case.get("next_step") or {},
    }

    files = {
        "AGENTS.md": _workspace_agents_md(case),
        "CLAUDE.md": "# Instructions\n\nRead `AGENTS.md` first; it applies to the entire workspace.\n",
        "README.md": _workspace_readme_md(case, catalogs),
        "report.md": exported["markdown"],
        "case.json": _workspace_json(case),
        "skills/case-investigation/SKILL.md": _workspace_investigation_skill(),
        "skills/evidence-review/SKILL.md": _workspace_evidence_skill(),
        "skills/pivot-planning/SKILL.md": _workspace_pivot_skill(),
        "skills/threat-attribution/SKILL.md": _workspace_attribution_skill(),
        "skills/report-writing/SKILL.md": _workspace_reporting_skill(),
    }
    for name, value in catalogs.items():
        files[f"catalog/{name}.json"] = _workspace_json(value)

    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for relative_path, content in files.items():
            archive.writestr(f"{root_dir}/{relative_path}", content)

    return {
        "filename": f"{root_dir}.zip",
        "content": buffer.getvalue(),
        "file_count": len(files),
    }


def _workspace_json(value: Any) -> str:
    return json.dumps(value, indent=2, ensure_ascii=False, sort_keys=True, default=str) + "\n"


def _workspace_agents_md(case: Dict[str, Any]) -> str:
    root = case.get("root") or {}
    return f"""# MANTIS Case Workspace

This is an offline, evidence-first export of MANTIS case `{case.get('case_id')}` for `{root.get('type')}: {root.get('value')}`.

## Start Here

1. Read `README.md` for scope and catalog counts.
2. Read `catalog/assessment.json` and `catalog/source_health.json`.
3. Inspect `catalog/observations.json`, `catalog/claims.json`, and `catalog/relationships.json`.
4. Use the relevant workflow under `skills/*/SKILL.md`.
5. Treat `report.md` as a draft derived from the catalogs, not as primary evidence.

## Evidence Rules

- Separate observed technical facts from provider claims and analyst hypotheses.
- Cite evidence IDs and source names for every material conclusion.
- Preserve contradictions, source errors, uncertainty, and rejected pivots.
- Do not invent enrichment results or imply that an offline lookup was performed.
- Defang live indicators in prose when producing a shareable report.
- Never execute, detonate, download, or contact an indicator from this workspace.

## Workspace Map

- `case.json` - complete normalized case snapshot.
- `catalog/` - focused machine-readable evidence and workflow records.
- `report.md` - MANTIS-generated report draft.
- `skills/` - portable investigation workflows for coding agents.
"""


def _workspace_readme_md(case: Dict[str, Any], catalogs: Dict[str, Any]) -> str:
    root = case.get("root") or {}
    assessment = case.get("assessment") or {}
    return f"""# MANTIS AI Workspace

Offline workspace for case `{case.get('case_id')}`.

## Case

- **Root:** `{root.get('type')}: {root.get('value')}`
- **Status:** `{case.get('status')}`
- **Updated:** `{case.get('updated_at')}`
- **Confidence:** `{assessment.get('confidence')}`
- **Verdict:** `{assessment.get('verdict_label')}`

## Catalog Summary

- Sources: {len(catalogs['source_health'])}
- Observations: {len(catalogs['observations'])}
- Claims: {len(catalogs['claims'])}
- Relationships: {len(catalogs['relationships'])}
- Hypotheses: {len(catalogs['hypotheses'])}
- Recorded pivots: {len(catalogs['pivots'])}

Read `AGENTS.md` before analysis. The workspace is intentionally offline and contains no API credentials.
"""


def _workspace_investigation_skill() -> str:
    return """---
name: mantis-case-investigation
description: Investigate an exported MANTIS case using normalized offline evidence.
---

# MANTIS Case Investigation

1. Establish the root indicator and case scope from `case.json`.
2. Review source coverage and failures in `catalog/source_health.json`.
3. Build a chronology from `catalog/timeline.json`.
4. Group observations by indicator type and source.
5. Compare claims against observations and relationships.
6. Record supported findings, contradictions, gaps, and confidence separately.
7. Cite evidence IDs for every material finding.

Do not perform active network access or treat provider claims as independently verified facts.
"""


def _workspace_evidence_skill() -> str:
    return """---
name: mantis-evidence-review
description: Audit MANTIS evidence quality, provenance, contradictions, and uncertainty.
---

# MANTIS Evidence Review

1. Start with `catalog/observations.json`; these are normalized technical facts.
2. Review `catalog/claims.json` as attributed provider statements.
3. Use `catalog/relationships.json` to test whether links have supporting evidence IDs.
4. Check `catalog/rejected_pivots.json` before reviving a suppressed lead.
5. Flag missing provenance, stale timestamps, source errors, and circular claims.
6. Assign confidence only after corroboration across independent sources.

Output a table with finding, evidence IDs, sources, counter-evidence, and confidence.
"""


def _workspace_pivot_skill() -> str:
    return """---
name: mantis-pivot-planning
description: Propose safe next pivots from an exported MANTIS case without executing them.
---

# MANTIS Pivot Planning

1. Read `catalog/next_step.json`, `catalog/candidate_actions.json`, and `catalog/rejected_pivots.json`.
2. Prefer pivots tied to existing evidence IDs and likely to change the assessment.
3. Exclude certificate-authority infrastructure, registrars, CDNs, public resolvers, and security-vendor domains unless explicitly attacker-controlled.
4. Rank each proposed pivot by expected value, evidence support, risk, and cost.
5. Mark every proposal as unexecuted; this workspace is offline.

Never claim a proposed lookup returned results.
"""


def _workspace_attribution_skill() -> str:
    return """---
name: mantis-threat-attribution
description: Assess actor or campaign attribution from an exported MANTIS case using evidence categories, alternatives, and explicit confidence.
---

# MANTIS Threat Attribution

Use this workflow only when the case contains an attribution question. It is informed by the [Threat Attribution in Threat Intelligence cheatsheet](https://fareedfauzi.github.io/cheatsheets/threat-attribution/) and 6-category evidence guidelines.

## Principles

- Prefer no attribution over an unsupported attribution.
- Require multiple independent evidence types; one IOC, tool, string, TTP, or malware label is insufficient.
- Separate actor-level attribution from sponsor or nation-state attribution.
- Consider deception, copied tradecraft, leaked tools, shared infrastructure, aliases, and vendor naming differences.
- State what is observed, what is reported by others, and what is inferred.

## Evidence Matrix

Review the catalogs and score each applicable category as absent, weak, moderate, or strong:

1. Malware and code: function or logic reuse, build artifacts, PDB paths, packers, strings, configurations, crypto, API patterns, mutexes, and anti-analysis behavior.
2. Infrastructure: time-bounded IP/domain reuse, passive-DNS history, certificates, registrant patterns, hosting traits, service banners, and unique server configuration.
3. TTP implementation: not just common ATT&CK techniques, but distinctive sequencing, parameters, protocol details, commands, and operational habits.
4. Campaign context: victimology, geography, sector, lure themes, timing, access method, motivation, and historical targeting.
5. OpSec and human artifacts: reused accounts or credentials, debug paths, working-hour patterns, language artifacts, ransom-note style, wallets, and operator mistakes.
6. External reporting: public or private reports, naming-scheme reconciliation, source independence, recency, and possible circular reporting.

## Analysis

1. Build candidate hypotheses, including `unknown actor` and plausible alternatives.
2. Cite supporting and contradicting evidence IDs for every candidate.
3. Discount commodity malware, public frameworks, common TTPs, shared hosting, and language metadata unless corroborated.
4. Test temporal consistency; infrastructure and actor behavior change over time.
5. Identify collection gaps that could materially raise or lower confidence.
6. Assign confidence: low for weak evidence or major gaps, moderate for supported but incomplete convergence, high only for strong and independently corroborated convergence.

## Output

Produce a candidate matrix with evidence categories, supporting IDs, contradictions, alternative explanations, confidence, and intelligence gaps. Use probabilistic wording such as `possibly`, `likely`, or `with moderate confidence`; never present inference as fact.
"""


def _workspace_reporting_skill() -> str:
    return """---
name: mantis-report-writing
description: Produce an evidence-cited CTI report from an exported MANTIS workspace.
---

# MANTIS Report Writing

1. Use `report.md` only as a draft outline.
2. Ground the executive summary in `catalog/assessment.json` and cited evidence.
3. Separate technical observations, provider claims, hypotheses, and analyst judgments.
4. Include source coverage, contradictions, collection gaps, and rejected leads.
5. Defang live indicators in prose while preserving originals in evidence tables.
6. End with prioritized next actions and explicit confidence language.

Do not add unsupported attribution or imply causation from shared infrastructure alone.
"""


def related_cases(case_id: str, limit: int = 10) -> Dict[str, Any]:
    case = get_case(case_id)
    limit = max(1, min(int(limit or 10), 50))
    values = {str(row.get("value") or "").lower() for row in case.get("observations", [])}
    values.update(str(row.get("value") or "").lower() for row in case.get("claims", []))
    values.discard("")
    related: Dict[str, Dict[str, Any]] = {}
    if not values:
        return {"case_id": case_id, "related_cases": []}
    with _connect() as db:
        for value in list(values)[:80]:
            for row in db.execute(
                """
                SELECT c.case_id, c.root_type, c.root_value, c.updated_at, o.value AS match_value, o.obs_type AS match_type
                FROM observations o JOIN cases c ON c.case_id=o.case_id
                WHERE o.case_id<>? AND lower(o.value)=?
                LIMIT 20
                """,
                (case_id, value),
            ).fetchall():
                _related_add(related, row, "observation")
            for row in db.execute(
                """
                SELECT c.case_id, c.root_type, c.root_value, c.updated_at, cl.value AS match_value, cl.claim_type AS match_type
                FROM claims cl JOIN cases c ON c.case_id=cl.case_id
                WHERE cl.case_id<>? AND lower(cl.value)=?
                LIMIT 20
                """,
                (case_id, value),
            ).fetchall():
                _related_add(related, row, "claim")
    rows = sorted(related.values(), key=lambda item: (-item["score"], item["updated_at"]), reverse=False)
    return {"case_id": case_id, "related_cases": rows[:limit]}


def assess_case(case: Dict[str, Any]) -> Dict[str, Any]:
    sources = case.get("source_health") or []
    observations = case.get("observations") or []
    claims = case.get("claims") or []
    relationships = case.get("relationships") or []
    rejected = case.get("rejected_pivots") or []
    ai_assessment = (case.get("ai_assessment") or [{}])[0]
    
    source_errors = len([s for s in sources if s.get("status") == "error"])
    sources_with_findings = len([s for s in sources if s.get("status") == "findings_or_context"])
    obs_by_type: Dict[str, int] = {}
    for obs in observations:
        typ = str(obs.get("obs_type") or "unknown")
        obs_by_type[typ] = obs_by_type.get(typ, 0) + 1
    confidence = "insufficient_evidence"
    if sources_with_findings >= 2 and (sum(obs_by_type.values()) + len(claims)) >= 3:
        confidence = "reported_association"
    if sources_with_findings >= 3 and relationships and any(obs_by_type.get(t, 0) for t in ("hash", "url", "domain", "ip")):
        confidence = "corroborated_context"
    if ai_assessment.get("confidence_level"):
        confidence = ai_assessment.get("confidence_level")
        
    contradictions = _case_contradictions(claims, observations)
    if ai_assessment.get("contradictions_json"):
        contradictions.extend(ai_assessment.get("contradictions_json"))
        
    attribution_support = _attribution_support(claims, relationships, observations)
    verdict = ai_assessment.get("verdict") or ("WELL_FOUNDED_FINDINGS" if confidence in ("high", "corroborated_context") else "FIFTY_FIFTY_SUSPICIOUS" if confidence in ("medium", "reported_association") else "NO_FINDINGS_MOVE_ON" if confidence in ("benign", "clean") else "DEAD_END_INCONCLUSIVE")
    verdict_label = ai_assessment.get("verdict_label") or ("Well-Founded Malicious Finding" if confidence in ("high", "corroborated_context") else "50-50 Result / Suspicious" if confidence in ("medium", "reported_association") else "No Findings At All — Let's Move On" if confidence in ("benign", "clean") else "Dead End / Inconclusive")
    recommended_action = ai_assessment.get("recommended_action") or ("Block & Isolate" if confidence in ("high", "corroborated_context") else "Monitor & Correlate Internal Telemetry" if confidence in ("medium", "reported_association") else "Dismiss Alert / Move On" if confidence in ("benign", "clean") else "Manual Follow-up Required")
    confidence_score = int(ai_assessment.get("confidence_score") or (90 if confidence in ("high", "corroborated_context") else 65 if confidence in ("medium", "reported_association") else 10 if confidence in ("benign", "clean") else 30))

    return {
        "verdict": verdict,
        "verdict_label": verdict_label,
        "recommended_action": recommended_action,
        "confidence_score": confidence_score,
        "threat_classification": ai_assessment.get("threat_classification") or "Automated CTI Analysis",
        "mitre_techniques": ai_assessment.get("mitre_json") or [],
        "assessment_text": ai_assessment.get("assessment_text") or "",
        "open_questions": ai_assessment.get("open_questions_json") or [],
        "confidence": confidence,
        "source_count": len(sources),
        "sources_with_findings": sources_with_findings,
        "source_errors": source_errors,
        "observation_count": len(observations),
        "claim_count": len(claims),
        "relationship_count": len(relationships),
        "observation_types": obs_by_type,
        "claim_types": _count_by(claims, "claim_type"),
        "attribution_support": attribution_support,
        "contradictions": contradictions,
        "rejected_pivot_count": len(rejected),
        "aead": {
            "acquire": len([x for x in case.get("timeline", []) if x.get("phase") == "acquire"]),
            "enrich": len([x for x in case.get("timeline", []) if x.get("phase") == "enrich"]),
            "assess": 1,
            "deliver": 0,
        },
    }


def source_inventory() -> Dict[str, Any]:
    return {"sources": source_skill_inventory()}


def root_from_context(context: Dict[str, Any]) -> Tuple[str, str]:
    query = context.get("query") if isinstance(context, dict) else {}
    value = str(query.get("value") or "").strip() if isinstance(query, dict) else ""
    page = str(context.get("page") or "").strip().lower() if isinstance(context, dict) else ""
    if value:
        if page in {"hash", "domain", "ip", "url", "keyword", "infra"}:
            return page, _normalize_artifact(page, value)
        detected = _detect_type(value)
        return detected, _normalize_artifact(detected, value)
    return "context", "current-mantis-view"


def case_id_for(root_type: str, root_value: str) -> str:
    digest = hashlib.sha256(f"{root_type}:{root_value}".encode("utf-8")).hexdigest()[:20]
    return f"case_{digest}"


def init_db() -> None:
    os.makedirs(DATA_DIR, exist_ok=True)
    with _connect() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS cases(
                case_id TEXT PRIMARY KEY,
                root_type TEXT NOT NULL,
                root_value TEXT NOT NULL,
                title TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ai_assessments(
                assessment_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                assessment_text TEXT NOT NULL,
                confidence_level TEXT NOT NULL,
                contradictions_json TEXT NOT NULL DEFAULT '[]',
                open_questions_json TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS source_health(
                case_id TEXT NOT NULL,
                source TEXT NOT NULL,
                status TEXT NOT NULL,
                count INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                PRIMARY KEY(case_id, source)
            );
            CREATE TABLE IF NOT EXISTS observations(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                obs_type TEXT NOT NULL,
                value TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT '',
                statement TEXT NOT NULL DEFAULT '',
                confidence TEXT NOT NULL DEFAULT 'observed',
                raw_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                UNIQUE(case_id, obs_type, value, source)
            );
            CREATE TABLE IF NOT EXISTS claims(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                claim_type TEXT NOT NULL,
                value TEXT NOT NULL,
                source TEXT NOT NULL DEFAULT '',
                statement TEXT NOT NULL DEFAULT '',
                confidence TEXT NOT NULL DEFAULT 'external_provider',
                raw_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                UNIQUE(case_id, claim_type, value, source)
            );
            CREATE TABLE IF NOT EXISTS relationships(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                source_type TEXT NOT NULL,
                source_value TEXT NOT NULL,
                relation TEXT NOT NULL,
                target_type TEXT NOT NULL,
                target_value TEXT NOT NULL,
                evidence_source TEXT NOT NULL DEFAULT '',
                raw_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                UNIQUE(case_id, source_type, source_value, relation, target_type, target_value, evidence_source)
            );
            CREATE TABLE IF NOT EXISTS candidate_actions(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                action_json TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'candidate',
                source TEXT NOT NULL DEFAULT '',
                score INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                UNIQUE(case_id, action_json)
            );
            CREATE TABLE IF NOT EXISTS rejected_pivots(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                action_json TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                tags_json TEXT NOT NULL DEFAULT '[]',
                artifact_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL,
                UNIQUE(case_id, action_json, reason)
            );
            CREATE TABLE IF NOT EXISTS timeline(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL,
                phase TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT '',
                data_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pivots(
                pivot_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                parent_evidence TEXT NOT NULL DEFAULT '[]',
                pivot_type TEXT NOT NULL,
                value TEXT NOT NULL,
                reason TEXT NOT NULL DEFAULT '',
                decision TEXT NOT NULL,
                decision_reason TEXT NOT NULL DEFAULT '',
                provider TEXT NOT NULL DEFAULT '',
                depth INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS hypotheses(
                hypothesis_id TEXT PRIMARY KEY,
                case_id TEXT NOT NULL,
                hypothesis_type TEXT NOT NULL,
                subject TEXT NOT NULL,
                hypothesis TEXT NOT NULL,
                evidence_strength TEXT NOT NULL,
                supporting_evidence_ids TEXT NOT NULL DEFAULT '[]',
                contradicting_evidence_ids TEXT NOT NULL DEFAULT '[]',
                gaps TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL
            );
            """
        )
        for col, ctype in (
            ("verdict", "TEXT DEFAULT ''"),
            ("verdict_label", "TEXT DEFAULT ''"),
            ("recommended_action", "TEXT DEFAULT ''"),
            ("confidence_score", "INTEGER DEFAULT 0"),
            ("threat_classification", "TEXT DEFAULT ''"),
            ("mitre_json", "TEXT DEFAULT '[]'"),
        ):
            try:
                db.execute(f"ALTER TABLE ai_assessments ADD COLUMN {col} {ctype}")
            except Exception:
                pass

        for tbl in ("observations", "claims"):
            for col, ctype in (
                ("evidence_id", "TEXT DEFAULT ''"),
                ("evidence_type", "TEXT DEFAULT ''"),
                ("pivot_value", "INTEGER DEFAULT 1"),
                ("noise_reason", "TEXT DEFAULT ''"),
            ):
                try:
                    db.execute(f"ALTER TABLE {tbl} ADD COLUMN {col} {ctype}")
                except Exception:
                    pass

        for col, ctype in (
            ("evidence_ids", "TEXT DEFAULT '[]'"),
            ("source_entity", "TEXT DEFAULT ''"),
            ("target_entity", "TEXT DEFAULT ''"),
        ):
            try:
                db.execute(f"ALTER TABLE relationships ADD COLUMN {col} {ctype}")
            except Exception:
                pass


def _store_source_snapshots(db: sqlite3.Connection, case_id: str, context: Dict[str, Any]) -> None:
    now = _now()
    providers = context.get("providers") if isinstance(context, dict) else []
    if not isinstance(providers, list):
        providers = []
    for provider in providers:
        if not isinstance(provider, dict):
            continue
        source = str(provider.get("provider") or provider.get("source") or "").strip()
        if not source:
            continue
        status = str(provider.get("status") or "unknown")[:80]
        count = _int(provider.get("count"))
        error = str(provider.get("error") or "")[:500]
        db.execute(
            """
            INSERT INTO source_health(case_id, source, status, count, error, updated_at)
            VALUES(?, ?, ?, ?, ?, ?)
            ON CONFLICT(case_id, source) DO UPDATE SET
                status=excluded.status, count=excluded.count, error=excluded.error, updated_at=excluded.updated_at
            """,
            (case_id, source, status, count, error, now),
        )


def _run_single_source(root_type: str, root_value: str, source_id: str, keys: Dict[str, Any], github_repos: List[str]) -> Dict[str, Any]:
    from intel_query import do_domain_intel, do_hash_intel, do_infra_intel, do_ip_intel, do_keyword_intel, do_url_intel

    key = lambda name: str(keys.get(name) or "").strip()
    common = {
        "vt_key": key("vt_key"),
        "abusech_key": key("abusech_key") or key("tf_key"),
        "otx_key": key("otx_key"),
        "tip_key": key("tip_key"),
        "triage_key": key("triage_key"),
        "ha_key": key("ha_key"),
        "silentpush_key": key("silentpush_key"),
        "driftnet_key": key("driftnet_key"),
        "urlscan_key": key("urlscan_key"),
        "shodan_key": key("shodan_key"),
        "censys_key": key("censys_key"),
        "etugen_key": key("etugen_key"),
        "pulsedive_key": key("pulsedive_key"),
        "fofa_key": key("fofa_key"),
        "validin_key": key("validin_key"),
        "netlas_key": key("netlas_key"),
        "zoomeye_key": key("zoomeye_key"),
        "github_key": key("github_key"),
        "dnsdumpster_key": key("dnsdumpster_key"),
        "leakix_key": key("leakix_key"),
        "phishstats_key": key("phishstats_key"),
        "rwlive_key": key("rwlive_key"),
        "netapi_key": key("netapi_key"),
    }
    source_list = [source_id]
    if root_type == "hash":
        return do_hash_intel(
            root_value,
            common["vt_key"],
            common["abusech_key"],
            common["otx_key"],
            triage_key=common["triage_key"],
            tip_key=common["tip_key"],
            ha_key=common["ha_key"],
            malshare_key=key("malshare_key"),
            silentpush_key=common["silentpush_key"],
            driftnet_key=common["driftnet_key"],
            pulsedive_key=common["pulsedive_key"],
            fofa_key=common["fofa_key"],
            validin_key=common["validin_key"],
            urlscan_key=common["urlscan_key"],
            github_key=common["github_key"],
            sources=source_list,
            github_repos=github_repos,
        )
    if root_type == "domain":
        return do_domain_intel(root_value, common["vt_key"], common["abusech_key"], common["otx_key"], tip_key=common["tip_key"], rwlive_key=common["rwlive_key"], triage_key=common["triage_key"], ha_key=common["ha_key"], silentpush_key=common["silentpush_key"], driftnet_key=common["driftnet_key"], urlscan_key=common["urlscan_key"], shodan_key=common["shodan_key"], censys_key=common["censys_key"], etugen_key=common["etugen_key"], pulsedive_key=common["pulsedive_key"], fofa_key=common["fofa_key"], validin_key=common["validin_key"], netlas_key=common["netlas_key"], zoomeye_key=common["zoomeye_key"], github_key=common["github_key"], dnsdumpster_key=common["dnsdumpster_key"], leakix_key=common["leakix_key"], phishstats_key=common["phishstats_key"], sources=source_list, netapi_key=common["netapi_key"])
    if root_type == "ip":
        return do_ip_intel(root_value, common["vt_key"], common["abusech_key"], common["otx_key"], tip_key=common["tip_key"], threatbook_key=key("threatbook_key"), triage_key=common["triage_key"], ha_key=common["ha_key"], silentpush_key=common["silentpush_key"], driftnet_key=common["driftnet_key"], urlscan_key=common["urlscan_key"], shodan_key=common["shodan_key"], censys_key=common["censys_key"], etugen_key=common["etugen_key"], pulsedive_key=common["pulsedive_key"], fofa_key=common["fofa_key"], validin_key=common["validin_key"], netlas_key=common["netlas_key"], zoomeye_key=common["zoomeye_key"], github_key=common["github_key"], abuseipdb_key=key("abuseipdb_key"), greynoise_key=key("greynoise_key"), leakix_key=common["leakix_key"], phishstats_key=common["phishstats_key"], sources=source_list, netapi_key=common["netapi_key"])
    if root_type == "url":
        return do_url_intel(root_value, common["vt_key"], common["abusech_key"], common["otx_key"], tip_key=common["tip_key"], triage_key=common["triage_key"], ha_key=common["ha_key"], silentpush_key=common["silentpush_key"], urlscan_key=common["urlscan_key"], pulsedive_key=common["pulsedive_key"], github_key=common["github_key"], phishstats_key=common["phishstats_key"], sources=source_list, netapi_key=common["netapi_key"])
    if root_type == "infra":
        return do_infra_intel(root_value, silentpush_key=common["silentpush_key"], driftnet_key=common["driftnet_key"], shodan_key=common["shodan_key"], censys_key=common["censys_key"], etugen_key=common["etugen_key"], pulsedive_key=common["pulsedive_key"], fofa_key=common["fofa_key"], validin_key=common["validin_key"], ha_key=common["ha_key"], abuseipdb_key=key("abuseipdb_key"), urlscan_key=common["urlscan_key"], dnsdumpster_key=common["dnsdumpster_key"], greynoise_key=key("greynoise_key"), sources=source_list, netapi_key=common["netapi_key"])
    return do_keyword_intel(
        root_value,
        "all",
        common["abusech_key"],
        otx_key=common["otx_key"],
        triage_key=common["triage_key"],
        tip_key=common["tip_key"],
        malshare_key=key("malshare_key"),
        rwlive_key=common["rwlive_key"],
        ha_key=common["ha_key"],
        urlscan_key=common["urlscan_key"],
        silentpush_key=common["silentpush_key"],
        driftnet_key=common["driftnet_key"],
        shodan_key=common["shodan_key"],
        censys_key=common["censys_key"],
        etugen_key=common["etugen_key"],
        pulsedive_key=common["pulsedive_key"],
        fofa_key=common["fofa_key"],
        validin_key=common["validin_key"],
        github_key=common["github_key"],
        dnsdumpster_key=common["dnsdumpster_key"],
        sources=source_list,
        github_repos=github_repos,
    )


def _provider_payload(result: Dict[str, Any], source_id: str) -> Any:
    if not isinstance(result, dict):
        return result
    aliases = {
        "hybrid_analysis": "hybrid-analysis",
        "hybrid-analysis": "hybrid-analysis",
        "cti_articles": "cti_articles",
    }
    keys = [source_id, aliases.get(source_id, ""), source_id.replace("-", "_"), source_id.replace("_", "-")]
    for key in keys:
        if key and key in result:
            return result.get(key)
    queried = result.get("sources_queried")
    if isinstance(queried, list):
        for key in queried:
            if key in result:
                return result.get(key)
    for key, value in result.items():
        if key not in {"indicator", "type", "query_type", "hash_algorithm", "duration_ms", "sources_queried", "error"}:
            return value
    return None


def _provider_status(provider_payload: Any, full_result: Any = None) -> Tuple[str, int, str]:
    if provider_payload is None:
        if isinstance(full_result, dict) and full_result.get("error"):
            return "error", 0, str(full_result.get("error"))[:500]
        return "error", 0, "Source did not execute or returned no provider payload; an API key may be missing."
    if isinstance(provider_payload, dict) and provider_payload.get("error"):
        return "error", 0, str(provider_payload.get("error"))[:500]
    count = _count_result(provider_payload)
    return ("findings_or_context" if count else "no_obvious_findings"), count, ""


def _count_result(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, list):
        return len(value)
    if isinstance(value, dict):
        for key in ("data", "results", "items", "matches", "articles", "tweets", "posts", "victims", "pulses", "detections", "relationships", "normalized_relations"):
            item = value.get(key)
            if isinstance(item, list):
                return len(item)
            if isinstance(item, dict):
                return len(item)
        return len([key for key, item in value.items() if key not in {"error", "message", "raw", "normalized", "meta"} and item not in (None, "", [], {})])
    return 1 if str(value or "").strip() else 0


def _case_contradictions(claims: List[Dict[str, Any]], observations: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    actors = _values_by_type(claims, "claim_type", "actor")
    malware = _values_by_type(claims, "claim_type", "malware")
    if len(actors) > 1:
        out.append({
            "type": "actor_claim_conflict",
            "severity": "high",
            "statement": "Multiple actor or cluster claims appear in provider evidence.",
            "values": sorted(actors)[:12],
            "guidance": "Treat attribution as unresolved until claims are source-checked and compared against technical overlap.",
        })
    if len(malware) > 3:
        out.append({
            "type": "malware_label_sprawl",
            "severity": "medium",
            "statement": "Multiple malware/tool labels appear; labels may reflect family aliases, AV naming, or related tooling.",
            "values": sorted(malware)[:12],
            "guidance": "Compare sample behavior, config, and rule matches before collapsing labels.",
        })
    benign_noise = [obs for obs in observations if obs.get("obs_type") in {"internet_noise", "benign_service"} and str(obs.get("value")).lower() == "true"]
    malicious_scores = [obs for obs in observations if obs.get("obs_type") in {"detection_summary", "reputation_score", "threat_type"}]
    if benign_noise and malicious_scores:
        out.append({
            "type": "benign_noise_vs_malicious_signal",
            "severity": "medium",
            "statement": "The case contains both benign/noise context and malicious/reputation signals.",
            "values": [],
            "guidance": "Separate scanner/shared-service context from artifact-specific malicious behavior.",
        })
    return out


def _attribution_support(claims: List[Dict[str, Any]], relationships: List[Dict[str, Any]], observations: List[Dict[str, Any]]) -> Dict[str, Any]:
    actor_claims = _values_by_type(claims, "claim_type", "actor")
    malware_claims = _values_by_type(claims, "claim_type", "malware")
    relationship_sources = {str(rel.get("evidence_source") or "") for rel in relationships if rel.get("evidence_source")}
    technical = [obs for obs in observations if obs.get("obs_type") in {"hash", "url", "domain", "ip", "behavior", "sandbox_verdict", "detection_summary"}]
    score = 0
    if actor_claims:
        score += 15
    if malware_claims:
        score += 20
    score += min(25, len(relationship_sources) * 5)
    score += min(25, len(technical) * 2)
    if len(actor_claims) > 1:
        score -= 15
    score = max(0, min(100, score))
    if score >= 70:
        band = "technical_context"
    elif score >= 40:
        band = "reported_association"
    elif score >= 15:
        band = "provider_claim_only"
    else:
        band = "insufficient_evidence"
    return {
        "score": score,
        "band": band,
        "actor_claims": sorted(actor_claims)[:12],
        "malware_claims": sorted(malware_claims)[:12],
        "evidence_sources": sorted(relationship_sources)[:12],
        "technical_observation_count": len(technical),
        "caveat": "Score is deterministic evidence support, not probability or attribution confidence.",
    }


def _values_by_type(rows: List[Dict[str, Any]], type_field: str, wanted: str) -> set:
    return {str(row.get("value") or "").strip() for row in rows or [] if str(row.get(type_field) or "").lower() == wanted and str(row.get("value") or "").strip()}


def _related_add(related: Dict[str, Dict[str, Any]], row: sqlite3.Row, match_kind: str) -> None:
    cid = row["case_id"]
    item = related.setdefault(cid, {
        "case_id": cid,
        "root_type": row["root_type"],
        "root_value": row["root_value"],
        "updated_at": row["updated_at"],
        "score": 0,
        "matches": [],
    })
    item["score"] += 2 if match_kind == "observation" else 1
    item["matches"].append({"kind": match_kind, "type": row["match_type"], "value": row["match_value"]})


def _md(value: Any) -> str:
    return str(value or "").replace("|", "\\|").replace("\n", " ").strip()


def _store_observations(db: sqlite3.Connection, case_id: str, context: Dict[str, Any]) -> None:
    now = _now()
    normalized = normalize_case_findings(context if isinstance(context, dict) else {})
    artifacts = _extract_artifacts(context)
    for item in normalized.get("observations") or []:
        _insert_observation(
            db,
            case_id,
            item.get("type"),
            item.get("value"),
            item.get("source"),
            item.get("statement"),
            item.get("confidence"),
            item.get("raw"),
            now,
            evidence_id=item.get("evidence_id"),
            evidence_type=item.get("evidence_type", "OBSERVATION"),
            pivot_value=item.get("pivot_value", True),
            noise_reason=item.get("noise_reason", ""),
        )
    for artifact in artifacts:
        _insert_observation(
            db,
            case_id,
            artifact["type"],
            artifact["value"],
            artifact.get("source", ""),
            f"{artifact['type']} observed in {artifact.get('source') or 'MANTIS context'}.",
            "observed",
            artifact,
            now,
        )
    for claim in normalized.get("claims") or []:
        db.execute(
            """
            INSERT OR IGNORE INTO claims(case_id, claim_type, value, source, statement, confidence, raw_json, evidence_id, evidence_type, pivot_value, noise_reason, created_at)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                str(claim.get("claim_type") or "claim")[:80],
                str(claim.get("value") or "")[:500],
                str(claim.get("source") or "")[:120],
                str(claim.get("statement") or "")[:700],
                str(claim.get("confidence") or "external_provider")[:80],
                json.dumps(claim.get("raw") or {}, ensure_ascii=True, sort_keys=True),
                str(claim.get("evidence_id") or "")[:80],
                str(claim.get("evidence_type") or "PROVIDER_CLAIM")[:80],
                1 if claim.get("pivot_value", True) else 0,
                str(claim.get("noise_reason") or "")[:200],
                now,
            ),
        )
    for rel in normalized.get("relationships") or []:
        db.execute(
            """
            INSERT OR IGNORE INTO relationships(case_id, source_type, source_value, relation, target_type, target_value, evidence_source, raw_json, source_entity, target_entity, evidence_ids, created_at)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                str(rel.get("source_type") or "artifact")[:80],
                str(rel.get("source_value") or "")[:500],
                str(rel.get("relation") or "related_to")[:120],
                str(rel.get("target_type") or "entity")[:80],
                str(rel.get("target_value") or "")[:500],
                str(rel.get("evidence_source") or "")[:120],
                json.dumps(rel.get("raw") or {}, ensure_ascii=True, sort_keys=True),
                str(rel.get("source_entity") or f"{rel.get('source_type')}:{rel.get('source_value')}")[:500],
                str(rel.get("target_entity") or f"{rel.get('target_type')}:{rel.get('target_value')}")[:500],
                json.dumps(rel.get("evidence_ids") or []),
                now,
            ),
        )


def _insert_observation(
    db: sqlite3.Connection,
    case_id: str,
    typ: Any,
    value: Any,
    source: Any,
    statement: Any,
    confidence: Any,
    raw: Any,
    created_at: str,
    evidence_id: Optional[str] = None,
    evidence_type: str = "OBSERVATION",
    pivot_value: bool = True,
    noise_reason: str = "",
) -> None:
    typ = str(typ or "").strip()[:80]
    value = str(value or "").strip()[:500]
    if not typ or not value:
        return
    db.execute(
        """
        INSERT OR IGNORE INTO observations(case_id, obs_type, value, source, statement, confidence, raw_json, evidence_id, evidence_type, pivot_value, noise_reason, created_at)
        VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            case_id,
            typ,
            value,
            str(source or "")[:120],
            str(statement or "")[:700],
            str(confidence or "observed")[:80],
            json.dumps(raw or {}, ensure_ascii=True, sort_keys=True),
            str(evidence_id or "")[:80],
            str(evidence_type or "OBSERVATION")[:80],
            1 if pivot_value else 0,
            str(noise_reason or "")[:200],
            created_at,
        ),
    )


def _record_pivot_audit(
    case_id: str,
    parent_evidence: List[str],
    pivot_type: str,
    value: str,
    reason: str,
    decision: str,
    decision_reason: str,
    provider: str,
    depth: int = 1
) -> Dict[str, Any]:
    pivot_id = f"pvt_{hashlib.sha256(f'{case_id}:{pivot_type}:{value}:{time.time()}'.encode('utf-8')).hexdigest()[:16]}"
    now = _now()
    with _connect() as db:
        db.execute(
            """
            INSERT INTO pivots(pivot_id, case_id, parent_evidence, pivot_type, value, reason, decision, decision_reason, provider, depth, created_at)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                pivot_id,
                case_id,
                json.dumps(parent_evidence or []),
                pivot_type,
                value,
                reason,
                decision,
                decision_reason,
                provider,
                depth,
                now,
            )
        )
    return {
        "pivot_id": pivot_id,
        "case_id": case_id,
        "parent_evidence": parent_evidence,
        "pivot_type": pivot_type,
        "value": value,
        "reason": reason,
        "decision": decision,
        "decision_reason": decision_reason,
        "provider": provider,
        "depth": depth,
        "created_at": now
    }


def _store_normalized_evidence(case_id: str, normalized: Dict[str, List[Dict[str, Any]]]) -> None:
    now = _now()
    with _connect() as db:
        for item in normalized.get("observations") or []:
            _insert_observation(
                db,
                case_id,
                item.get("type"),
                item.get("value"),
                item.get("source"),
                item.get("statement"),
                item.get("confidence"),
                item.get("raw"),
                now,
                evidence_id=item.get("evidence_id"),
                evidence_type=item.get("evidence_type", "OBSERVATION"),
                pivot_value=item.get("pivot_value", True),
                noise_reason=item.get("noise_reason", ""),
            )
        for claim in normalized.get("claims") or []:
            db.execute(
                """
                INSERT OR IGNORE INTO claims(case_id, claim_type, value, source, statement, confidence, raw_json, evidence_id, evidence_type, pivot_value, noise_reason, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    str(claim.get("claim_type") or "claim")[:80],
                    str(claim.get("value") or "")[:500],
                    str(claim.get("source") or "")[:120],
                    str(claim.get("statement") or "")[:700],
                    str(claim.get("confidence") or "external_provider")[:80],
                    json.dumps(claim.get("raw") or {}, ensure_ascii=True, sort_keys=True),
                    str(claim.get("evidence_id") or "")[:80],
                    str(claim.get("evidence_type") or "PROVIDER_CLAIM")[:80],
                    1 if claim.get("pivot_value", True) else 0,
                    str(claim.get("noise_reason") or "")[:200],
                    now,
                ),
            )
        for rel in normalized.get("relationships") or []:
            db.execute(
                """
                INSERT OR IGNORE INTO relationships(case_id, source_type, source_value, relation, target_type, target_value, evidence_source, raw_json, source_entity, target_entity, evidence_ids, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case_id,
                    str(rel.get("source_type") or "artifact")[:80],
                    str(rel.get("source_value") or "")[:500],
                    str(rel.get("relation") or "related_to")[:120],
                    str(rel.get("target_type") or "entity")[:80],
                    str(rel.get("target_value") or "")[:500],
                    str(rel.get("evidence_source") or "")[:120],
                    json.dumps(rel.get("raw") or {}, ensure_ascii=True, sort_keys=True),
                    str(rel.get("source_entity") or f"{rel.get('source_type')}:{rel.get('source_value')}")[:500],
                    str(rel.get("target_entity") or f"{rel.get('target_type')}:{rel.get('target_value')}")[:500],
                    json.dumps(rel.get("evidence_ids") or []),
                    now,
                ),
            )


def _save_case_analysis(case_id: str, analysis: Dict[str, Any]) -> None:
    now = _now()
    assessment_id = f"asm_{hashlib.sha256(f'{case_id}:{now}'.encode('utf-8')).hexdigest()[:16]}"
    with _connect() as db:
        cur_v = db.execute("SELECT COALESCE(MAX(version), 0) as v FROM ai_assessments WHERE case_id=?", (case_id,)).fetchone()
        version = int(cur_v["v"]) + 1 if cur_v else 1
        db.execute(
            """
            INSERT INTO ai_assessments(assessment_id, case_id, version, assessment_text, confidence_level, contradictions_json, open_questions_json, verdict, verdict_label, recommended_action, confidence_score, threat_classification, mitre_json, created_at)
            VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assessment_id,
                case_id,
                version,
                str(analysis.get("assessment_text") or "Assessment complete."),
                str(analysis.get("confidence_level") or "medium"),
                json.dumps(analysis.get("contradictions") or []),
                json.dumps(analysis.get("open_questions") or []),
                str(analysis.get("verdict") or "FIFTY_FIFTY_SUSPICIOUS"),
                str(analysis.get("verdict_label") or "50-50 Result / Suspicious"),
                str(analysis.get("recommended_action") or "Monitor & Correlate"),
                int(analysis.get("confidence_score") or 50),
                str(analysis.get("threat_classification") or "Automated CTI Analysis"),
                json.dumps(analysis.get("mitre_techniques") or []),
                now,
            )
        )
        for h in analysis.get("hypotheses") or []:
            h_subj = str(h.get("subject") or "Threat Subject")
            h_text = str(h.get("hypothesis") or "")
            h_id = f"hyp_{hashlib.sha256(f'{case_id}:{h_subj}:{h_text}'.encode('utf-8')).hexdigest()[:16]}"
            db.execute(
                """
                INSERT OR REPLACE INTO hypotheses(hypothesis_id, case_id, hypothesis_type, subject, hypothesis, evidence_strength, supporting_evidence_ids, contradicting_evidence_ids, gaps, created_at)
                VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    h_id,
                    case_id,
                    str(h.get("hypothesis_type") or "malware_family"),
                    h_subj[:200],
                    h_text[:1000],
                    str(h.get("evidence_strength") or "MODERATE"),
                    json.dumps(h.get("supporting_evidence_ids") or []),
                    json.dumps(h.get("contradicting_evidence_ids") or []),
                    json.dumps(h.get("gaps") or []),
                    now,
                )
            )


def _store_candidate_pivots(db: sqlite3.Connection, case_id: str, context: Dict[str, Any]) -> None:
    now = _now()
    actions = _actions_from_context(context)
    allowed, rejected = filter_pivot_actions(actions, context=context, limit=20)
    for action in allowed:
        db.execute(
            """
            INSERT OR IGNORE INTO candidate_actions(case_id, action_json, reason, status, source, score, created_at)
            VALUES(?, ?, ?, 'candidate', ?, ?, ?)
            """,
            (
                case_id,
                json.dumps(action, ensure_ascii=True, sort_keys=True),
                str(action.get("reason") or "")[:500],
                "context",
                50,
                now,
            ),
        )
    for item in rejected:
        action = item.get("action") if isinstance(item, dict) else {}
        db.execute(
            """
            INSERT OR IGNORE INTO rejected_pivots(case_id, action_json, reason, tags_json, artifact_json, created_at)
            VALUES(?, ?, ?, ?, ?, ?)
            """,
            (
                case_id,
                json.dumps(action, ensure_ascii=True, sort_keys=True),
                str(item.get("reason") or "")[:500],
                json.dumps(item.get("tags") or [], ensure_ascii=True),
                json.dumps(item.get("artifact") or {}, ensure_ascii=True, sort_keys=True),
                now,
            ),
        )


def _actions_from_context(context: Dict[str, Any]) -> List[Dict[str, Any]]:
    actions = []
    for artifact in _extract_artifacts(context):
        typ = artifact["type"]
        value = artifact["value"]
        reason = f"Technical artifact appears in case evidence from {artifact.get('source') or 'context'}."
        if typ == "hash":
            actions.append({"tool": "lookup_hash", "arguments": {"hash": value}, "reason": reason})
        elif typ == "domain":
            actions.append({"tool": "lookup_domain", "arguments": {"domain": value}, "reason": reason})
        elif typ == "ip":
            actions.append({"tool": "lookup_ip", "arguments": {"ip": value}, "reason": reason})
        elif typ == "url":
            actions.append({"tool": "lookup_url", "arguments": {"url": value}, "reason": reason})
        elif typ == "cve":
            actions.append({"tool": "keyword_search", "arguments": {"query": value}, "reason": reason})
    return actions


def _extract_artifacts(context: Any, source: str = "context", out: Optional[Dict[str, Dict[str, str]]] = None, budget: Optional[Dict[str, int]] = None) -> List[Dict[str, str]]:
    if out is None:
        out = {}
    if budget is None:
        budget = {"nodes": 0}
    if budget["nodes"] > 2500 or len(out) > 240:
        return list(out.values())
    budget["nodes"] += 1
    if isinstance(context, dict):
        if isinstance(context.get("artifacts"), list):
            for artifact in context["artifacts"][:220]:
                if isinstance(artifact, dict):
                    _add_artifact(out, artifact.get("type"), artifact.get("value"), ",".join(str(x) for x in artifact.get("sources", [])[:4]) if isinstance(artifact.get("sources"), list) else source)
        for key, value in list(context.items())[:180]:
            _extract_artifacts(value, str(key or source), out, budget)
    elif isinstance(context, list):
        for item in context[:160]:
            _extract_artifacts(item, source, out, budget)
    elif isinstance(context, str):
        text = context[:8000]
        for value in URL_RE.findall(text)[:80]:
            _add_artifact(out, "url", value.rstrip("),.;"), source)
        for value in HASH_RE.findall(text)[:80]:
            _add_artifact(out, "hash", value.lower(), source)
        for value in CVE_RE.findall(text)[:50]:
            _add_artifact(out, "cve", value.upper(), source)
        for value in IP_RE.findall(text)[:80]:
            _add_artifact(out, "ip", value, source)
        for value in DOMAIN_RE.findall(text)[:120]:
            if not value.lower().endswith((".local", ".example", ".test")):
                _add_artifact(out, "domain", value.lower(), source)
    return list(out.values())


def _add_artifact(out: Dict[str, Dict[str, str]], typ: Any, value: Any, source: str) -> None:
    typ = str(typ or "").lower()
    if typ not in {"hash", "domain", "ip", "url", "cve"}:
        return
    value = str(value or "").strip()
    if not value:
        return
    if typ == "domain":
        value = normalize_domain(value)
    elif typ == "ip":
        value = normalize_ip(value)
    elif typ == "url":
        value = normalize_url(value)
    elif typ == "hash":
        value = value.lower()
    if typ == "domain" and not is_domain(value):
        return
    if typ == "ip" and not is_ip(value):
        return
    if typ == "url" and not is_url(value):
        return
    if typ == "hash" and not is_hash(value):
        return
    key = f"{typ}:{value.lower()}"
    if key not in out:
        out[key] = {"type": typ, "value": value[:500], "source": str(source or "")[:120]}


def _record_timeline(db: sqlite3.Connection, case_id: str, phase: str, title: str, detail: str, source: str, status: str, data: Dict[str, Any]) -> None:
    db.execute(
        "INSERT INTO timeline(case_id, phase, title, detail, source, status, data_json, created_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
        (case_id, phase, title, detail, source, status, json.dumps(data or {}, ensure_ascii=True, sort_keys=True), _now()),
    )


def _executive_summary(case: Dict[str, Any]) -> str:
    root = case.get("root") or {}
    assessment = case.get("assessment") or {}
    return (
        f"MANTIS is tracking a {root.get('type', 'context')} case for {root.get('value', 'the current evidence')}. "
        f"The case currently has {assessment.get('source_count', 0)} source records, "
        f"{assessment.get('observation_count', 0)} normalized observations, and "
        f"{assessment.get('claim_count', 0)} provider claims. "
        f"It has {assessment.get('relationship_count', 0)} evidence relationships and "
        f"{assessment.get('rejected_pivot_count', 0)} suppressed low-value pivots. "
        f"Current support level: {assessment.get('confidence', 'insufficient_evidence')}."
    )


def _detect_type(value: str) -> str:
    text = str(value or "").strip()
    if is_hash(text):
        return "hash"
    if is_ip(normalize_ip(text)):
        return "ip"
    if is_url(normalize_url(text)):
        return "url"
    if is_domain(normalize_domain(text)):
        return "domain"
    if re.fullmatch(r"(?i)AS\d{1,10}", text) or ("/" in text and not is_url(text)):
        return "infra"
    return "keyword"


def _normalize_artifact(typ: str, value: str) -> str:
    if typ == "hash":
        return str(value or "").strip().lower()
    if typ == "domain":
        return normalize_domain(value)
    if typ == "ip":
        return normalize_ip(value)
    if typ == "url":
        return normalize_url(value)
    if typ == "infra":
        val = str(value or "").strip()
        if re.fullmatch(r"(?i)\d{1,10}", val):
            return f"AS{val}"
        return val.upper() if val.upper().startswith("AS") else val
    return str(value or "").strip()[:500]



def _connect() -> sqlite3.Connection:
    db = sqlite3.connect(CASE_DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def _rows(db: sqlite3.Connection, sql: str, args: Tuple[Any, ...]) -> List[Dict[str, Any]]:
    return [dict(row) for row in db.execute(sql, args).fetchall()]


def _json_rows(db: sqlite3.Connection, sql: str, args: Tuple[Any, ...], *json_fields: str) -> List[Dict[str, Any]]:
    rows = _rows(db, sql, args)
    for row in rows:
        for field in json_fields:
            if field in row:
                row[field.replace("_json", "")] = _json_load(row.pop(field))
    return rows


def _json_load(value: Any) -> Any:
    try:
        return json.loads(value or "{}")
    except Exception:
        return {}


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _count_by(rows: List[Dict[str, Any]], field: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for row in rows or []:
        key = str(row.get(field) or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()
def generate_case_assessment_db(case_id: str) -> Dict[str, Any]:
    from ai_case_agent import generate_case_assessment
    import uuid
    case = get_case(case_id)
    assessment = generate_case_assessment(case)
    
    assessment_id = str(uuid.uuid4())
    version = 1
    if case.get("ai_assessment"):
        version = (case["ai_assessment"][0].get("version") or 1) + 1
        
    with _connect() as db:
        db.execute(
            """
            INSERT INTO ai_assessments (
                assessment_id, case_id, version, assessment_text, confidence_level, 
                contradictions_json, open_questions_json, verdict, verdict_label, 
                recommended_action, confidence_score, threat_classification, mitre_json, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                assessment_id,
                case_id,
                version,
                assessment.get("assessment_text") or "",
                assessment.get("confidence_level") or "low",
                json.dumps(assessment.get("contradictions") or []),
                json.dumps(assessment.get("open_questions") or []),
                assessment.get("verdict") or "DEAD_END_INCONCLUSIVE",
                assessment.get("verdict_label") or "Dead End / Inconclusive",
                assessment.get("recommended_action") or "Manual Follow-up",
                int(assessment.get("confidence_score") or 30),
                assessment.get("threat_classification") or "Automated CTI Analysis",
                json.dumps(assessment.get("mitre_techniques") or []),
                datetime.now(timezone.utc).isoformat()
            )
        )
        _record_timeline(db, case_id, "assess", "Agent generated final case assessment", f"{assessment.get('verdict_label')}: {assessment.get('assessment_text', '')[:100]}...", "ai_agent", "success", assessment)
        
    return get_case(case_id)

def _defang_ioc(val: str, typ: str = "") -> str:
    s = str(val or "").strip()
    s = re.sub(r"^https://", "hxxps://", s, flags=re.I)
    s = re.sub(r"^http://", "hxxp://", s, flags=re.I)
    typ_l = str(typ or "").lower()
    if typ_l in ("domain", "ip") or re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s) or ("." in s and "/" not in s):
        s = s.replace(".", "[.]")
    return s





def _clean_obs_source(raw_source: str, value: str, obs_type: str, stmt: str) -> str:
    s = str(raw_source or "").strip().lower()
    val = str(value or "").lower()
    st = str(stmt or "").lower()
    
    clean_map = {
        "virustotal": "VirusTotal",
        "dnsdumpster": "DNSDumpster",
        "alienvault": "AlienVault OTX",
        "threatfox": "ThreatFox",
        "hybrid-analysis": "Hybrid Analysis",
        "malwarebazaar": "MalwareBazaar",
        "triage": "Hatching Triage",
        "github": "GitHub CTI",
        "github_repos": "Internal CTI Repos",
        "threatminer": "ThreatMiner",
        "tip": "Threat Intel Platform",
        "yaraify": "YARAify",
        "malware_news": "Malware News",
        "rss_intel": "RSS Threat Intel",
        "tweetfeed": "TweetFeed",
        "malshare": "MalShare",
        "cb": "CyberBriefing",
        "vt_relations": "VirusTotal Relations",
        "cti_mentions": "Global CTI",
        "validin": "Validin pDNS",
        "abuseipdb": "AbuseIPDB",
        "shodan": "Shodan",
        "urlscan": "URLScan.io",
        "leakix": "LeakIX",
        "crtsh": "crt.sh",
        "openphish": "OpenPhish",
        "etugen": "Etugen WHOIS",
        "driftnet": "Driftnet",
        "silentpush": "Silent Push",
        "reputation_feeds": "Reputation Feeds",
        "rwlive": "Ransomware.live",
        "commoncrawl": "Common Crawl",
        "archive": "Wayback Machine",
        "orkl": "ORKL CTI",
    }
    if s in clean_map:
        return clean_map[s]
    
    # If raw JSON key, deduce provider from value or statement context
    if "arin" in val or "arin" in st or "whois" in s or "start_address" in s or "end_address" in s or "v4prefix" in s:
        return "ARIN RDAP / Whois"
    if "cloudflare" in val or "172.64" in val or "172.67" in val or "104.21" in val or "104.16" in val:
        return "DNSDumpster / Edge"
    if "virustotal" in val or "virustotal" in st:
        return "VirusTotal"
    if s in ("engine_name", "scumware.org", "bfore.ai", "desenmascara.me", "alphamountain.ai", "dr.web", "hunt.io"):
        return "VirusTotal Engine"
    if s in ("href", "self", "id", "url") and ("api/v3" in val or "virustotal" in val):
        return "VirusTotal Relations"
    if s in ("host_name", "network", "port43"):
        return "Authoritative DNS"
    if s in ("description", "values", "value"):
        return "Network Telemetry"
        
    return clean_map.get(s, s.replace("_", " ").title())


def generate_case_html_report(case_id: str) -> Dict[str, Any]:
    from html import escape

    case = case_for_export(case_id)
    root = case["root"]
    root_type = str(root.get("type") or "indicator").upper()
    raw_root_val = str(root.get("value") or "")
    assessment = case.get("assessment") or {}
    ai = (case.get("ai_assessment") or [{}])[0]

    def esc(value):
        return escape(str(value if value is not None else ""))

    def indicator(value, kind):
        return f"<code>{esc(_defang_ioc(str(value or ''), str(kind or '').lower()))}</code>"

    def table(headers, rows):
        if not rows:
            return ""
        head = "".join(f"<th scope='col'>{esc(label)}</th>" for label in headers)
        body = "".join(f"<tr>{row}</tr>" for row in rows)
        return f"<div class='table-scroll'><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"

    def cells(*values):
        return "".join(f"<td>{value}</td>" for value in values)

    def disclosure(label, body):
        return f"<details><summary>{esc(label)}</summary>{body}</details>" if body else ""

    def evidence_refs(ids):
        return ", ".join(f"<a href='#ev-{esc(i)}'>{esc(i)}</a>" if i in known_ids else esc(i) for i in (ids or []))

    observations = case.get("observations") or []
    claims = case.get("claims") or []
    known_ids = {o["evidence_id"] for o in observations + claims if o.get("evidence_id")}
    evidence_rows = []
    context_rows = []
    linked_ids = set()
    for entry, role in [(o, "Observation") for o in observations] + [(c, "Provider claim") for c in claims]:
        kind = entry.get("obs_type") or entry.get("claim_type") or ""
        value = str(entry.get("value") or "")
        statement = str(entry.get("statement") or "")
        source = _clean_obs_source(str(entry.get("source") or "MANTIS"), value, kind, statement)
        evidence_id = entry.get("evidence_id") or ""
        anchor = ""
        if evidence_id and evidence_id not in linked_ids:
            linked_ids.add(evidence_id)
            anchor = f" id='ev-{esc(evidence_id)}'"
        eligible, reason = classify_noise(kind, value)
        is_context = not eligible or not entry.get("pivot_value", True)
        reason = (reason or entry.get("noise_reason") or "Context only").replace("_", " ")
        note = statement if statement and "(field: indicator)." not in statement else ""
        row = (
            f"<li class='evidence-row'{anchor}><div class='evidence-value'>{indicator(value, kind)}"
            f"{f'<div class=muted>{esc(note)}</div>' if note else ''}"
            f"{f'<div class=context-label>{esc(reason)}</div>' if is_context else ''}</div>"
            f"<div class='evidence-meta'><span>{esc(kind or role)}</span>"
            f"<span>{esc(source)}</span><span>{esc(evidence_id)}</span></div></li>"
        )
        (context_rows if is_context else evidence_rows).append(row)

    def evidence_list(items):
        return "<ul class='evidence-list'>" + "".join(items) + "</ul>" if items else ""

    reports = {}
    for claim in claims:
        if claim.get("claim_type") == "report" and claim.get("value"):
            reports.setdefault(claim["value"], set()).add(str(claim.get("source") or "MANTIS"))
    report_rows = [cells(esc(title), esc(", ".join(sorted(indexes)))) for title, indexes in reports.items()]
    report_table = table(("Article title", "Indexes reporting the mention"), report_rows)
    mentions = (
        f"<section><h2>Article mentions</h2>"
        f"<p class='muted'>Indexes can reference the same article. Review the underlying report before treating a mention as corroboration.</p>"
        f"{report_table}</section>" if report_table else ""
    )

    sources = case.get("source_health") or []
    status_labels = {"findings_or_context": "Findings or context", "no_obvious_findings": "No match", "error": "Error"}
    coverage = table(("Source", "Status", "Provider message"), [
        cells(esc(row.get("source")), esc(status_labels.get(row.get("status"), row.get("status"))), esc(row.get("error")))
        for row in sources
    ])
    errors = [row for row in sources if row.get("status") == "error"]
    limitations = "".join(f"<li><strong>{esc(row.get('source'))}</strong> {esc(row.get('error'))}</li>" for row in errors)

    pivots = case.get("pivots") or []
    pivot_table = table(("Type", "Indicator", "Provider", "Decision", "Reason"), [
        cells(esc(row.get("pivot_type")), indicator(row.get("value"), row.get("pivot_type")),
              esc(row.get("provider")), esc(row.get("decision")), esc(row.get("decision_reason") or row.get("reason")))
        for row in pivots
    ])
    relationships = case.get("relationships") or []
    relationship_table = table(("From", "Relationship", "To", "Source", "Evidence"), [
        cells(indicator(row.get("source_value"), row.get("source_type")), esc(row.get("relation")),
              indicator(row.get("target_value"), row.get("target_type")), esc(row.get("evidence_source")),
              evidence_refs(row.get("evidence_ids")))
        for row in relationships
    ])

    hypotheses = case.get("hypotheses") or []
    hypothesis_table = table(("Hypothesis", "Strength", "Supporting evidence", "Contradicting evidence", "Gaps"), [
        cells(esc(row.get("hypothesis") or row.get("subject")), esc(row.get("evidence_strength")),
              evidence_refs(row.get("supporting_evidence_ids")), evidence_refs(row.get("contradicting_evidence_ids")),
              "<br>".join(esc(gap) for gap in (row.get("gaps") or [])))
        for row in hypotheses
    ])
    summary = ai.get("assessment_text") or assessment.get("assessment_text") or ""
    # Historical fallback reports inferred maliciousness from source and observation counts.
    legacy_fallback = summary.startswith("Telemetry evaluated. Target has ")
    verdict_label = ai.get("verdict_label") or assessment.get("verdict_label") or "Inconclusive"
    confidence = ai.get("confidence_score")
    if confidence is None:
        confidence = assessment.get("confidence_score")
    follow_up = ai.get("recommended_action") or assessment.get("recommended_action")
    if legacy_fallback:
        verdict_label = "Inconclusive"
        confidence = None
        summary = "The stored assessment only counted observations and sources. Review the source evidence before classifying the target."
        follow_up = "Validate the queried indicator in the original report and internal telemetry."
    confidence_label = f"<span>Confidence {esc(confidence)}/100</span>" if confidence is not None else ""
    summary_html = f"<p class='assessment'>{esc(summary)}</p>" if summary else ""
    action_html = f"<p><strong>Suggested follow-up</strong> {esc(follow_up)}</p>" if follow_up else ""
    limitations_html = f"<section><h2>Source gaps</h2><ul>{limitations}</ul></section>" if limitations else ""
    target = _defang_ioc(raw_root_val, root_type.lower())
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    html_content = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="mantis-target" content="{esc(target)}">
<meta name="mantis-verdict" content="{esc(verdict_label)}">
<title>MANTIS IOC Investigation</title>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&amp;family=Plus+Jakarta+Sans:wght@400;500;600;700&amp;display=swap">
<style>
:root {{ color-scheme: dark; --bg:#0d1119; --line:#293344; --muted:#a4b1c5; --text:#edf1f7; --accent:#ffcc00; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; background:var(--bg); color:var(--text); font:14px/1.55 'Plus Jakarta Sans',system-ui,sans-serif; }}
main {{ max-width:1100px; margin:auto; padding:clamp(16px,4vw,36px); }}
h1 {{ font-size:24px; margin:0 0 8px; }}
h2 {{ font-size:16px; margin:0 0 8px; }}
p {{ margin:8px 0; }}
code {{ font-family:"IBM Plex Mono",Consolas,monospace; overflow-wrap:anywhere; }}
header, section {{ padding:16px 0; border-bottom:1px solid var(--line); }}
header {{ padding-top:0; }}
.meta, .muted {{ color:var(--muted); }}
.meta {{ display:flex; flex-wrap:wrap; gap:4px 14px; font-size:12px; }}
.verdict {{ color:var(--accent); }}
.assessment {{ white-space:pre-line; overflow-wrap:anywhere; }}
ul {{ padding-inline-start:20px; margin:0; }}
details {{ border:1px solid var(--line); border-radius:6px; margin:8px 0; }}
summary {{ cursor:pointer; padding:9px 12px; font-weight:600; }}
.table-scroll {{ overflow-x:auto; }}
table {{ border-collapse:collapse; width:100%; font-size:13px; }}
td, th {{ padding:8px 10px; text-align:left; vertical-align:top; border-top:1px solid var(--line); overflow-wrap:anywhere; }}
th {{ color:var(--muted); }}
a {{ color:#b9d8f5; }}
header {{ padding:22px; border:1px solid var(--line); border-radius:12px; background:#151d2b; }}
header p code {{ color:var(--accent); }}
.assessment-panel {{ margin-top:14px; padding:16px 18px; border:1px solid var(--line); border-inline-start:3px solid var(--accent); border-radius:8px; background:#141b27; }}
details {{ background:#121925; }}
details[open] > summary {{ border-bottom:1px solid var(--line); }}
th {{ background:#182232; white-space:nowrap; }}
td {{ min-width:95px; }}
tbody tr:nth-child(even) {{ background:rgba(255,255,255,.025); }}
.evidence-list {{ list-style:none; padding:0; }}
.evidence-row {{ display:grid; grid-template-columns:minmax(0,1fr) minmax(150px,25%); gap:8px 18px; padding:10px 14px; border-top:1px solid var(--line); }}
.evidence-row:first-child {{ border-top:0; }}
.evidence-row:nth-child(even) {{ background:rgba(255,255,255,.025); }}
.evidence-value, .evidence-meta {{ min-width:0; overflow-wrap:anywhere; }}
.evidence-meta {{ display:flex; flex-wrap:wrap; align-content:start; gap:4px 8px; color:var(--muted); font-size:12px; }}
.evidence-meta > span:first-child {{ color:var(--text); background:#243145; border-radius:4px; padding:0 6px; }}
.context-label {{ color:var(--muted); font-size:12px; }}
@media (max-width:600px) {{ .evidence-row {{ grid-template-columns:minmax(0,1fr); }} }}
:focus-visible {{ outline:2px solid var(--accent); outline-offset:2px; }}
@media print {{
:root {{ color-scheme:light; --bg:white; --text:black; --muted:#444; --line:#ccc; --accent:#444; }}
main {{ max-width:none; padding:0; }} a {{ color:inherit; }}
header, .assessment-panel, details, th, .evidence-meta > span:first-child {{ background:white; }}
}}
</style>
</head>
<body>
<main>
<header>
<h1>IOC investigation</h1>
<p>{esc(root_type)} {indicator(raw_root_val, root_type)}</p>
<div class="meta"><span>{esc(case_id)}</span><span>Generated {generated}</span></div>
</header>
<section class="assessment-panel">
<h2><span class="verdict">{esc(verdict_label)}</span></h2>
<div class="meta">{confidence_label}</div>
{summary_html}{action_html}
</section>
{mentions}
{limitations_html}
{disclosure(f"Evidence to review ({len(evidence_rows)})", evidence_list(evidence_rows))}
{disclosure(f"Shared infrastructure and context ({len(context_rows)})", evidence_list(context_rows))}
{disclosure(f"Hypotheses ({len(hypotheses)})", hypothesis_table)}
{disclosure(f"Relationships ({len(relationships)})", relationship_table)}
{disclosure(f"Pivots ({len(pivots)})", pivot_table)}
{disclosure(f"Source coverage ({len(sources)})", coverage)}
</main>
<script>
document.addEventListener('click', event => {{
    const link = event.target.closest('a[href^="#ev-"]');
    if (!link) return;
    const target = document.getElementById(link.getAttribute('href').slice(1));
    const disclosure = target?.closest('details');
    if (disclosure) disclosure.open = true;
}});
</script>
</body>
</html>"""

    reports_dir = os.path.join(DATA_DIR, "reports")
    os.makedirs(reports_dir, exist_ok=True)
    filename = f"mantis_report_{case_id}.html"
    filepath = os.path.join(reports_dir, filename)
    with open(filepath, "w", encoding="utf-8") as f:
        f.write(html_content)
        
    with _connect() as db:
        _record_timeline(db, case_id, "deliver", "Delivered Threat Intelligence Briefing", f"Saved to {filename}", "aead_engine", "success", {"filepath": filepath})
        
    return {
        "case_id": case_id,
        "title": f"MANTIS IOC Investigation - {root_type}: {raw_root_val}",
        "html": html_content,
        "filename": filename,
        "filepath": filepath
    }


def list_saved_reports() -> List[Dict[str, Any]]:
    reports_dir = os.path.join(DATA_DIR, "reports")
    os.makedirs(reports_dir, exist_ok=True)
    out = []
    for fname in os.listdir(reports_dir):
        if not fname.endswith(".html"):
            continue
        fpath = os.path.join(reports_dir, fname)
        st = os.stat(fpath)
        case_id = fname.replace("mantis_report_", "").replace(".html", "")
        target = case_id
        verdict = "CTI Report"
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                head = f.read(4000)
                target_meta = re.search(r'<meta name="mantis-target" content="([^"]*)">', head)
                verdict_meta = re.search(r'<meta name="mantis-verdict" content="([^"]*)">', head)
                if target_meta or verdict_meta:
                    from html import unescape
                    if target_meta:
                        target = unescape(target_meta.group(1))
                    if verdict_meta:
                        verdict = unescape(verdict_meta.group(1))
                m = re.search(r"target-value.*?</i>\s*([^<]+)</div>", head, re.DOTALL)
                if m:
                    target = m.group(1).strip()
                v = re.search(r"verdict-badge.*?</i>\s*([^<]+)</span>", head, re.DOTALL)
                if v:
                    verdict = v.group(1).strip()
        except Exception:
            pass
        out.append({
            "filename": fname,
            "case_id": case_id,
            "target": target,
            "verdict": verdict,
            "size_bytes": st.st_size,
            "created_at": datetime.fromtimestamp(st.st_mtime, timezone.utc).isoformat(),
            "url": f"/api/ai/reports/{fname}"
        })
    out.sort(key=lambda x: x["created_at"], reverse=True)
    return out


def run_case_aead(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Retired: AI AEAD autonomous workflow has been removed.
    Historical cases and saved reports remain accessible via list_saved_reports/get_case.
    """
    return {
        "ok": False,
        "deprecated": True,
        "message": "The AI AEAD workflow has been retired. Historical reports remain available under History -> AI Reports.",
    }
