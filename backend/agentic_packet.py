"""Evidence that an analyst can hand to Hermes: collected from a Malware Analysis job or a case, shown item by item, and sent only when selected.

Never part of it: the sample, logs, sandbox results, reports that an AI wrote, folders of the host, and records whose provider does not allow
AI processing. Those are counted as withheld, so that the analyst knows about the gap.
"""
import json
import re
from typing import Any, Callable, Dict, Iterable, List, Optional

import agentic_origins
import binary_lab
import binary_reversing
import deployment_config
import malware_db
import static_triage
import ti_cases
from agent_redaction import redact
from ai_provider_normalizers import article_for_ai, has_restrictions, is_withheld, without_restricted, yara_for_ai
from ai_providers.storage import is_admin_user, resolve_scope_id
from social_redaction import redact_obj

MAX_CHARS = 120_000
MAX_ITEMS = 400
MAX_ITEM_CHARS = 8_000
DEFAULT_CHARS = 60_000  # what MANTIS preselects at most
ITEM_OVERHEAD = 60  # field names and numbers of one record in the request
HERMES_CHARS = 5_000  # text of Hermes 1.1.2 itself around a request without tools, measured with a local stand-in model
CHARS_PER_TOKEN = 3.5  # code, hashes and JSON need more tokens than prose, which has about 4
FUNCTIONS, STRINGS, IMPORTS, RECORDS = 40, 300, 300, 200
AI_SOURCE = "Hermes Agent (AI-generated)"
GROUPS = {
    "metadata": ("Sample facts", "M"), "classification": ("Classification", "K"), "function": ("Code", "F"), "import": ("Imports", "I"), "string": ("Strings", "S"),
    "indicator": ("Addresses in the sample", "N"), "note": ("Analyst notes", "A"), "ioc": ("Case indicators", "C"), "sample": ("Case samples", "H"),
    "ttp": ("Case techniques", "T"), "entity": ("Linked actors and families", "E"), "evidence": ("Case evidence", "R"), "finding": ("Earlier AI findings", "G"),
}
_CLOSED_SOURCE = re.compile(r"(?i).*(credential.?stealer|breach|telegram|opendir|exposure).*")
_MANTIS_HEAD = re.compile(r"\A\s*/\*[^\n]*\| Binary Lab \*/\s*(?:#include [^\n]*\s*)?")  # its module name, such as network_c2, is a guess of MANTIS and would steer the model
_MANAGED = re.compile(r"DllImport|Registry|Process\.Start|HttpClient|WebClient|WebRequest|Socket|Assembly\.Load|CreateDecryptor|CreateEncryptor|FromBase64String|ServiceBase|TaskService|Marshal\.|File\.(?:Write|Delete|Copy|Move)|Environment\.|static .*\bMain\(")
_RED = re.compile(r"(?i)tlp[:_ -]?(red|amber\+strict)")


class PacketError(ValueError):
    """The evidence cannot be used. The text is for the user."""


def _clean(value: Any) -> str:
    value = redact(redact_obj(value))
    text = binary_lab.without_host_paths(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, default=str))
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2066-\u2069]", " ", text).strip()


def _item(kind: str, ref: str, title: str, text: Any, source: str, origin: Dict[str, Any], default: bool = True, detail: str = "", limit: int = MAX_ITEM_CHARS) -> Dict[str, Any]:
    text = _clean(text)
    cut = len(text) > limit
    return {"ref": f"{kind}:{ref}"[:300], "kind": kind, "title": _clean(title)[:300] or GROUPS[kind][0], "detail": _clean(detail)[:200], "source": _clean(source)[:200],
            "text": f"{text[:limit]}\n[MANTIS cut the rest: {len(text) - limit:,} characters]" if cut else text, "cut": cut, "default": default, "origin": origin}


# ---- Malware Analysis job --------------------------------------------------
def job_items(job_id: str, index: int, user: Dict[str, Any]) -> tuple:
    try:
        job = binary_lab.require_access(job_id, scope_id=resolve_scope_id(user), is_admin=is_admin_user(user))
        sample = (job.get("samples") or [])[index] if index >= 0 else None
    except (ValueError, IndexError):
        sample = None
    if not sample:
        raise KeyError("This analysis does not exist.")
    out: List[Dict[str, Any]] = []
    sha256 = str(sample.get("sha256") or "").lower()
    origin = {"type": "malware_analysis", "job_id": job_id, "sample_index": index, "sha256": sha256}
    source = "MANTIS static analysis"
    facts = {"name": sample.get("name"), "sha256": sha256, "size": sample.get("size"), "kind": sample.get("kind")}
    try:
        triage = binary_lab.get_job_triage(job_id, index)
    except (LookupError, OSError):
        triage = {}
    facts.update({key: triage[key] for key in ("md5", "sha1", "format", "architecture", "kind", "managed", "entropy", "compiled", "compiled_note", "imphash", "pdb_path", "signature", "packer", "overlay_size", "error") if triage.get(key) not in (None, "")})
    out.append(_item("metadata", "facts", "File facts", {k: v for k, v in facts.items() if v not in (None, "")}, source, origin))
    if triage.get("sections"):
        out.append(_item("metadata", "sections", f"{len(triage['sections'])} sections", triage["sections"][:40], source, origin))
    if triage.get("notes"):
        out.append(_item("metadata", "notes", "Structure notes", triage["notes"][:40], source, origin, detail="Rules of MANTIS, no verdict"))

    repository = malware_db.get_sample(sha256) if re.fullmatch(r"[a-f0-9]{64}", sha256) else None
    if repository:
        _refuse_red([f"tlp:{repository.get('tlp')}", *(repository.get("tags") or [])], "sample")
        labels = {key: repository.get(key) for key in ("malware_family", "threat_actor", "tags", "description") if repository.get(key)}
        if labels:
            out.append(_item("classification", "repository", "Labels in the Malware Repository", labels, "Malware Repository, entered by an analyst", origin, default=False, detail="A claim to test"))

    try:
        catalogs = binary_lab.get_job_catalogs(job_id, index)
        work = binary_reversing.workspace(job_id, index)
    except (ValueError, OSError):
        catalogs, work = {}, {}
    engine = {"ida": "IDA Pro", "ghidra": "Ghidra"}.get(str(work.get("engine")), "Decompiler")
    out += _functions(job_id, index, catalogs, work, engine, origin) or _managed(job_id, index, origin)
    imports = catalogs.get("imports") or [{"module": lib.get("library"), "name": name} for lib in triage.get("imports") or [] for name in lib.get("functions") or []]
    imports = sorted(imports, key=lambda row: not [c for c in row.get("capabilities") or [] if c != "other"])
    for n, row in enumerate(imports[:IMPORTS]):
        groups = [str(c) for c in row.get("capabilities") or [] if c != "other"]
        name = f"{row['module']}: {row['name']}" if row.get("module") else str(row["name"])
        callers = [str(c.get("name") or c.get("address") if isinstance(c, dict) else c) for c in (row.get("called_by") or [])[:6]]
        out.append(_item("import", name, name, " ".join(filter(None, (name, f"[{', '.join(groups)}]" if groups else "", f"called by {', '.join(callers)}" if callers else ""))), source, origin,
                         default=bool(groups) and n < 120 or n < 30, detail=", ".join(groups), limit=600))
    # .NET workspaces hold plain texts instead of records.
    strings = catalogs.get("strings") or [{"text": text} for text in work.get("strings") or [] if isinstance(text, str)]
    named = {str(value).strip().lower() for row in imports for value in (row.get("name"), row.get("module"), f"{row.get('module')}.dll") if value}
    strings = [row for row in strings if len(row.get("text", "").strip()) >= 5 and row["text"].strip().lower() not in named]  # the import table repeats itself as strings
    if not strings:
        found = triage.get("strings") or {}
        strings = [{"text": text, "categories": [name]} for name in ("urls", "hosts", "addresses", "registry", "paths") for text in (found.get(name) if isinstance(found.get(name), list) else [])]
    strings = sorted(strings, key=lambda row: (not row.get("categories"), not row.get("referenced_by")))
    seen = set()
    for row in strings:
        if row["text"] in seen or len(seen) >= STRINGS:
            continue
        seen.add(row["text"])
        users = [str(c.get("name") or c.get("function") or c.get("address") if isinstance(c, dict) else c) for c in (row.get("referenced_by") or [])[:6]]
        where = " ".join(filter(None, (f"at {row['address']}" if row.get("address") else "", f"used by {', '.join(users)}" if users else "")))
        out.append(_item("string", f"{row.get('address') or ''}:{row['text'][:200]}", row["text"][:200], f"{json.dumps(row['text'][:1000], ensure_ascii=False)} {where}".strip(), source, origin,
                         default=bool(row.get("categories")) and len(seen) <= 100 or len(seen) <= 40, detail=", ".join(map(str, row.get("categories") or [])), limit=1200))
    try:
        for row in binary_lab.case_evidence(job_id, index)["observations"]:
            if row["type"] in ("url", "ip") and row["value"] not in seen:  # otherwise it is already there as a string
                out.append(_item("indicator", row["value"], row["value"], f"{row['value']} ({row['statement']})", source, origin, limit=1200))
    except ValueError:
        pass
    names = {binary_reversing._address(fn): str(fn.get("name") or "") for fn in work.get("functions") or [] if isinstance(fn, dict)}
    for address, note in list((work.get("notes") or {}).items())[:60]:
        if isinstance(note, dict) and str(note.get("text") or "").strip():
            out.append(_item("note", address, f"Note on {names.get(address) or '0x' + address}", note["text"], f"Analyst {note.get('updated_by') or ''}".strip(), {**origin, "address": f"0x{address}"}, detail="Written in MANTIS"))
    return out, [], {"title": str(sample.get("name") or "Sample")[:200], "sha256": sha256}


def _functions(job_id: str, index: int, catalogs: Dict[str, Any], work: Dict[str, Any], engine: str, origin: Dict[str, Any]) -> List[Dict[str, Any]]:
    ranked = (catalogs.get("triage") or {}).get("ranked_functions") if isinstance(catalogs.get("triage"), dict) else None
    signals = {str(row.get("address") or "").lower().removeprefix("0x"): row.get("signals") or [] for row in ranked or [] if isinstance(row, dict)}
    places = {address: n for n, address in enumerate(signals)}
    functions = [fn for fn in work.get("functions") or [] if isinstance(fn, dict) and binary_reversing._address(fn)]
    number = lambda fn, key: fn.get(key) if isinstance(fn.get(key), (int, float)) else 0
    functions.sort(key=lambda fn: (places.get(binary_reversing._address(fn), 10**6), -number(fn, "triage_score"), -number(fn, "size")))
    out = []
    for fn in functions[:FUNCTIONS]:
        address = binary_reversing._address(fn)
        try:
            code = binary_reversing.function_code(job_id, index, address)
        except (ValueError, OSError):
            continue
        body, form = (_MANTIS_HEAD.sub("", code["source"]), "decompiled code") if code["source"].strip() else (code["assembly"], "assembly")
        if not body.strip():
            continue
        reasons = [str(s.get("reason") or s.get("name") or "") if isinstance(s, dict) else str(s) for s in signals.get(address, [])][:8]
        name = str(fn.get("name") or f"sub_{address}")
        head = f"{name} at 0x{address}, {form}" + (f"\nWhy it was ranked: {'; '.join(filter(None, reasons))}" if any(reasons) else "")
        out.append(_item("function", address, f"{name} (0x{address})", f"{head}\n{body}", engine, {**origin, "address": f"0x{address}"}, default=len(out) < 8, detail=f"{form}{', ' + reasons[0] if reasons and reasons[0] else ''}"))
    return out


def _managed(job_id: str, index: int, origin: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The C# files of a .NET sample, those with calls to the system first."""
    try:
        files = binary_reversing.managed_sources(job_id, index)
    except (ValueError, OSError):
        return []
    files.sort(key=lambda file: (-len(set(_MANAGED.findall(file[1]))), -len(file[1])))
    return [_item("function", name, name, f"{name}, decompiled C# code\n{text}", "ILSpy", {**origin, "file": name}, default=n < 8, detail="C# code") for n, (name, text) in enumerate(files[:FUNCTIONS])]


# ---- Case ------------------------------------------------------------------
def case_actor(user: Dict[str, Any]) -> Dict[str, Any]:
    return {"actor": str(user.get("username") or "").strip(), "is_admin": not deployment_config.is_server_mode() or user.get("role") == "admin"}


def _refuse_red(tags: Iterable[Any], what: str) -> None:
    if any(_RED.fullmatch(str(tag).strip()) for tag in tags):
        raise PacketError(f"This {what} is marked TLP:RED or TLP:AMBER+STRICT. MANTIS does not send it to Hermes, because its model provider can be outside of your organization.")


def _closed(row: Dict[str, Any]) -> bool:
    names = [row.get("source"), row.get("provider"), *(row.get("snapshot") or {}).get("sources", [])] if isinstance(row.get("snapshot"), dict) else [row.get("source")]
    if isinstance(row.get("tags"), list) and any(_RED.fullmatch(str(tag).strip()) for tag in row["tags"]):
        return True
    return ti_cases._licensed_evidence(row) or has_restrictions(row) or any(isinstance(name, str) and (is_withheld(name) or _CLOSED_SOURCE.fullmatch(name)) for name in names)


def case_items(case_id: int, user: Dict[str, Any], own: bool = True) -> tuple:
    who = case_actor(user)
    case = ti_cases.case_detail(case_id, **who)
    _refuse_red(case.get("tags") or [], "case")
    out, withheld = [], []
    origin = {"type": "case", "case_id": case_id, "case": case["case_id"]}
    entered = "Entered in the case by an analyst"
    for key, title in (("description", "Case description"), ("notes", "Case notes")):
        if str(case.get(key) or "").strip():
            out.append(_item("note", f"case-{key}", title, case[key], entered, {**origin, "field": key}, default=own and key == "description"))
    for ioc in case["iocs"][:RECORDS]:
        if _closed(ioc):
            withheld.append({"title": str(ioc.get("value"))[:120], "reason": "Its marking or source does not allow AI processing."})
            continue
        fact = {"value": ioc["value"], "type": ioc.get("type"), "assessment": ioc.get("case_assessment") or ioc.get("assessment"), "confidence": ioc.get("case_confidence") or ioc.get("confidence"),
                "first_seen": ioc.get("first_seen"), "last_seen": ioc.get("last_seen"), "tags": ioc.get("tags"), "description": ioc.get("description"), "case_note": ioc.get("note")}
        out.append(_item("ioc", str(ioc["id"]), ioc["value"], {k: v for k, v in fact.items() if v}, entered, {**origin, "ioc_id": ioc["id"]}, default=own, detail=str(ioc.get("type") or ""), limit=2000))
        if ioc.get("enrichments"):
            withheld.append({"title": f"Saved provider records of {str(ioc['value'])[:100]}", "reason": "Provider answers are not passed on. Add the relevant fact as a note."})
    for row in case["samples"][:RECORDS]:
        fact = {"sha256": row["sha256"], "filename": row.get("filename"), "size": row.get("size"), "source": row.get("source")}
        out.append(_item("sample", f"{row['sha256']}:{row.get('source')}", row.get("filename") or row["sha256"], {k: v for k, v in fact.items() if v}, entered, {**origin, "sha256": row["sha256"]}, default=own, detail=row["sha256"][:16], limit=1500))
    known = ti_cases.known_techniques()
    for ttp in case["ttps"][:RECORDS]:
        name = known.get(ttp, {}).get("name", "")
        out.append(_item("ttp", ttp, f"{ttp} {name}".strip(), f"{ttp} {name}".strip(), entered, {**origin, "technique": ttp}, default=own))
    for row in case["entities"][:RECORDS]:
        fact = {"kind": row.get("entity_kind"), "name": row.get("entity_name"), "confidence": row.get("confidence"), "note": row.get("note")}
        out.append(_item("entity", str(row["id"]), f"{row.get('entity_name')}", {k: v for k, v in fact.items() if v}, entered, {**origin, "entity": row["id"]}, default=own, detail="A link to test, no proof", limit=2500))
    records = ti_cases.list_evidence(case_id, **who)
    for row in records["items"][:RECORDS]:
        if row.get("source") == AI_SOURCE:
            out.append(_item("finding", str(row["id"]), row["title"], {"title": row["title"], **{k: v for k, v in row["snapshot"].items() if k in ("Finding", "Basis", "Confidence")}}, AI_SOURCE,
                             {**origin, "evidence_id": row["id"]}, default=False, detail="AI interpretation, not independent evidence", limit=3000))
            continue
        if _closed(row):
            withheld.append({"title": str(row.get("title"))[:120], "reason": "Its marking or source does not allow AI processing."})
            continue
        snapshot = without_restricted(row["snapshot"])
        snapshot = article_for_ai(snapshot) if row["kind"] == "article" else yara_for_ai(snapshot) if row["kind"] == "detection_rule" else snapshot
        fact = {"title": row["title"], "kind": row["kind"], "url": row.get("url"), "published_at": row.get("published_at"), "collected_at": row.get("collected_at"),
                "verified_by_analyst": row["verified"] or None, "analyst_note": row.get("note"), "techniques": row.get("ttps"), "content": snapshot}
        out.append(_item("evidence", str(row["id"]), row["title"], {k: v for k, v in fact.items() if v not in (None, "", [], {})}, row.get("source") or "Not stated",
                         {**origin, "evidence_id": row["id"], "record_id": row.get("record_id"), "url": row.get("url"), "collected_at": row.get("collected_at")}, default=own, detail=f"{row['kind'].replace('_', ' ')}{', verified' if row['verified'] else ''}"))
    for url in records["references"][:RECORDS]:
        out.append(_item("evidence", f"reference:{url}", url, url, "Reference of the case, content not included", {**origin, "url": url}, default=False, detail="Link only", limit=1000))
    return out, withheld, {"title": case["name"][:200], "case": case["case_id"]}


# ---- Selection -------------------------------------------------------------
def candidates(target: Dict[str, Any], user: Dict[str, Any]) -> Dict[str, Any]:
    """All items that could be sent. KeyError when the job or case does not exist for this account."""
    try:
        if target["task"] == "malware_analysis":
            items, withheld, info = job_items(str(target.get("job_id") or ""), int(target.get("sample_index") or 0), user)
            if target.get("case_id"):
                more, hidden, case = case_items(int(target["case_id"]), user, own=False)
                items, withheld, info = items + more, withheld + hidden, {**info, "case": case["case"], "case_name": case["title"]}
        else:
            items, withheld, info = case_items(int(target.get("case_id") or 0), user)
    except ti_cases.AccessDeniedError:
        raise KeyError("This case does not exist.") from None
    unique = list({item["ref"]: item for item in items}.values())
    _trim(unique)
    return {"items": unique, "withheld": withheld, "info": info}


def _trim(items: List[Dict[str, Any]]) -> None:
    """Unselects repeated text, and what goes beyond the size that MANTIS preselects. The analyst can still select it."""
    seen: Dict[str, List[tuple]] = {}
    for item in items:
        if item["kind"] not in ("function", "evidence", "note"):
            continue
        code = item["kind"] == "function"
        body = item["text"].partition("\n")[2] if code else item["text"]
        marks = agentic_origins.shingles(re.sub(r"(?i)\b(sub|fun|loc|dat|unk|byte|dword|qword|off)_[0-9a-f]+", r"\1", body) if code else body)
        same = next((title for other, title in seen.get(item["kind"], []) if agentic_origins.overlap(marks, other) >= 0.9 and max(len(marks), len(other)) < 2 * min(len(marks), len(other))), None)
        if same:
            item.update(default=False, detail=f"Repeats {same[:80]}{', ' + item['detail'] if item['detail'] else ''}"[:200])
        else:
            seen.setdefault(item["kind"], []).append((marks, item["title"]))
    size = 0
    for item in sorted(items, key=lambda i: i["kind"] == "function"):  # code is long, so it does not push out the short facts
        if item["default"]:
            size += len(item["text"])
            item["default"] = size <= DEFAULT_CHARS


def tokens(chars: int) -> int:
    """A rough estimate. Each model counts differently."""
    return round(chars / CHARS_PER_TOKEN, -2) if chars >= 1000 else round(chars / CHARS_PER_TOKEN)


def grouped(found: Dict[str, Any]) -> Dict[str, Any]:
    """The candidates for the page, without their full text."""
    groups = []
    for kind, (label, _) in GROUPS.items():
        rows = [{"ref": i["ref"], "title": i["title"], "detail": i["detail"], "source": i["source"], "chars": len(i["text"]), "cut": i["cut"], "default": i["default"]} for i in found["items"] if i["kind"] == kind]
        if rows:
            groups.append({"kind": kind, "label": label, "items": rows})
    return {"groups": groups, "withheld": found["withheld"][:100], "withheld_total": len(found["withheld"]), "info": found["info"], "limits": {"chars": MAX_CHARS, "items": MAX_ITEMS}}


def select(found: Dict[str, Any], refs: List[str], note: str = "", author: str = "") -> List[Dict[str, Any]]:
    """The chosen items with their IDs. A choice that no longer exists is refused, because the analyst approved something else."""
    by_ref, wanted = {item["ref"]: item for item in found["items"]}, list(dict.fromkeys(refs))
    if missing := [ref for ref in wanted if ref not in by_ref]:
        raise PacketError(f"{len(missing)} selected item{'s' if len(missing) > 1 else ''} changed or no longer exist{'' if len(missing) > 1 else 's'}. Load the evidence again.")
    chosen = [by_ref[ref] for ref in wanted]
    if note.strip():
        chosen.append(_item("note", "run", "Note for this analysis", note[:5000], f"Analyst {author}".strip(), {"type": "run"}))
    if not [item for item in chosen if item["kind"] != "note"]:
        raise PacketError("Select at least one piece of evidence. A note alone is not enough.")
    if len(chosen) > MAX_ITEMS:
        raise PacketError(f"At most {MAX_ITEMS} items can be sent. {len(chosen)} are selected.")
    if (size := sum(len(item["text"]) for item in chosen)) > MAX_CHARS:
        raise PacketError(f"The selection has {size:,} characters. At most {MAX_CHARS:,} can be sent.")
    counts: Dict[str, int] = {}
    order = list(GROUPS)
    out = []
    for item in sorted(chosen, key=lambda i: order.index(i["kind"])):
        counts[item["kind"]] = counts.get(item["kind"], 0) + 1
        out.append({"id": f"{GROUPS[item['kind']][1]}{counts[item['kind']]}", **{k: v for k, v in item.items() if k not in ("default", "detail")}})
    return out
