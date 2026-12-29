"""The skills of MANTIS for Hermes: portable SKILL.md files, their installation in the Hermes home of MANTIS, and which references a request needs.

MANTIS never overwrites a skill that the user changed, and never touches a skill in another Hermes home. Hermes itself loads a skill
(`hermes chat -s`, which fails for an unknown one). References are not loaded with it, and reading them would need a tool. So MANTIS adds the
few that fit the request to the request itself.
"""
import hashlib
import json
import re
import shutil
import time
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

import yaml

import hermes_connector as hermes

SOURCE = Path(__file__).resolve().parent / "hermes" / "skills"
STANDARDS, MALWARE, ATTRIBUTION = "mantis-analysis-standards", "mantis-malware-analysis", "mantis-threat-attribution"
NAMES = (STANDARDS, MALWARE, ATTRIBUTION)
TASK_SKILLS = {"malware_analysis": (STANDARDS, MALWARE), "threat_attribution": (STANDARDS, ATTRIBUTION)}
MAX_SKILL_CHARS = 60_000
MAX_EXTRA = 3
_CODE = re.compile(r"^Activation code: `([A-Z0-9][A-Z0-9.\-]{5,60})`\s*$", re.M)
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")


def _files(folder: Path) -> Dict[str, str]:
    """SHA-256 of each text file of a skill. Line endings do not count, because Git changes them on Windows."""
    found = {}
    for path in sorted(folder.rglob("*")) if folder.is_dir() else ():
        if path.is_file() and not path.is_symlink():
            found[path.relative_to(folder).as_posix()] = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    return found


def describe(folder: Path) -> Dict[str, str]:
    """Name, version and activation code in a SKILL.md. {} when Hermes could not use the file."""
    try:
        text = (folder / "SKILL.md").read_text(encoding="utf-8-sig")
        head = re.match(r"---\s*\n(.*?)\n---\s*\n", text, re.S)
        meta = yaml.safe_load(head.group(1)) if head and len(text) <= MAX_SKILL_CHARS else None
    except (OSError, UnicodeDecodeError, yaml.YAMLError):
        return {}
    if not isinstance(meta, dict) or not isinstance(meta.get("name"), str) or not isinstance(meta.get("description"), str):
        return {}
    code = _CODE.search(text)
    return {"name": meta["name"].strip()[:64], "description": meta["description"].strip()[:400], "version": str(meta.get("version") or "")[:20], "code": code.group(1) if code else ""}


def folder_of(name: str) -> Path:
    return hermes.home_dir() / "skills" / name


def _receipt() -> Dict[str, Any]:
    return hermes._read(hermes.DATA_DIR / "skills.json")


_TEXT = {
    "installed": "Installed in the Hermes folder of MANTIS.",
    "missing": "Not installed yet. Check the installation to add it.",
    "outdated": "An older version is installed. Check the installation to update it.",
    "modified": "You changed this skill. MANTIS uses your version and does not overwrite it.",
    "incompatible": "The installed file has no valid header or activation code, so MANTIS cannot confirm its use. Restore the original.",
    "bundled": "MANTIS sends this skill with each request.",
}


def state_of(name: str) -> str:
    folder = folder_of(name)
    if not (folder / "SKILL.md").is_file():
        return "missing"
    present = _files(folder)
    if present == _files(SOURCE / name):
        return "installed"
    if present == _receipt().get(name):
        return "outdated"
    found = describe(folder)
    return "modified" if found.get("name") == name and found.get("code") else "incompatible"


def states(local: bool = True) -> List[Dict[str, Any]]:
    out = []
    for name in NAMES:
        bundled = describe(SOURCE / name)
        state = state_of(name) if local else "bundled"
        shown = (describe(folder_of(name)) or bundled) if state in ("outdated", "modified") else bundled
        out.append({"name": name, "description": bundled["description"], "version": shown["version"], "bundled_version": bundled["version"], "state": state, "text": _TEXT[state],
                    "usable": state in ("installed", "outdated", "modified", "bundled")})
    return out


def install(restore: str = "") -> List[Dict[str, Any]]:
    """Adds missing skills and updates those that nobody changed. `restore` puts the original of one skill back and keeps the changed one as a backup."""
    if restore and restore not in NAMES:
        raise KeyError(restore)
    hermes.prepare_home()
    receipt = _receipt()
    try:
        for name in NAMES:
            state, target = state_of(name), folder_of(name)
            if state == "installed" or state in ("modified", "incompatible") and name != restore:
                continue
            if target.exists():
                backup = hermes.DATA_DIR / "skill-backups" / f"{name}-{time.strftime('%Y%m%d-%H%M%S')}-{time.time_ns() % 1000:03d}"
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(target), str(backup))
            shutil.copytree(SOURCE / name, target)
            receipt[name] = _files(target)
        hermes.write_text(hermes.DATA_DIR / "skills.json", json.dumps(receipt, indent=2))
    except OSError:
        raise hermes.HermesError("home_not_writable", "MANTIS cannot write its skills to the Hermes folder. Check the permissions and the free space.") from None
    return states()


def extra() -> List[Dict[str, str]]:
    """Other skills that the user put into the Hermes folder of MANTIS, as the last check listed them. Hermes brings many of its own, which are not offered."""
    out = []
    for name in (hermes.settings()["check"].get("local_skills") or [])[:100]:
        if name in NAMES or not isinstance(name, str) or not _NAME.fullmatch(name):
            continue
        for path in [folder_of(name), *(p for p in (hermes.home_dir() / "skills").glob(f"*/{name}"))]:
            found = describe(path)
            if found.get("name") == name:
                out.append({"name": name, "description": found["description"], "version": found["version"]})
                break
    return out


def references_for(task: str, kinds: Iterable[str]) -> List[str]:
    """Only the references that this evidence needs."""
    kinds = set(kinds)
    if task == "malware_analysis":
        chosen = [(MALWARE, "capability-evidence.md", bool(kinds & {"function", "import"})), (MALWARE, "family-and-indicators.md", bool(kinds & {"string", "indicator", "classification", "ioc"})),
                  (STANDARDS, "attack-mapping.md", bool(kinds & {"function", "import", "ttp"})), (STANDARDS, "source-evaluation.md", bool(kinds & {"evidence", "ioc", "entity"}))]
    else:
        chosen = [(ATTRIBUTION, "claim-scopes.md", True), (ATTRIBUTION, "competing-hypotheses.md", True), (STANDARDS, "source-evaluation.md", bool(kinds - {"note", "ttp"})),
                  (STANDARDS, "attack-mapping.md", "ttp" in kinds)]
    return [f"{skill}/references/{file}" for skill, file, wanted in chosen if wanted]


def text_of(relative: str, local: bool) -> str:
    """A file of a skill: the installed version, which the user may have changed, or the one of MANTIS."""
    name, _, rest = relative.partition("/")
    if name not in NAMES or ".." in rest:
        raise KeyError(relative)
    for base in (folder_of(name),) if local else ():
        path = base / rest
        if path.is_file() and path.stat().st_size <= MAX_SKILL_CHARS:
            return path.read_text(encoding="utf-8-sig", errors="replace")
    return (SOURCE / relative).read_text(encoding="utf-8")


def plan(task: str, kinds: Iterable[str], local: bool, more: Optional[List[str]] = None) -> Dict[str, Any]:
    """What a run loads: skills with their activation codes, and the references for this evidence."""
    more = list(dict.fromkeys(more or []))
    if more and (not local or len(more) > MAX_EXTRA or not set(more) <= {row["name"] for row in extra()}):
        raise hermes.HermesError("skill_unavailable", "An additional skill is not available in the Hermes folder of MANTIS. Check the installation, then select it again.")
    rows, by_name = [], {row["name"]: row for row in states(local)}
    for name in TASK_SKILLS[task]:
        row = by_name[name]
        if not row["usable"]:
            raise hermes.HermesError("skill_unavailable", f"The skill {name} is {'missing' if row['state'] == 'missing' else 'not usable'}. Open Settings, Agentic AI and check the installation.")
        folder = folder_of(name) if local else SOURCE / name
        rows.append({"name": name, "version": row["version"], "state": row["state"], "code": describe(folder)["code"], "sha256": _files(folder)["SKILL.md"],
                     "delivery": "hermes" if local else "request"})
    return {"skills": rows, "extra": [{"name": name, "delivery": "hermes"} for name in more], "references": references_for(task, kinds)}
