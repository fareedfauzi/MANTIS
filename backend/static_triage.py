"""Static facts about a stored file. The file is parsed and never run, and nothing leaves this computer."""
from __future__ import annotations

import hashlib
import math
import re
import threading
from collections import Counter, OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import cti_extract
from sample_similarity.extract import PACKER_SECTIONS, _file_type

MAX_BYTES = 256 * 1024 * 1024
MAX_STRING_BYTES = 32 * 1024 * 1024
MAX_LISTED = 200

# Windows functions that often appear together with a technique. An import is a lead and not proof of its use.
API_GROUPS = {
    "Process injection": ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "QueueUserAPC",
                          "SetThreadContext", "NtCreateThreadEx", "RtlCreateUserThread", "NtMapViewOfSection"),
    "Anti-debugging": ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "NtSetInformationThread"),
    "Credential access": ("CredEnumerateA", "CredEnumerateW", "LsaRetrievePrivateData", "MiniDumpWriteDump", "CryptUnprotectData", "SamConnect"),
    "Input and screen capture": ("SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState", "BitBlt", "GetClipboardData"),
    "Persistence and services": ("CreateServiceA", "CreateServiceW", "RegSetValueExA", "RegSetValueExW", "StartServiceA", "StartServiceW"),
    "Cryptography": ("CryptEncrypt", "CryptDecrypt", "CryptGenKey", "BCryptEncrypt", "BCryptDecrypt", "CryptAcquireContextA", "CryptAcquireContextW"),
    "Network": ("InternetOpenA", "InternetOpenW", "HttpSendRequestA", "HttpSendRequestW", "WinHttpOpen", "WSAStartup", "URLDownloadToFileA",
                "URLDownloadToFileW", "connect", "DnsQuery_A", "DnsQuery_W"),
    "Privileges": ("AdjustTokenPrivileges", "OpenProcessToken", "ImpersonateLoggedOnUser", "DuplicateTokenEx"),
    "Process discovery": ("CreateToolhelp32Snapshot", "Process32First", "Process32FirstW", "EnumProcesses"),
}
_API_LOOKUP = {name.lower(): group for group, names in API_GROUPS.items() for name in names}

_ASCII = re.compile(rb"[\x20-\x7e]{6,400}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){6,400}")
_REGISTRY = re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|SOFTWARE|SYSTEM\\CurrentControlSet)\\[^\"'<>|]{3,200}", re.IGNORECASE)
_WINDOWS_PATH = re.compile(r"(?:[A-Za-z]:\\|%[A-Za-z]+%\\|\\\\[\w.$-]+\\)[^\"'<>|*?:]{3,200}")
# Loopback, version numbers such as 6.0.0.0, and object identifiers of certificates such as 2.5.29.15.
_NOT_AN_ADDRESS = re.compile(r"^(?:0|127|255|2\.5)\.|\.0\.0$")
# Certificate and format addresses that nearly every signed or .NET file contains.
_COMMON_HOSTS = ("microsoft.com", "w3.org", "digicert.com", "verisign.com", "symantec.com", "symcb.com", "symcd.com", "globalsign.com", "globalsign.net",
                 "sectigo.com", "usertrust.com", "comodoca.com", "thawte.com", "entrust.net", "openxmlformats.org", "xmlsoap.org")


class FileTooLarge(ValueError):
    pass


def entropy(data: bytes) -> float:
    size = len(data)
    return round(-sum(n / size * math.log2(n / size) for n in Counter(data).values()), 3) + 0.0 if size else 0.0


def _text(raw: Any) -> str:
    return (raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw or "")).rstrip("\0").strip()


def _section(name: str, raw: int, virtual: int, data: bytes, executable: bool, writable: bool) -> Dict[str, Any]:
    return {"name": name, "raw_size": raw, "virtual_size": virtual, "entropy": entropy(data),
            "executable": executable, "writable": writable, "md5": hashlib.md5(data).hexdigest() if data else ""}


def _pe(data: bytes) -> Dict[str, Any]:
    import pefile

    pe = pefile.PE(data=data, fast_load=True)
    try:
        wanted = ("IMPORT", "EXPORT", "DEBUG", "TLS", "DELAY_IMPORT", "RESOURCE", "COM_DESCRIPTOR")
        pe.parse_data_directories([pefile.DIRECTORY_ENTRY[f"IMAGE_DIRECTORY_ENTRY_{name}"] for name in wanted])
        header, optional = pe.FILE_HEADER, pe.OPTIONAL_HEADER
        directories = optional.DATA_DIRECTORY
        notes: List[Dict[str, str]] = []
        sections = [_section(_text(s.Name), int(s.SizeOfRawData), int(s.Misc_VirtualSize), s.get_data(),
                             bool(s.Characteristics & 0x20000000), bool(s.Characteristics & 0x80000000)) for s in pe.sections]

        imports: Dict[str, List[str]] = {}
        for attribute in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
            for entry in getattr(pe, attribute, None) or []:
                names = imports.setdefault(_text(entry.dll).lower(), [])
                names.extend(_text(item.name) or f"ordinal {item.ordinal}" for item in entry.imports or [])
        exported = getattr(pe, "DIRECTORY_ENTRY_EXPORT", None)
        exports = [_text(item.name) or f"ordinal {item.ordinal}" for item in exported.symbols] if exported else []

        packer = next((PACKER_SECTIONS[s["name"].lower()] for s in sections if s["name"].lower() in PACKER_SECTIONS), "")
        managed = bool(len(directories) > 14 and directories[14].Size)
        stamp = int(header.TimeDateStamp)
        compiled = datetime.fromtimestamp(stamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if stamp else ""
        pdb = ""
        repro = False
        for item in getattr(pe, "DIRECTORY_ENTRY_DEBUG", None) or []:
            repro = repro or getattr(item.struct, "Type", 0) == 16
            if getattr(item.entry, "PdbFileName", None):
                pdb = pdb or _text(item.entry.PdbFileName)

        overlay = pe.get_overlay_data_start_offset()
        signature = directories[4] if len(directories) > 4 else None
        signed = bool(signature and signature.Size)
        overlay_size = len(data) - overlay if overlay is not None else 0
        # A signature lies after the sections too, but it is not appended data.
        if signed and overlay is not None and signature.VirtualAddress >= overlay:
            overlay_size = max(0, overlay_size - int(signature.Size))

        if packer:
            notes.append({"level": "medium", "text": f"Section names of the packer {packer}."})
        for s in sections:
            if s["executable"] and s["writable"]:
                notes.append({"level": "medium", "text": f"Section {s['name'] or '(no name)'} can be written and executed."})
            if s["executable"] and s["entropy"] > 7.2 and s["raw_size"] > 4096 and not managed:
                notes.append({"level": "medium", "text": f"Code section {s['name'] or '(no name)'} has entropy {s['entropy']}. It can be packed or encrypted."})
        entry = int(optional.AddressOfEntryPoint)
        home = next((i for i, s in enumerate(pe.sections) if s.VirtualAddress <= entry < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)), None)
        if entry and home is None:
            notes.append({"level": "medium", "text": "The entry point lies outside all sections."})
        elif entry and len(sections) > 1 and home == len(sections) - 1:
            notes.append({"level": "low", "text": f"The entry point is in the last section, {sections[home]['name'] or '(no name)'}."})
        if not repro and stamp > datetime.now(timezone.utc).timestamp() + 86400:
            notes.append({"level": "low", "text": "The compile time is in the future."})
        tls = getattr(pe, "DIRECTORY_ENTRY_TLS", None)
        first = pe.get_dword_at_rva(tls.struct.AddressOfCallBacks - optional.ImageBase) if tls and tls.struct.AddressOfCallBacks else 0
        if first:
            notes.append({"level": "low", "text": "The file has TLS callbacks. Code can run before the entry point."})
        if overlay_size > 0:
            notes.append({"level": "low", "text": f"{overlay_size:,} bytes follow the last section."})
        if not managed and sum(map(len, imports.values())) < 5:
            notes.append({"level": "medium", "text": "Fewer than five imports. Functions may be resolved at run time."})

        rich = ""
        try:
            rich = hashlib.md5((pe.parse_rich_header() or {})["clear_data"]).hexdigest()
        except Exception:
            pass
        kinds = {0x14C: "x86", 0x8664: "x64", 0x1C0: "ARM", 0x1C4: "ARM", 0xAA64: "ARM64"}
        return {
            "format": "PE", "architecture": kinds.get(header.Machine, hex(header.Machine)),
            "kind": "Driver" if optional.Subsystem == 1 else "DLL" if header.Characteristics & 0x2000 else "Executable",
            "managed": managed, "compiled": "" if repro else compiled,
            "compiled_note": "The file has a reproducible build, so it holds no compile time." if repro else "The compile time can be forged.",
            "imphash": pe.get_imphash() or "", "rich_hash": rich, "pdb_path": pdb,
            "signature": "Present, not verified" if signed else "None", "packer": packer, "overlay_size": overlay_size,
            "sections": sections, "imports": imports, "exports": exports, "notes": notes,
        }
    finally:
        pe.close()


def _lief(data: bytes, kind: str) -> Dict[str, Any]:
    import lief

    binary = lief.parse(data)
    if binary is None:
        raise ValueError("The file could not be parsed.")
    machine = getattr(binary.header, "machine_type", None) or getattr(binary.header, "cpu_type", "")
    sections = []
    notes: List[Dict[str, str]] = []
    for s in binary.sections:
        content = bytes(s.content)
        flags = int(getattr(s, "flags", 0) or 0)
        executable = bool(flags & 0x4) if kind == "ELF" else bool(flags & 0x80000000)
        writable = bool(flags & 0x1) if kind == "ELF" else False
        sections.append(_section(_text(s.name), int(s.size), int(s.size), content, executable, writable))
        if executable and writable:
            notes.append({"level": "medium", "text": f"Section {_text(s.name)} can be written and executed."})
    if kind == "ELF" and not sections:
        notes.append({"level": "medium", "text": "The file has no section table. It can be packed or stripped on purpose."})
    libraries = [_text(getattr(lib, "name", lib)) for lib in getattr(binary, "libraries", [])]
    functions = [_text(f.name) for f in getattr(binary, "imported_functions", []) if _text(f.name)]
    imports: Dict[str, List[str]] = {library: [] for library in libraries}
    if functions:
        imports["(library not stated)"] = functions
    if data.find(b"UPX!", 0, 4 * 1024 * 1024) >= 0:
        notes.append({"level": "medium", "text": "Contains the marker of the packer UPX."})
    return {
        "format": "ELF" if kind == "ELF" else "Mach-O", "architecture": str(machine).rsplit(".", 1)[-1],
        "kind": str(getattr(binary.header, "file_type", "")).rsplit(".", 1)[-1], "managed": False, "sections": sections,
        "imports": imports, "exports": [_text(f.name) for f in getattr(binary, "exported_functions", []) if _text(f.name)], "notes": notes,
    }


def _strings(data: bytes) -> Dict[str, Any]:
    scanned = data[:MAX_STRING_BYTES]
    found: Dict[str, None] = {}
    for match in _ASCII.finditer(scanned):
        found.setdefault(match.group().decode("ascii"), None)
    for match in _WIDE.finditer(scanned):
        found.setdefault(match.group().decode("utf-16-le"), None)
    groups: Dict[str, Dict[str, None]] = {"urls": {}, "hosts": {}, "addresses": {}, "registry": {}, "paths": {}}
    common = 0
    for value in found:
        for match in _REGISTRY.finditer(value):
            groups["registry"].setdefault(match.group().strip(), None)
        for match in _WINDOWS_PATH.finditer(value):
            groups["paths"].setdefault(match.group().strip(), None)
    text = "\n".join(value for value in found if "." in value or ":" in value)
    for kind, value, _ in cti_extract.extract_indicators(text):
        host = re.sub(r"^\w+://", "", value).split("/")[0].split(":")[0].lower().rstrip("0123456789")  # the byte after a string can look like a digit
        if kind in ("url", "domain") and any(host == name or host.endswith("." + name) for name in _COMMON_HOSTS):
            common += 1
        elif kind == "url":
            groups["urls"].setdefault(value, None)
        elif kind == "domain":
            groups["hosts"].setdefault(value, None)
        elif kind == "ipv4" and not _NOT_AN_ADDRESS.search(value):
            groups["addresses"].setdefault(value, None)
    out: Dict[str, Any] = {name: {"total": len(values), "values": list(values)[:MAX_LISTED]} for name, values in groups.items()}
    return {**out, "count": len(found), "common_hidden": common, "partial": len(data) > MAX_STRING_BYTES}


def analyse(data: bytes) -> Dict[str, Any]:
    kind = _file_type(data)
    out: Dict[str, Any] = {
        "size": len(data), "entropy": entropy(data), "format": "Other",
        "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest(),
        "sections": [], "imports": {}, "exports": [], "notes": [], "error": "",
    }
    try:
        if kind == "PE":
            out.update(_pe(data))
        elif kind in ("ELF", "MACHO"):
            out.update(_lief(data, kind))
    except Exception as exc:  # damaged and hostile headers are normal here
        out.update({"format": {"PE": "PE", "ELF": "ELF", "MACHO": "Mach-O"}[kind], "error": f"The structure could not be read: {str(exc)[:200]}"})
    groups: Dict[str, List[str]] = {}
    for names in out["imports"].values():
        for name in names:
            group = _API_LOOKUP.get(name.lower()) if out["format"] == "PE" else None
            if group and name not in groups.setdefault(group, []):
                groups[group].append(name)
    out["notes"].sort(key=lambda note: note["level"] != "medium")
    out["api_groups"] = [{"name": name, "functions": sorted(groups[name])} for name in API_GROUPS if name in groups]
    out["import_count"] = sum(map(len, out["imports"].values()))
    out["imports"] = [{"library": library, "count": len(names), "functions": names[:MAX_LISTED]} for library, names in list(out["imports"].items())[:MAX_LISTED]]
    out["export_count"], out["exports"] = len(out["exports"]), out["exports"][:MAX_LISTED]
    out["strings"] = _strings(data)
    return out


_CACHE: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_LOCK = threading.Lock()  # one file at a time, because a large file needs much memory


def analyse_file(path: Path, sha256: Optional[str] = None) -> Dict[str, Any]:
    """Facts about a file. `sha256` is the recorded hash: a file that has changed since is refused."""
    path = Path(path)
    if path.stat().st_size > MAX_BYTES:
        raise FileTooLarge(f"The file is larger than the {MAX_BYTES // 1024 ** 2} MB limit for static triage.")
    with _LOCK:
        with path.open("rb") as source:  # the file can grow after the check above
            data = source.read(MAX_BYTES + 1)
        if len(data) > MAX_BYTES:
            raise FileTooLarge(f"The file is larger than the {MAX_BYTES // 1024 ** 2} MB limit for static triage.")
        digest = hashlib.sha256(data).hexdigest()
        if sha256 and digest != sha256.lower():
            raise ValueError("The stored file no longer matches its recorded SHA-256.")
        if digest in _CACHE:
            _CACHE.move_to_end(digest)
            return _CACHE[digest]
        result = analyse(data)
        _CACHE[digest] = result
        while len(_CACHE) > 32:
            _CACHE.popitem(last=False)
        return result


def analyse_file_bounded(path: Path, sha256: Optional[str] = None, timeout_s: int = 30) -> Dict[str, Any]:
    """Run analyse_file in a separate Python process so a timeout terminates the parser."""
    import json
    import subprocess
    import sys

    limit = max(1, int(timeout_s))
    try:
        done = subprocess.run(
            [sys.executable, str(Path(__file__)), str(path), sha256 or ""],
            timeout=limit, capture_output=True, encoding="utf-8", stdin=subprocess.DEVNULL,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired as exc:
        raise TimeoutError(f"Static triage timed out after {limit} seconds.") from exc
    if done.returncode:
        raise ValueError("Static triage could not analyze the stored file.")
    try:
        parsed = json.loads(done.stdout)
    except json.JSONDecodeError as exc:
        raise ValueError("Static triage could not read the stored file.") from exc
    if "error" in parsed:
        raise ValueError(parsed["error"])
    return parsed["result"]


if __name__ == "__main__":
    import json
    import sys

    try:
        response = {"result": analyse_file(Path(sys.argv[1]), sys.argv[2] or None)}
    except OSError:
        response = {"error": "The stored file cannot be read."}
    except ValueError as exc:
        response = {"error": str(exc)}
    print(json.dumps(response, ensure_ascii=True))
