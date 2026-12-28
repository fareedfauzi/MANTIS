"""GitHub-backed, provenance-preserving threat hunting & detection library."""

import csv
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import threading
import time
import tomllib
import zipfile
from contextlib import closing
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import quote

import requests
import yaml
import startup_progress as progress

DB_PATH = os.environ.get("MANTIS_THREAT_HUNTING_DB") or os.path.join(
    os.path.dirname(__file__), "data", "threat_hunting.db")

SEEDS = (
    "a2awais/Threat-Hunting",
    "elastic/detection-rules",
    "cyb3rmik3/KQL-threat-hunting-queries",
    "HaHashem/soc-hunting-queries",
    "df00tech/mitre-attack-detections",
    "ThreatDefence/agentic-attack-detections",
    "unixfreaxjp/malwaremustdie",
    "SecureDataSolutions/artex-hunting-pack",
    "mrvcode/artex-kql-hunting-playbook",
)

# Repository-specific pinned Git revisions and subdirectories
SEED_CONFIGS = {
    "unixfreaxjp/malwaremustdie": {
        "pinned_ref": "a5a1752963211b20f0100a67754c1cf87890161b",
        "subpath": "etc/artex-stix-osquery-sigma-kql-snort-suricata-yara",
    },
}

REPO_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
COMMIT_RE = re.compile(r"^[a-f0-9]{7,40}$", re.I)
ATTACK_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b", re.I)
FENCE_RE = re.compile(r"^```\s*([\w-]*)[^\n]*\n(.*?)^```", re.M | re.S)
LANGS = {
    "spl": "SPL", "splunk": "SPL", "kql": "KQL", "eql": "EQL", "cql": "CQL",
    "aql": "AQL", "ppl": "PPL", "xql": "XQL", "yaral": "YARA-L", "yara-l": "YARA-L",
    "lucene": "Lucene", "sql": "SQL", "esql": "ES|QL", "es|ql": "ES|QL",
    "kuery": "KQL", "logscale": "CQL", "humio": "CQL",
    "sigma": "Sigma", "yara": "YARA", "suricata": "Suricata", "snort": "Snort",
    "osquery": "osquery", "stix": "STIX", "zeek": "Zeek",
}
EXTS = {
    ".spl": "SPL", ".kql": "KQL", ".eql": "EQL", ".cql": "CQL", ".aql": "AQL",
    ".ppl": "PPL", ".xql": "XQL", ".yaral": "YARA-L", ".esql": "ES|QL",
}
RULE_EXTS = {".rules", ".conf"}
STRUCTURED = {".yaml", ".yml", ".json", ".toml"}
DOCS = {".md", ".markdown"}
REF_EXTS = {".csv"}
IGNORED = ("license", "contributing", "changelog", "code_of_conduct", "requirements", "package", "manifest")
SKIP_DIRS = ("test", "tests", "fixtures", "vendor", "node_modules", "generated", "deploy", "lab", "tools", ".github")

# Known framework acronyms / proper casing
FRAMEWORK_LABELS = {
    "artex": "ARTEX",
    "cyberstrikeai": "CyberStrikeAI",
    "hexstrike-ai": "HexStrike-AI",
    "hexstrike": "HexStrike-AI",
    "cairn": "Cairn",
    "shannon": "Shannon",
    "strix": "Strix",
    "pentestgpt": "PentestGPT",
    "pentestagent": "PentestAgent",
    "neurosploit": "NeuroSploit",
    "nebula": "Nebula",
    "cai": "CAI",
    "mcp": "MCP",
    "openclaw": "OpenClaw",
    "claude-code": "Claude Code",
    "codex": "Codex",
}

lock = threading.Lock()
running = set()
sync_gate = threading.Semaphore(2)
_scheduler_started = False
MAX_ARCHIVE_BYTES = 250 * 1024 * 1024
MAX_ARCHIVE_FILES = 150000
MAX_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
MAX_QUERY_FILE_BYTES = 150000
MAX_REFERENCE_FILE_BYTES = 2 * 1024 * 1024
ARCHIVE_WALL_TIMEOUT_S = int(os.environ.get("MANTIS_HUNTING_ARCHIVE_TIMEOUT_S", "180"))


def progress_key(name):
    return "hunt-" + name.lower().replace("/", "-") + "-" + hashlib.sha256(name.lower().encode()).hexdigest()[:8]


class LibraryError(Exception):
    pass


class LibraryTimeoutError(LibraryError):
    pass


def _db():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS hl_repos (
            name TEXT PRIMARY KEY, branch TEXT DEFAULT '', license TEXT DEFAULT '',
            state TEXT DEFAULT 'idle', last_sync TEXT DEFAULT '', error TEXT DEFAULT '',
            count INTEGER DEFAULT 0, enabled INTEGER DEFAULT 1
        );
        CREATE TABLE IF NOT EXISTS hl_queries (
            hash TEXT PRIMARY KEY, query TEXT NOT NULL, language TEXT NOT NULL,
            platform TEXT NOT NULL, platform_basis TEXT NOT NULL, category TEXT NOT NULL,
            category_basis TEXT NOT NULL, telemetry TEXT NOT NULL, telemetry_basis TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS hl_sources (
            repo TEXT NOT NULL, path TEXT NOT NULL, ordinal INTEGER NOT NULL,
            blob_sha TEXT NOT NULL, query_hash TEXT NOT NULL, title TEXT NOT NULL,
            description TEXT NOT NULL, author TEXT NOT NULL, updated TEXT NOT NULL,
            mitre TEXT NOT NULL, url TEXT NOT NULL, tags TEXT NOT NULL DEFAULT '',
            PRIMARY KEY(repo,path,ordinal),
            FOREIGN KEY(repo) REFERENCES hl_repos(name) ON DELETE CASCADE,
            FOREIGN KEY(query_hash) REFERENCES hl_queries(hash)
        );
        CREATE INDEX IF NOT EXISTS hl_sources_hash ON hl_sources(query_hash);
        CREATE TABLE IF NOT EXISTS hl_sync_history (
            id INTEGER PRIMARY KEY, repo TEXT NOT NULL, started TEXT NOT NULL,
            finished TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS hl_migrations (name TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS hl_removed_repos (name TEXT PRIMARY KEY);
    """)
    repo_cols = {r[1] for r in conn.execute("PRAGMA table_info(hl_repos)")}
    for key in ("head_sha", "etag", "last_modified", "pinned_ref", "subpath"):
        if key not in repo_cols:
            conn.execute(f"ALTER TABLE hl_repos ADD COLUMN {key} TEXT NOT NULL DEFAULT ''")
    query_cols = {r[1] for r in conn.execute("PRAGMA table_info(hl_queries)")}
    if "framework" not in query_cols:
        conn.execute("ALTER TABLE hl_queries ADD COLUMN framework TEXT NOT NULL DEFAULT ''")
    if "entry_type" not in query_cols:
        conn.execute("ALTER TABLE hl_queries ADD COLUMN entry_type TEXT NOT NULL DEFAULT 'Hunting query'")
    src_cols = {r[1] for r in conn.execute("PRAGMA table_info(hl_sources)")}
    if "tags" not in src_cols:
        conn.execute("ALTER TABLE hl_sources ADD COLUMN tags TEXT NOT NULL DEFAULT ''")
    if "references_json" not in src_cols:
        conn.execute("ALTER TABLE hl_sources ADD COLUMN references_json TEXT NOT NULL DEFAULT '[]'")
    if not conn.execute("SELECT 1 FROM hl_migrations WHERE name='route_sigma_yara_out_of_hunting_v1'").fetchone():
        # Remove any misclassified Sigma/YARA/individual NIDS/Zeek/WAF rows from Threat Hunting Library
        # (Sigma rules belong in the dedicated SIGMA module; YARA rules belong in the dedicated YARA module).
        conn.execute(
            "DELETE FROM hl_sources WHERE query_hash IN ("
            "SELECT hash FROM hl_queries WHERE language IN ('Sigma', 'YARA', 'Zeek', 'YAML') "
            "OR (language IN ('Snort', 'Suricata') AND entry_type <> 'Reference resource'))"
        )
        conn.execute("DELETE FROM hl_queries WHERE hash NOT IN (SELECT query_hash FROM hl_sources)")
        for rname in (
            "ThreatDefence/agentic-attack-detections",
            "unixfreaxjp/malwaremustdie",
            "SecureDataSolutions/artex-hunting-pack",
            "mrvcode/artex-kql-hunting-playbook",
        ):
            cnt = conn.execute("SELECT COUNT(*) FROM hl_sources WHERE repo=?", (rname,)).fetchone()[0]
            conn.execute("UPDATE hl_repos SET count=?, head_sha='' WHERE name=?", (cnt, rname))
        conn.execute("INSERT OR IGNORE INTO hl_migrations(name) VALUES ('route_sigma_yara_out_of_hunting_v1')")
    for repo_name in SEEDS:
        cfg = SEED_CONFIGS.get(repo_name, {})
        pinned = cfg.get("pinned_ref", "")
        subpath = cfg.get("subpath", "")
        conn.execute(
            """INSERT OR IGNORE INTO hl_repos(name, pinned_ref, subpath)
               SELECT ?, ?, ? WHERE NOT EXISTS (SELECT 1 FROM hl_removed_repos WHERE name=?)""",
            (repo_name, pinned, subpath, repo_name),
        )
        if pinned or subpath:
            conn.execute(
                "UPDATE hl_repos SET pinned_ref = CASE WHEN pinned_ref='' THEN ? ELSE pinned_ref END, "
                "subpath = CASE WHEN subpath='' THEN ? ELSE subpath END WHERE name=?",
                (pinned, subpath, repo_name),
            )
    conn.commit()
    return conn


def repos():
    with closing(_db()) as conn:
        rows = conn.execute("SELECT * FROM hl_repos ORDER BY name").fetchall()
    return [dict(r) for r in rows]


def _parse_repo_spec(value: str):
    """Accept owner/repo or https://github.com/owner/repo[/tree/<ref>/<subpath>]."""
    raw = str(value or "").strip()
    pinned_ref, subpath = "", ""
    m_tree = re.match(
        r"^https?://github\.com/([A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100})/tree/([^/]+)(?:/(.*))?$",
        raw,
        re.I,
    )
    if m_tree:
        name = m_tree.group(1)
        pinned_ref = (m_tree.group(2) or "").strip()
        subpath = (m_tree.group(3) or "").strip().strip("/")
    else:
        name = re.sub(r"^https?://github\.com/", "", raw, flags=re.I).strip("/")
        name = name.removesuffix(".git")
    if not REPO_RE.fullmatch(name) or ".." in name or ".." in subpath:
        raise LibraryError("Enter a public GitHub repository as owner/name or GitHub URL")
    return name, pinned_ref, subpath


def add_repo(value):
    name, pinned_ref, subpath = _parse_repo_spec(value)
    cfg = SEED_CONFIGS.get(name, {})
    pinned_ref = pinned_ref or cfg.get("pinned_ref", "")
    subpath = subpath or cfg.get("subpath", "")
    with closing(_db()) as conn:
        conn.execute("DELETE FROM hl_removed_repos WHERE name=?", (name,))
        conn.execute(
            "INSERT INTO hl_repos(name, pinned_ref, subpath) VALUES (?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET pinned_ref=excluded.pinned_ref, subpath=excluded.subpath",
            (name, pinned_ref, subpath),
        )
        conn.commit()
    progress.register(progress_key(name), name + " hunting queries", unit="bytes")
    return name


def remove_repo(name):
    if not REPO_RE.fullmatch(name):
        raise LibraryError("Invalid repository")
    with closing(_db()) as conn:
        conn.execute("INSERT OR IGNORE INTO hl_removed_repos(name) VALUES (?)", (name,))
        conn.execute("DELETE FROM hl_repos WHERE name=?", (name,))
        conn.execute("DELETE FROM hl_queries WHERE hash NOT IN (SELECT query_hash FROM hl_sources)")
        conn.commit()
    progress.unregister(progress_key(name))


def _remote_head(name):
    """Ask Git's smart HTTP service for HEAD, without GitHub's REST API."""
    try:
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        result = subprocess.run(
            ["git", "ls-remote", "--symref", f"https://github.com/{name}.git", "HEAD"],
            capture_output=True, text=True, timeout=25, env=env, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return "", ""
    if result.returncode:
        return "", ""
    branch = re.search(r"^ref:\s+refs/heads/([^\s]+)\s+HEAD$", result.stdout, re.M)
    sha = re.search(r"^([a-f0-9]{40})\s+HEAD$", result.stdout, re.M)
    return (branch.group(1) if branch else "", sha.group(1) if sha else "")


def _archive(name, ref, etag="", last_modified="", is_commit=False):
    """Download a public ZIP via the shared GitHub archive cache (reused across SIGMA, YARA, Hunting)."""
    import github_repo_cache

    key = progress_key(name)
    try:
        return github_repo_cache.fetch_github_archive(
            name,
            ref,
            is_commit=is_commit,
            etag=etag,
            last_modified=last_modified,
            timeout_seconds=ARCHIVE_WALL_TIMEOUT_S,
            progress_cb=lambda done, total: progress.set_bytes(key, done, total),
        )
    except FileNotFoundError as exc:
        raise LibraryError("Repository branch not found") from exc
    except TimeoutError as exc:
        raise LibraryTimeoutError(str(exc)) from exc
    except Exception as exc:
        raise LibraryError(str(exc)) from exc


def _archive_files(payload, subpath=""):
    """Read candidate files directly from ZIP; never extract untrusted paths."""
    sub_prefix = (subpath or "").strip().strip("/")
    try:
        archive = zipfile.ZipFile(io.BytesIO(payload))
    except (zipfile.BadZipFile, OSError) as exc:
        raise LibraryError("Invalid repository archive") from exc
    with archive:
        entries = archive.infolist()
        if len(entries) > MAX_ARCHIVE_FILES or sum(e.file_size for e in entries) > MAX_UNCOMPRESSED_BYTES:
            raise LibraryError("Repository archive exceeds safe file limits")
        files, license_text, sub_license_text = [], "", ""
        for entry in entries:
            parts = entry.filename.replace("\\", "/").split("/")
            if entry.is_dir() or len(parts) < 2 or any(p in ("", ".", "..") for p in parts):
                continue
            path = "/".join(parts[1:])
            if entry.compress_size > MAX_ARCHIVE_BYTES:
                continue
            if re.fullmatch(r"(?:LICENSE|COPYING)(?:\.[A-Za-z0-9]+)?", path, re.I) and not license_text:
                if entry.file_size <= MAX_QUERY_FILE_BYTES:
                    license_text = archive.read(entry).decode("utf-8", "replace")
            if sub_prefix:
                if not path.startswith(sub_prefix + "/"):
                    continue
                rel_path = path[len(sub_prefix) + 1:]
                if re.fullmatch(r"(?:LICENSE|COPYING)(?:\.[A-Za-z0-9]+)?", rel_path, re.I) and not sub_license_text:
                    if entry.file_size <= MAX_QUERY_FILE_BYTES:
                        sub_license_text = archive.read(entry).decode("utf-8", "replace")
            else:
                rel_path = path
            if not _candidate(rel_path):
                continue
            ext = os.path.splitext(rel_path.lower())[1]
            max_sz = MAX_REFERENCE_FILE_BYTES if (ext == ".json" or ext == ".csv") else MAX_QUERY_FILE_BYTES
            if entry.file_size > max_sz:
                continue
            data = archive.read(entry)
            files.append((path, hashlib.sha256(data).hexdigest(), data))
        return files, (sub_license_text or license_text)


def _license(text):
    if re.search(r"Detection Rule License\s*\(DRL\)\s*1\.1|DRL\s*1\.1", text, re.I):
        return "DRL-1.1"
    if re.search(r"Apache License\s*,?\s*Version 2\.0", text, re.I):
        return "Apache-2.0"
    if re.search(r"MIT License|Permission is hereby granted, free of charge", text, re.I):
        return "MIT"
    if re.search(r"BSD [23]-Clause", text, re.I):
        return "BSD"
    if re.search(r"GNU GENERAL PUBLIC LICENSE\s+Version 3", text, re.I):
        return "GPL-3.0"
    if re.search(r"Elastic License", text, re.I):
        return "Elastic-2.0"
    return "Unknown"


def _archive_updated(headers):
    value = headers.get("Last-Modified") or ""
    if not value:
        return ""
    try:
        return parsedate_to_datetime(value).astimezone(timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError):
        return ""


def _candidate(path):
    lower = path.lower()
    ext = os.path.splitext(lower)[1]
    name = os.path.basename(lower)
    parts = lower.split("/")
    if any(name.startswith(n) for n in IGNORED):
        return False
    if any(p in parts[:-1] for p in SKIP_DIRS):
        return False
    if name in ("__load__.zeek", "__preload__.zeek", "local.zeek"):
        return False
    if ext in REF_EXTS:
        return "ioc" in name
    return ext in DOCS | STRUCTURED | set(EXTS) | RULE_EXTS


def _title_case(value: str) -> str:
    return re.sub(r"[-_]+", " ", str(value or "")).strip()


def _detect_framework(repo: str, path: str, meta: dict, query: str = "") -> str:
    explicit = (meta.get("framework") or "").strip()
    if explicit:
        return FRAMEWORK_LABELS.get(explicit.lower(), explicit)
    rel = path
    sub = SEED_CONFIGS.get(repo, {}).get("subpath", "")
    if sub and rel.startswith(sub + "/"):
        rel = rel[len(sub) + 1:]
    parts = [p for p in rel.split("/") if p]
    if len(parts) >= 2 and parts[0].lower() == "frameworks":
        slug = parts[1].lower()
        return FRAMEWORK_LABELS.get(slug, _title_case(parts[1]).title())
    if repo.lower() in (
        "unixfreaxjp/malwaremustdie",
        "securedatasolutions/artex-hunting-pack",
        "mrvcode/artex-kql-hunting-playbook",
    ):
        return "ARTEX"
    if repo.lower() == "threatdefence/agentic-attack-detections":
        if parts and parts[0].lower() == "behaviors":
            return "Agentic Behavior"
        if parts and parts[0].lower() in ("general", "decoys", "waf", "exposure"):
            return "Agentic General"
    haystack = " ".join([path, meta.get("title", ""), meta.get("tags", "")]).lower()
    for slug, label in FRAMEWORK_LABELS.items():
        if len(slug) >= 4 and re.search(rf"\b{re.escape(slug)}\b", haystack):
            return label
    return ""


def _language(query, hint="", path=""):
    q = query.strip()
    hint_clean = (hint or "").lower().strip().replace("_", "-")
    if hint_clean in ("sigma", "yara", "suricata", "snort", "osquery", "stix", "zeek", "att&ck", "ioc feed", "yaml"):
        return LANGS.get(hint_clean, hint.strip())
    # Repositories sometimes label Splunk fences as KQL. Strong SPL syntax
    # takes precedence over that fence label or the surrounding file extension.
    if re.search(r"\b(?:index\s*=|sourcetype\s*=|dc\s*\(|relative_time\s*\()|\|\s*(?:stats|eval|tstats|rex|sort|convert|chart|timechart)\b", q, re.I):
        return "SPL"
    if hint_clean in LANGS:
        return LANGS[hint_clean]
    ext = os.path.splitext(path.lower())[1]
    if ext in EXTS:
        return EXTS[ext]
    if re.search(r"\b(?:DeviceProcessEvents|SecurityEvent|SigninLogs|AADServicePrincipalSignInLogs|Event\s*\|\s*where)\b|\|\s*(?:where|project|summarize|extend)\b", q, re.I):
        return "KQL"
    if re.search(r"^\s*(?:process|network|file|registry)\s+where\b", q, re.I):
        return "EQL"
    if re.search(r"\bSELECT\s+.+\s+FROM\s+.+\s+WHERE\b", q, re.I | re.S):
        return "AQL" if "events" in q.lower() else "SQL"
    if re.search(r"\b(?:event_simpleName|#event_simpleName)\s*=|\|\s*(?:groupBy|select)\(", q, re.I):
        return "CQL"
    if re.search(r"^\s*(?:filter|dataset)\s+\w+\s*(?:=|\|)", q, re.I):
        return "XQL"
    return ""


def _classify(query, language, path, metadata, repo=""):
    # Metadata fields are preserved as verified; path/heuristics are marked inferred.
    platform = metadata.get("platform") or ""
    platform_basis = "verified" if platform else "inferred"
    if not platform:
        platform = {
            "SPL": "Splunk", "EQL": "Elastic", "ES|QL": "Elastic", "PPL": "OpenSearch",
            "AQL": "QRadar", "XQL": "Cortex XDR", "YARA-L": "Google SecOps",
            "CQL": "CrowdStrike LogScale", "Sigma": "Sigma compatible", "YARA": "YARA",
            "Suricata": "Suricata", "Snort": "Snort 3", "osquery": "osquery",
            "STIX": "STIX 2.1", "Zeek": "Zeek", "ATT&CK": "MITRE ATT&CK Navigator",
            "IOC Feed": "Threat Intelligence",
        }.get(language, "")
        if language == "KQL":
            low_p = path.lower()
            if "elastic" in low_p:
                platform = "Elastic Security"
            elif "defender" in low_p or re.search(r"\bDevice[A-Za-z]+Events\b", query):
                platform = "Microsoft Defender XDR"
            elif "sentinel" in low_p or re.search(r"\b(?:SecurityEvent|SigninLogs|AzureActivity|AADServicePrincipalSignInLogs|AuditLogs)\b", query):
                platform = "Microsoft Sentinel"
            else:
                platform = "KQL (platform unspecified)"
    category = metadata.get("category") or ""
    category_basis = "verified" if category else "inferred"
    if not category:
        combined = (path + " " + metadata.get("title", "")).lower()
        category = next((label for term, label in (
            ("credential", "Credential access"), ("lateral", "Lateral movement"),
            ("persistence", "Persistence"), ("execution", "Execution"),
            ("exfil", "Exfiltration"), ("malware", "Malware"), ("ransom", "Ransomware"),
            ("recon", "Discovery"), ("spray", "Credential access"), ("webshell", "Persistence"),
            ("network", "Command and Control"), ("cloud", "Cloud"), ("identity", "Identity"),
        ) if term in combined), "Unclassified")
    telemetry = metadata.get("telemetry") or ""
    telemetry_basis = "verified" if telemetry else "inferred"
    if not telemetry:
        tables = re.findall(
            r"\b(?:Device[A-Za-z]+Events|SecurityEvent|SigninLogs|AADServicePrincipalSignInLogs|AuditLogs|AzureActivity|Sysmon|ProcessRollup2)\b",
            query,
        )
        telemetry = ", ".join(dict.fromkeys(tables))
    framework = _detect_framework(repo, path, metadata, query)
    entry_type = (metadata.get("entry_type") or "").strip()
    if not entry_type:
        if language in ("STIX", "ATT&CK", "IOC Feed"):
            entry_type = "Reference resource"
        elif "correlation" in path.lower() or "correlation" in (metadata.get("title", "").lower()):
            entry_type = "Correlation rule"
        elif language in ("Sigma", "YARA", "Suricata", "Snort", "Zeek"):
            entry_type = "Detection rule"
        else:
            entry_type = "Hunting query"
    return platform, platform_basis, category, category_basis, telemetry, telemetry_basis, framework, entry_type


def _record(query, hint, path, metadata):
    if not isinstance(query, str):
        return None
    query = query.strip()
    if len(query) < 15 or len(query) > 100000 or "\x00" in query:
        return None
    language = _language(query, hint, path)
    if not language:
        return None
    return {"query": query, "language": language, "metadata": metadata}


def _structured_items(obj, inherited=None):
    if not isinstance(obj, (dict, list)):
        return
    if isinstance(obj, list):
        for item in obj:
            yield from _structured_items(item, inherited)
        return
    meta = dict(inherited or {})
    for key in ("title", "name", "description", "author", "platform", "category", "telemetry", "language", "type", "mitre", "tags", "relevantTechniques", "tactics"):
        value = obj.get(key)
        if isinstance(value, str):
            meta["title" if key == "name" else key] = value
        elif key in ("tags", "mitre", "author", "relevantTechniques", "tactics") and isinstance(value, list):
            dest = "mitre" if key == "relevantTechniques" else ("tags" if key == "tactics" else key)
            prev = meta.get(dest, "")
            joined = " ".join(map(str, value))
            meta[dest] = (prev + " " + joined).strip() if prev else joined
    if isinstance(obj.get("references"), list):
        meta["references"] = [str(u) for u in obj["references"] if isinstance(u, str)][:20]
    if isinstance(obj.get("requiredDataConnectors"), list):
        dts = []
        for conn_item in obj["requiredDataConnectors"]:
            if isinstance(conn_item, dict):
                dts.extend(str(t) for t in (conn_item.get("dataTypes") or []))
        if dts:
            meta["telemetry"] = ", ".join(dict.fromkeys(dts))
            meta.setdefault("platform", "Microsoft Sentinel")
            meta.setdefault("entry_type", "Detection rule")
    if meta.get("language") == "kuery":
        meta["language"] = "kql"
    if not meta.get("language") and meta.get("type") in ("eql", "esql", "query"):
        meta["language"] = "kql" if meta["type"] == "query" else meta["type"]
    # Rule-like record with an actual executable search expression.
    for key in ("query", "search_query", "hunting_query", "search", "query_text"):
        if isinstance(obj.get(key), str):
            yield obj[key], meta
            break
    for key, value in obj.items():
        if isinstance(value, (dict, list)):
            yield from _structured_items(value, meta)


def _extract_sigma_yaml(path: str, content: str):
    """Extract Sigma detection & correlation rules preserving original YAML."""
    raw_docs = re.split(r"(?m)^---\s*$", content)
    items = []
    for raw_doc in raw_docs:
        chunk = raw_doc.strip()
        if not chunk:
            continue
        try:
            data = yaml.safe_load(chunk)
        except yaml.YAMLError:
            continue
        if not isinstance(data, dict) or not data.get("title"):
            continue
        if not (data.get("detection") or data.get("correlation")):
            continue
        is_corr = bool(data.get("correlation"))
        logsource = data.get("logsource") if isinstance(data.get("logsource"), dict) else {}
        telemetry = " · ".join(str(v) for v in logsource.values() if isinstance(v, str) and v.strip())
        tags_list = data.get("tags") if isinstance(data.get("tags"), list) else []
        refs = data.get("references") if isinstance(data.get("references"), list) else []
        meta = {
            "title": str(data.get("title") or ""),
            "description": str(data.get("description") or "").strip(),
            "author": str(data.get("author") or ""),
            "platform": "Sigma compatible",
            "category": "Correlation" if is_corr else (str(logsource.get("category") or logsource.get("product") or "").title() or "Detection"),
            "telemetry": telemetry,
            "tags": " ".join(str(t) for t in tags_list),
            "references": [str(r) for r in refs if isinstance(r, str)][:20],
            "entry_type": "Correlation rule" if is_corr else "Detection rule",
        }
        items.append({"query": chunk, "language": "Sigma", "metadata": meta})
    return items


def _extract_yara(path: str, content: str):
    imports = [m.group(0).strip() for m in re.finditer(r'(?m)^import\s+"[^"]+"\s*$', content)]
    items = []
    for m in re.finditer(r'(?ms)^(?:(?:private|global)\s+)?rule\s+([A-Za-z_]\w*).*?^\}[ \t]*$', content):
        rule_name = m.group(1)
        rule_body = m.group(0).strip()
        full_rule = ("\n".join(imports) + "\n\n" + rule_body).strip() if imports else rule_body
        desc_m = re.search(r'\bdescription\s*=\s*"([^"\n]+)"', rule_body)
        auth_m = re.search(r'\bauthor\s*=\s*"([^"\n]+)"', rule_body)
        ref_ms = re.findall(r'\breference\w*\s*=\s*"([^"\n]+)"', rule_body)
        meta = {
            "title": _title_case(rule_name),
            "description": desc_m.group(1).strip() if desc_m else "",
            "author": auth_m.group(1).strip() if auth_m else "",
            "platform": "YARA",
            "category": "File signature",
            "references": [r for r in ref_ms if r.startswith("http")][:10],
            "tags": "yara " + " ".join(ATTACK_RE.findall(rule_body)),
            "entry_type": "Detection rule",
        }
        items.append({"query": full_rule, "language": "YARA", "metadata": meta})
    return items


def _extract_nids_reference(path: str, content: str):
    """Index Snort/Suricata rulesets as concise upstream Reference resources (no dedicated NIDS engine)."""
    is_snort = "snort" in path.lower()
    lang = "Snort" if is_snort else "Suricata"
    plat = "Snort 3" if is_snort else "Suricata"
    joined = re.sub(r"\\\r?\n\s*", " ", content)
    rule_lines = [
        line.strip()
        for line in joined.splitlines()
        if line.strip() and not line.strip().startswith("#")
        and re.match(r"^(?:alert|drop|reject|pass|sdrop|log)\s+", line.strip(), re.I)
    ]
    if not rule_lines:
        return []
    mitre_ids = list(dict.fromkeys(m.upper() for m in ATTACK_RE.findall(content)))
    refs = []
    for rm in re.finditer(r"\breference\s*:\s*url\s*,\s*([^;]+);", content, re.I):
        u = rm.group(1).strip().strip('"')
        refs.append(u if u.startswith("http") else "https://" + u)
    preview = [f"# {plat} Ruleset Reference: {os.path.basename(path)} ({len(rule_lines)} rules)", ""]
    preview.extend(rule_lines[:8])
    if len(rule_lines) > 8:
        preview.append(f"\n# ... and {len(rule_lines) - 8} additional {plat} rules in upstream file")
    meta = {
        "title": f"{_title_case(os.path.splitext(os.path.basename(path))[0])} ({plat} Reference)",
        "description": f"Upstream {plat} network ruleset ({len(rule_lines)} rules). Retained as a reference resource (MANTIS has no native {plat} engine).",
        "platform": plat,
        "category": "Network signature",
        "mitre": " ".join(mitre_ids),
        "references": list(dict.fromkeys(refs))[:15],
        "tags": f"{lang.lower()} reference",
        "entry_type": "Reference resource",
    }
    return [{"query": "\n".join(preview), "language": lang, "metadata": meta}]


def _extract_osquery_pack(path: str, content: str):
    try:
        pack = json.loads(content)
    except ValueError:
        return []
    queries = pack.get("queries") if isinstance(pack, dict) else None
    if not isinstance(queries, dict):
        return []
    items = []
    for qname, qobj in queries.items():
        if not isinstance(qobj, dict) or not isinstance(qobj.get("query"), str):
            continue
        sql = qobj["query"].strip()
        if len(sql) < 15:
            continue
        meta = {
            "title": _title_case(qname),
            "description": str(qobj.get("description") or "").strip(),
            "platform": "osquery",
            "category": "Endpoint query",
            "telemetry": str(qobj.get("platform") or "osquery"),
            "tags": "osquery " + " ".join(ATTACK_RE.findall(str(qobj.get("description") or ""))),
            "entry_type": "Hunting query",
        }
        items.append({"query": sql, "language": "osquery", "metadata": meta})
    return items


def _extract_splunk_savedsearches(path: str, content: str):
    items = []
    for m in re.finditer(r"(?m)^\[([^\]\n]+)\]\r?\n([\s\S]*?)(?=^\[|\Z)", content):
        title = m.group(1).strip()
        body = m.group(2)
        q_m = re.search(r"(?m)^search[ \t]*=[ \t]*((?:[^\n]*\\\r?\n)*[^\n]*)", body)
        if not q_m:
            continue
        query = re.sub(r"\\\r?\n\s*", "\n", q_m.group(1)).strip()
        if len(query) < 15:
            continue
        desc_m = re.search(r"(?m)^description[ \t]*=[ \t]*(.+)", body)
        meta = {
            "title": title,
            "description": desc_m.group(1).strip() if desc_m else "",
            "platform": "Splunk",
            "category": "Saved search",
            "entry_type": "Detection rule",
        }
        items.append({"query": query, "language": "SPL", "metadata": meta})
    return items


def _extract_stix_bundle(path: str, data: dict):
    objects = data.get("objects") if isinstance(data.get("objects"), list) else []
    if not objects:
        return []
    counts = {}
    indicators, mitre_ids, refs, authors = [], [], [], []
    for obj in objects:
        if not isinstance(obj, dict):
            continue
        otype = str(obj.get("type") or "unknown")
        counts[otype] = counts.get(otype, 0) + 1
        if otype == "identity" and obj.get("name"):
            authors.append(str(obj["name"]))
        if otype == "indicator" and obj.get("pattern"):
            indicators.append(f"# {obj.get('name') or obj.get('id')}\n{obj['pattern']}")
        for ext_ref in obj.get("external_references") or []:
            if not isinstance(ext_ref, dict):
                continue
            eid = str(ext_ref.get("external_id") or "")
            if ATTACK_RE.fullmatch(eid):
                mitre_ids.append(eid.upper())
            if isinstance(ext_ref.get("url"), str) and ext_ref["url"].startswith("http"):
                refs.append(ext_ref["url"])
    summary_lines = [
        f"# STIX 2.1 Bundle: {data.get('id', os.path.basename(path))}",
        "# Object summary: " + ", ".join(f"{k}={v}" for k, v in sorted(counts.items())),
        "",
    ]
    summary_lines.extend(indicators[:15])
    if len(indicators) > 15:
        summary_lines.append(f"\n# ... and {len(indicators) - 15} additional STIX indicators in upstream bundle")
    meta = {
        "title": _title_case(os.path.splitext(os.path.basename(path))[0]),
        "description": f"STIX 2.1 intelligence bundle ({len(objects)} objects, {counts.get('indicator', 0)} indicators). Indexed as an upstream reference resource.",
        "author": ", ".join(dict.fromkeys(authors))[:160],
        "platform": "STIX 2.1",
        "category": "Threat Intelligence",
        "mitre": " ".join(dict.fromkeys(mitre_ids)),
        "references": list(dict.fromkeys(refs))[:15],
        "tags": "stix reference",
        "entry_type": "Reference resource",
    }
    return [{"query": "\n".join(summary_lines).strip(), "language": "STIX", "metadata": meta}]


def _extract_attack_navigator(path: str, data: dict):
    techs = data.get("techniques") if isinstance(data.get("techniques"), list) else []
    ids = list(dict.fromkeys(str(t.get("techniqueID", "")).upper() for t in techs if isinstance(t, dict) and ATTACK_RE.fullmatch(str(t.get("techniqueID", "")))))
    if not ids:
        return []
    preview = json.dumps({"name": data.get("name", ""), "domain": data.get("domain", ""), "techniques": ids[:40]}, indent=2)
    meta = {
        "title": str(data.get("name") or _title_case(os.path.splitext(os.path.basename(path))[0])),
        "description": str(data.get("description") or f"MITRE ATT&CK Navigator layer covering {len(ids)} techniques."),
        "platform": "MITRE ATT&CK Navigator",
        "category": "ATT&CK Mapping",
        "mitre": " ".join(ids),
        "tags": "attack-navigator reference",
        "entry_type": "Reference resource",
    }
    return [{"query": preview, "language": "ATT&CK", "metadata": meta}]


def _extract_ioc_csv(path: str, content: str):
    rows = list(csv.reader(io.StringIO(content)))
    non_empty = [r for r in rows if any(c.strip() for c in r)]
    if len(non_empty) < 2:
        return []
    header = non_empty[0]
    sample_lines = [",".join(header)] + [",".join(r) for r in non_empty[1:16]]
    if len(non_empty) > 16:
        sample_lines.append(f"# ... and {len(non_empty) - 16} additional IOC rows in upstream CSV")
    meta = {
        "title": _title_case(os.path.splitext(os.path.basename(path))[0]),
        "description": f"Upstream IOC indicator feed ({len(non_empty) - 1} entries; columns: {', '.join(header[:6])}). Reference resource only.",
        "platform": "Threat Intelligence",
        "category": "IOC Feed",
        "tags": "ioc reference",
        "entry_type": "Reference resource",
    }
    return [{"query": "\n".join(sample_lines), "language": "IOC Feed", "metadata": meta}]


def _extract_zeek(path: str, content: str):
    if not re.search(r"\b(?:event|signature|hook)\s+[\w:.-]+", content):
        return []
    first_comment = re.search(r"(?m)^#\s*(.{8,140})$", content)
    meta = {
        "title": _title_case(os.path.splitext(os.path.basename(path))[0]),
        "description": first_comment.group(1).strip() if first_comment else "Zeek network detection script",
        "platform": "Zeek",
        "category": "Network detection",
        "tags": "zeek " + " ".join(ATTACK_RE.findall(content)),
        "entry_type": "Detection rule",
    }
    return [{"query": content.strip(), "language": "Zeek", "metadata": meta}]


def _extract_kql_sections(path: str, content: str):
    """Extract single or multi-query native KQL files with comment metadata."""
    # SecureDataSolutions style: // --- B1. Title ---
    sds_matches = list(re.finditer(r"(?m)^//\s*---\s*([BS]\d+)\.\s*(.+?)\s*(?:---)?\s*$", content))
    if sds_matches:
        items = []
        for idx, m in enumerate(sds_matches):
            start = m.start()
            end = sds_matches[idx + 1].start() if idx + 1 < len(sds_matches) else len(content)
            block = content[start:end].strip()
            title = re.sub(r"\s*-+\s*$", "", m.group(2)).strip()
            rec = _record(block, "kql", path, {"title": title, "entry_type": "Hunting query"})
            if rec:
                items.append(rec)
        return items

    # MalwareMustDie style: // ## Added ... SEPARATE QUERY ...
    mmd_matches = list(re.finditer(r"(?m)^//\s*##\s*Added[^\n]*SEPARATE QUERY[^\n]*$", content))
    if mmd_matches:
        offsets = [0] + [m.start() for m in mmd_matches] + [len(content)]
        items = []
        for idx in range(len(offsets) - 1):
            block = content[offsets[idx]:offsets[idx + 1]].strip()
            rule_m = re.search(r"(?m)^//\s*Rule\s*:\s*(.+)", block)
            tbl_m = re.search(r"(?m)^//\s*Tables?\s*:\s*(.+)", block)
            title = rule_m.group(1).strip() if rule_m else _title_case(os.path.splitext(os.path.basename(path))[0]) + (f" · Query {idx + 1}" if idx else "")
            meta = {"title": title, "entry_type": "Hunting query"}
            if tbl_m:
                meta["telemetry"] = tbl_m.group(1).strip()
            rec = _record(block, "kql", path, meta)
            if rec:
                items.append(rec)
        return items

    # Standard // Query: or single-query KQL file
    blocks = re.split(r"(?m)^\s*(?://|#|--)\s*(?:Query|Hunt)\s*:\s*([^\n]+)\n", content)
    items = []
    if len(blocks) == 1:
        rule_m = re.search(r"(?m)^//\s*(?:Rule|Q\d+|T\d+)\s*:\s*(.+)", content)
        first_c = re.search(r"(?m)^//\s*([A-Za-z0-9][^\n]{6,140})$", content)
        tbl_m = re.search(r"(?m)^//\s*Tables?\s*:\s*(.+)", content)
        meta = {
            "title": (rule_m.group(1).strip() if rule_m else (first_c.group(1).strip() if first_c else _title_case(os.path.splitext(os.path.basename(path))[0]))),
            "entry_type": "Hunting query",
        }
        if tbl_m:
            meta["telemetry"] = tbl_m.group(1).strip()
        rec = _record(content, "kql", path, meta)
        if rec:
            items.append(rec)
    else:
        if blocks[0].strip():
            rec = _record(blocks[0], "kql", path, {"entry_type": "Hunting query"})
            if rec:
                items.append(rec)
        for idx in range(1, len(blocks), 2):
            rec = _record(blocks[idx + 1], "kql", path, {"title": blocks[idx].strip(), "entry_type": "Hunting query"})
            if rec:
                items.append(rec)
    return items


def extract(path, content):
    """Return clearly identified hunting queries and upstream reference resources.

    Sigma rules are routed to the dedicated SIGMA module (sigma_updater.py) and
    YARA rules (.yar/.yara) are routed to the dedicated YARA module (yara_updater.py).
    YARA-L (.yaral) remains in Threat Hunting Library as a hunting query format.
    """
    ext = os.path.splitext(path.lower())[1]
    lower_path = path.lower()
    base = os.path.basename(lower_path)
    result = []

    # Never import YARA (.yar/.yara) into Threat Hunting Library (routed to YARA module)
    if ext in (".yar", ".yara"):
        return []

    if ext == ".kql":
        return _extract_kql_sections(path, content)
    if ext in EXTS:
        blocks = re.split(r"(?m)^\s*(?://|#|--)\s*(?:Query|Hunt)\s*:\s*([^\n]+)\n", content)
        if len(blocks) == 1:
            blocks = ["", "", content]
        elif blocks[0].strip():
            initial = _record(blocks[0], "", path, {})
            if initial:
                result.append(initial)
        for index in range(1, len(blocks), 2):
            item = _record(blocks[index + 1], "", path, {"title": blocks[index].strip()})
            if item:
                result.append(item)
        return result
    if ext == ".rules":
        return _extract_nids_reference(path, content)
    if ext == ".conf":
        if base == "savedsearches.conf":
            return _extract_splunk_savedsearches(path, content)
        if "osquery" in lower_path or '"queries"' in content[:1200]:
            return _extract_osquery_pack(path, content)
        return []
    if ext == ".csv":
        return _extract_ioc_csv(path, content)
    if ext in DOCS:
        for match in FENCE_RE.finditer(content):
            preceding = content[:match.start()].splitlines()[-12:]
            heading = next((line.lstrip("# ").strip() for line in reversed(preceding) if line.startswith("#")), "")
            item = _record(match.group(2), match.group(1), path, {"title": heading})
            if item:
                result.append(item)
        return result
    if ext in STRUCTURED:
        if ext in (".yaml", ".yml"):
            # Skip Sigma detection/correlation YAML — routed to the dedicated SIGMA module
            try:
                docs = list(yaml.safe_load_all(content))
            except yaml.YAMLError:
                return []
            if any(isinstance(d, dict) and d.get("title") and (d.get("detection") or d.get("correlation")) for d in docs):
                return []
            for doc in docs:
                for query, meta in _structured_items(doc):
                    item = _record(query, meta.get("language", ""), path, meta)
                    if item:
                        result.append(item)
            return result
        try:
            data = tomllib.loads(content) if ext == ".toml" else json.loads(content)
        except ValueError:
            return []
        if ext == ".json" and isinstance(data, dict):
            if data.get("type") == "bundle" and isinstance(data.get("objects"), list):
                return _extract_stix_bundle(path, data)
            if data.get("domain") == "enterprise-attack" and isinstance(data.get("techniques"), list):
                return _extract_attack_navigator(path, data)
        for query, meta in _structured_items(data):
            if ext == ".toml" and "elastic" in lower_path:
                meta.setdefault("platform", "Elastic")
                meta.setdefault("entry_type", "Correlation rule" if "threshold" in lower_path or "three_attack_tactics" in lower_path else "Detection rule")
            item = _record(query, meta.get("language", ""), path, meta)
            if item:
                result.append(item)
    return result


def _dedup_digest(query: str, language: str) -> str:
    """Normalize comment-only headers on query languages before hashing so identical queries merge cleanly."""
    if language in ("KQL", "ES|QL", "SPL", "Lucene"):
        stripped = "\n".join(line for line in query.splitlines() if not re.match(r"^\s*(?://|#)", line)).strip()
        norm = stripped or query.strip()
    else:
        norm = query.strip()
    return hashlib.sha256(f"{language}\0{norm}".encode()).hexdigest()


def _sync(name):
    with sync_gate:
        _sync_one(name)


def _sync_one(name):
    started = datetime.now(timezone.utc).isoformat()
    key = progress_key(name)
    with closing(_db()) as conn:
        row = conn.execute("SELECT * FROM hl_repos WHERE name=?", (name,)).fetchone()
        if not row:
            raise LibraryError("Repository not configured")
        old = dict(row)
        conn.execute("UPDATE hl_repos SET state='running',error='' WHERE name=?", (name,))
        conn.commit()
    progress.start(key, message=f"Checking {name}")
    progress.set_unit(key, "bytes")
    try:
        pinned_ref = (old.get("pinned_ref") or "").strip()
        subpath = (old.get("subpath") or "").strip().strip("/")
        is_pinned_commit = bool(pinned_ref and COMMIT_RE.fullmatch(pinned_ref))

        if pinned_ref:
            branch = pinned_ref
            head = pinned_ref if is_pinned_commit else ""
            if head and head == old["head_sha"] and old["last_sync"] and old["count"] > 0:
                stamp = datetime.now(timezone.utc).isoformat()
                with closing(_db()) as conn:
                    conn.execute("UPDATE hl_repos SET state='complete',last_sync=?,error='' WHERE name=?", (stamp, name))
                    conn.execute("INSERT INTO hl_sync_history(repo,started,finished,state,detail) VALUES (?,?,?,?,?)",
                                 (name, started, stamp, "complete", "Pinned revision up to date; archive not downloaded"))
                    conn.commit()
                progress.skip(key, "Pinned revision up to date")
                return
            payload, headers = _archive(
                name,
                pinned_ref,
                old["etag"] if pinned_ref == old["branch"] else "",
                old["last_modified"] if pinned_ref == old["branch"] else "",
                is_commit=is_pinned_commit,
            )
        else:
            branch, head = _remote_head(name)
            if head and head == old["head_sha"] and old["last_sync"]:
                stamp = datetime.now(timezone.utc).isoformat()
                with closing(_db()) as conn:
                    conn.execute("UPDATE hl_repos SET state='complete',last_sync=?,error='' WHERE name=?", (stamp, name))
                    conn.execute("INSERT INTO hl_sync_history(repo,started,finished,state,detail) VALUES (?,?,?,?,?)",
                                 (name, started, stamp, "complete", "Up to date; archive not downloaded"))
                    conn.commit()
                progress.skip(key, "Up to date; archive not downloaded")
                return
            candidates = list(dict.fromkeys([b for b in (branch, old["branch"], "main", "master") if b]))
            payload, headers = None, {}
            for candidate in candidates:
                try:
                    payload, headers = _archive(
                        name, candidate,
                        old["etag"] if candidate == old["branch"] else "",
                        old["last_modified"] if candidate == old["branch"] else "",
                    )
                    branch = candidate
                    break
                except LibraryError as exc:
                    if str(exc) != "Repository branch not found":
                        raise
            else:
                raise LibraryError("No public archive found for the repository's default branch")

        stamp = datetime.now(timezone.utc).isoformat()
        if payload is None:
            with closing(_db()) as conn:
                conn.execute("UPDATE hl_repos SET state='complete',last_sync=?,head_sha=?,error='' WHERE name=?",
                             (stamp, head or old["head_sha"], name))
                conn.execute("INSERT INTO hl_sync_history(repo,started,finished,state,detail) VALUES (?,?,?,?,?)",
                             (name, started, stamp, "complete", "Archive unchanged (HTTP 304)"))
                conn.commit()
            progress.skip(key, "Archive unchanged")
            return

        files, license_text = _archive_files(payload, subpath=subpath)
        with closing(_db()) as conn:
            known = {(r["path"], r["blob_sha"]) for r in conn.execute(
                "SELECT DISTINCT path,blob_sha FROM hl_sources WHERE repo=?", (name,))}
        changed = [(path, sha, data) for path, sha, data in files if (path, sha) not in known]
        progress.set_unit(key, "files")
        progress.set_total(key, len(changed) or 1)
        progress.advance(key, 0, f"Indexing {len(changed)} changed files")
        parsed = []
        for path, sha, data in changed:
            parsed.append((path, sha, extract(path, data.decode("utf-8", "replace"))))
            progress.advance(key, 1, f"Indexed {len(parsed)}/{len(changed)} files")

        stamp = datetime.now(timezone.utc).isoformat()
        ref_for_url = head or quote(branch, safe="")
        with closing(_db()) as conn:
            conn.execute("BEGIN")
            for path, sha, items in parsed:
                conn.execute("DELETE FROM hl_sources WHERE repo=? AND path=?", (name, path))
                for ordinal, item in enumerate(items):
                    query = item["query"]
                    lang = item["language"]
                    digest = _dedup_digest(query, lang)
                    meta = item["metadata"]
                    platform, platform_basis, category, category_basis, telemetry, telemetry_basis, framework, entry_type = _classify(
                        query, lang, path, meta, repo=name
                    )
                    conn.execute(
                        "INSERT OR IGNORE INTO hl_queries"
                        " (hash, query, language, platform, platform_basis, category, category_basis, telemetry, telemetry_basis, framework, entry_type)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                        (digest, query, lang, platform, platform_basis, category, category_basis, telemetry, telemetry_basis, framework, entry_type),
                    )
                    # Enrich existing deduplicated query if framework was previously empty
                    if framework:
                        conn.execute(
                            "UPDATE hl_queries SET framework=? WHERE hash=? AND framework=''",
                            (framework, digest),
                        )
                    url = f"https://github.com/{name}/blob/{ref_for_url}/{quote(path)}"
                    tags_blob = " ".join(str(meta.get(k, "")) for k in ("mitre", "tags", "title", "description")) + " " + query[:2000]
                    mitre = list(dict.fromkeys(m.upper() for m in ATTACK_RE.findall(tags_blob)))
                    refs_list = meta.get("references") if isinstance(meta.get("references"), list) else []
                    conn.execute(
                        "INSERT INTO hl_sources(repo,path,ordinal,blob_sha,query_hash,title,description,author,updated,mitre,url,tags,references_json)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (
                            name, path, ordinal, sha, digest,
                            meta.get("title") or _title_case(os.path.splitext(os.path.basename(path))[0]),
                            meta.get("description", ""), meta.get("author", ""),
                            _archive_updated(headers), json.dumps(mitre), url,
                            meta.get("tags", ""), json.dumps(refs_list[:20]),
                        ),
                    )
            paths = {path for path, _, _ in files}
            for row in conn.execute("SELECT DISTINCT path FROM hl_sources WHERE repo=?", (name,)).fetchall():
                if row["path"] not in paths:
                    conn.execute("DELETE FROM hl_sources WHERE repo=? AND path=?", (name, row["path"]))
            conn.execute("DELETE FROM hl_queries WHERE hash NOT IN (SELECT query_hash FROM hl_sources)")
            count = conn.execute("SELECT count(*) FROM hl_sources WHERE repo=?", (name,)).fetchone()[0]
            license_id = _license(license_text)
            conn.execute(
                "UPDATE hl_repos SET branch=?,head_sha=?,etag=?,last_modified=?,license=?,state='complete',last_sync=?,error='',count=? WHERE name=?",
                (branch, head, headers.get("ETag", ""), headers.get("Last-Modified", ""), license_id, stamp, count, name),
            )
            conn.execute(
                "INSERT INTO hl_sync_history(repo,started,finished,state,detail) VALUES (?,?,?,?,?)",
                (name, started, stamp, "complete", f"{len(changed)} files changed; {count} indexed entries"),
            )
            conn.commit()
        progress.finish(key, f"{count} entries ready")
    except LibraryTimeoutError as exc:
        error = str(exc)
        with closing(_db()) as conn:
            conn.execute("UPDATE hl_repos SET state='error',error=? WHERE name=?", (error, name))
            conn.execute("INSERT INTO hl_sync_history(repo,started,finished,state,detail) VALUES (?,?,?,?,?)",
                         (name, started, datetime.now(timezone.utc).isoformat(), "timed_out", error))
            conn.commit()
        progress.timeout(key, error)
    except Exception as exc:
        error = str(exc) if isinstance(exc, LibraryError) else f"Repository synchronization failed: {exc.__class__.__name__}"
        with closing(_db()) as conn:
            conn.execute("UPDATE hl_repos SET state='error',error=? WHERE name=?", (error, name))
            conn.execute("INSERT INTO hl_sync_history(repo,started,finished,state,detail) VALUES (?,?,?,?,?)",
                         (name, started, datetime.now(timezone.utc).isoformat(), "error", error))
            conn.commit()
        progress.fail(key, error)
    finally:
        with lock:
            running.discard(name)


def recover_stale_running():
    """Reset persisted state='running' rows left behind by an interrupted process."""
    with lock:
        active = set(running)
    recovered = []
    with closing(_db()) as conn:
        stale_rows = conn.execute("SELECT name, count, last_sync FROM hl_repos WHERE state='running'").fetchall()
        for r in stale_rows:
            if r["name"] in active:
                continue
            new_state = "interrupted" if (r["count"] or r["last_sync"]) else "idle"
            conn.execute("UPDATE hl_repos SET state=?, error='' WHERE name=?", (new_state, r["name"]))
            recovered.append(r["name"])
        if recovered:
            conn.commit()
    return recovered


def sync(name):
    if not REPO_RE.fullmatch(name):
        raise LibraryError("Invalid repository")
    with closing(_db()) as conn:
        if not conn.execute("SELECT 1 FROM hl_repos WHERE name=?", (name,)).fetchone():
            raise LibraryError("Repository not configured")
    with lock:
        if name in running:
            return {"state": "running"}
        running.add(name)
    with closing(_db()) as conn:
        conn.execute("UPDATE hl_repos SET state='running',error='' WHERE name=?", (name,))
        conn.commit()
    progress.register(progress_key(name), name + " hunting queries", unit="bytes")
    threading.Thread(target=_sync, args=(name,), daemon=True, name="hunt-library-sync").start()
    return {"state": "running"}


def sync_all():
    return {r["name"]: sync(r["name"]) for r in repos() if r["enabled"]}


def start_scheduler():
    global _scheduler_started
    if _scheduler_started:
        return
    _scheduler_started = True
    recover_stale_running()

    def loop():
        while True:
            try:
                now = time.time()
                for repo in repos():
                    key = progress_key(repo["name"])
                    if not repo["enabled"]:
                        progress.skip(key, "Disabled")
                        continue
                    try:
                        last = datetime.fromisoformat(repo["last_sync"]).timestamp() if repo["last_sync"] else 0
                    except ValueError:
                        last = 0
                    with lock:
                        is_active = repo["name"] in running
                    needs_sync = (not repo["last_sync"]) or (now - last > 86400) or (repo["state"] != "complete")
                    if needs_sync and not is_active:
                        sync(repo["name"])
                    elif not needs_sync:
                        t = progress.get_task(key)
                        if t and t.get("state") == "waiting":
                            progress.skip(key, f"{repo['count']} entries cached")
            except Exception:
                pass
            time.sleep(3600)

    threading.Thread(target=loop, daemon=True, name="hunt-library-scheduler").start()


def search(q="", language="", platform="", category="", repo="", framework="", entry_type="", limit=40, offset=0):
    clauses, args = [], []
    if q:
        clauses.append(
            "(q.query LIKE ? OR q.framework LIKE ? OR EXISTS ("
            "SELECT 1 FROM hl_sources s WHERE s.query_hash=q.hash AND ("
            "s.title LIKE ? OR s.description LIKE ? OR s.mitre LIKE ? OR s.path LIKE ? OR s.tags LIKE ? OR s.author LIKE ?)))"
        )
        args += ["%" + q[:200] + "%"] * 8
    for value, column in (
        (language, "q.language"),
        (platform, "q.platform"),
        (category, "q.category"),
        (framework, "q.framework"),
        (entry_type, "q.entry_type"),
    ):
        if value:
            clauses.append(column + "=?")
            args.append(value)
    if repo:
        # One repository, or several separated by commas (names cannot contain commas).
        names = [name.strip() for name in repo.split(",") if name.strip()]
        marks = ",".join("?" * len(names))
        clauses.append(f"EXISTS (SELECT 1 FROM hl_sources sr WHERE sr.query_hash=q.hash AND sr.repo IN ({marks}))")
        args += names
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    with closing(_db()) as conn:
        total = conn.execute("SELECT count(*) FROM hl_queries q" + where, args).fetchone()[0]
        rows = conn.execute(
            "SELECT q.* FROM hl_queries q" + where +
            " ORDER BY (SELECT MAX(updated) FROM hl_sources s WHERE s.query_hash=q.hash) DESC, q.hash LIMIT ? OFFSET ?",
            args + [max(1, min(int(limit), 100)), max(0, int(offset))],
        ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            srcs = [
                dict(s) for s in conn.execute(
                    "SELECT repo,path,title,description,author,updated,mitre,url,tags,references_json"
                    " FROM hl_sources WHERE query_hash=? ORDER BY repo,path",
                    (row["hash"],),
                )
            ]
            for source in srcs:
                try:
                    source["mitre"] = json.loads(source["mitre"] or "[]")
                except ValueError:
                    source["mitre"] = []
                try:
                    source["references"] = json.loads(source.pop("references_json", "[]") or "[]")
                except ValueError:
                    source["references"] = []
            item["sources"] = srcs
            items.append(item)
        facets = {
            key: [r[0] for r in conn.execute(f"SELECT DISTINCT {key} FROM hl_queries WHERE {key}<>'' ORDER BY {key}")]
            for key in ("language", "platform", "category", "framework", "entry_type")
        }
    return {"total": total, "items": items, "facets": facets}


def history(name):
    with closing(_db()) as conn:
        rows = conn.execute(
            "SELECT started,finished,state,detail FROM hl_sync_history WHERE repo=? ORDER BY id DESC LIMIT 20",
            (name,),
        ).fetchall()
    return [dict(r) for r in rows]
