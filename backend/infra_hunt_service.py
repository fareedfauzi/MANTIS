from __future__ import annotations



import hashlib

import ipaddress

import json

import os

import re

import sqlite3

import threading

import base64

import urllib.parse

from collections import defaultdict

from concurrent.futures import ThreadPoolExecutor, as_completed

from contextlib import contextmanager

from datetime import datetime, timedelta, timezone

from pathlib import Path

from typing import Any, Dict, Iterable, List, Tuple

import http_defaults
import infra_intelligence





DATA_DIR = Path(__file__).resolve().parent / "data"

DB_PATH = DATA_DIR / "infra_hunts.db"

_DB_LOCK = threading.RLock()



IP_RE = re.compile(r"(?<![\w:])(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}(?![\w:])")

DOMAIN_RE = re.compile(r"(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b")

HASH_PATTERNS = {"ja4x": re.compile(r"(?i)^[a-z0-9]{12}_[a-z0-9]{12}_[a-z0-9]{12}$")}




EXPANSION_PROVIDERS = {

    "shodan": {"label": "Shodan", "role": "search", "key_required": True},

    "censys": {"label": "Censys", "role": "search", "key_required": True},

    "fofa": {"label": "FOFA", "role": "search", "key_required": True},

    "netlas": {"label": "Netlas", "role": "search", "key_required": True},

    "silentpush": {"label": "Silent Push", "role": "search", "key_required": True},

    "driftnet": {"label": "Driftnet", "role": "search", "key_required": True},

    "validin": {"label": "Validin", "role": "pivot", "key_required": True},

    "etugen": {"label": "Etugen (OpenDir)", "role": "open_dir", "key_required": True, "description": "Exposed open directories & leaked files (Trashpile)"},

    "zoomeye": {"label": "ZoomEye", "role": "search", "key_required": True, "description": "Global cyberspace search engine by Knownsec"},


}



DEFAULT_EXPANSION_PROVIDERS = list(EXPANSION_PROVIDERS)

DEFAULT_SEED_SOURCES = [

    "virustotal", "silentpush", "driftnet", "shodan", "censys", "fofa", "validin", "etugen",

    "urlscan", "greynoise", "ripe", "crtsh", "netlas",

]



BUILTIN_SIGNATURES = [

    {

        "slug": "asyncrat-default-tls",

        "name": "AsyncRAT default TLS",

        "family": "AsyncRAT",

        "description": "Default AsyncRAT certificate naming observed across public deployments.",

        "signals": {"certificate_subject": ["AsyncRAT Server"]},

        "minimum_matches": 1,

        "false_positive_notes": "Validate with ports, TLS structure, and independent threat telemetry.",

    },

    {

        "slug": "cobalt-strike-default-cert",

        "name": "Cobalt Strike default certificate",

        "family": "Cobalt Strike",

        "description": "Default certificate metadata associated with unmodified Cobalt Strike profiles.",

        "signals": {"certificate_subject": ["Major Cobalt Strike"], "certificate_issuer": ["Major Cobalt Strike"]},

        "minimum_matches": 1,

        "false_positive_notes": "Default strings are high-signal but can be copied or used by researchers.",

    },

    {

        "slug": "havoc-default-banner",

        "name": "Havoc default service banner",

        "family": "Havoc",

        "description": "Default X-Havoc service marker.",

        "signals": {"banner": ["X-Havoc"]},

        "minimum_matches": 1,

        "false_positive_notes": "Confirm the service profile and exclude scanners or honeypots.",

    },

    {

        "slug": "mythic-default-title",

        "name": "Mythic default web title",

        "family": "Mythic",

        "description": "Default Mythic web interface title.",

        "signals": {"http_title": ["Mythic"]},

        "minimum_matches": 1,

        "false_positive_notes": "A title alone is mutable; require a second signal for blocking decisions.",

    },

    {

        "slug": "purehvnc-http-profile",

        "name": "PureHVNC/PureLogs HTTP profile",

        "family": "PureHVNC",

        "description": "Research-derived HTTP body and header hash combination.",

        "signals": {"http_body_hash": ["1929577144"], "http_headers_hash": ["707481832"]},

        "minimum_matches": 2,

        "false_positive_notes": "Historical profile; validate freshness and malware relations.",

    },

]





HUNT_FAILED = "The hunt could not be completed. The log of the server names the type of the error."


class HuntInputError(ValueError):
    """The request is not usable. Only this text may reach the analyst."""


def _shared_server() -> bool:
    import deployment_config
    return deployment_config.is_server_mode()


def _redact(text: Any, keys: Dict[str, str]) -> str:
    """Provider messages without any key of this hunt."""
    text = str(text or "")[:300]
    for value in keys.values():
        if value and len(str(value)) >= 6:
            text = text.replace(str(value), "[key removed]")
    return text


def candidate_sources(item: Dict[str, Any]) -> List[str]:
    """Every provider that a candidate and its evidence come from. An empty name stands for an unknown origin and is never permitted."""
    names = {str(name) for name in item.get("providers") or []}
    for evidence in item.get("evidence") or []:
        if evidence.get("kind") == "shared_infrastructure":
            continue  # MANTIS derives this mark from the providers above
        names.add(str(evidence.get("provider") or ""))
        if not evidence.get("validation_only"):
            names.update(str(name or "") for name in evidence.get("sources") or [evidence.get("source")])
    if item.get("offensive_ai_intel") or item.get("offensive_ai_intel_history"):
        names.add("offensive_ai_intel")
    names.discard("seed_enrichment")  # a label of MANTIS. The evidence names the provider behind it
    return sorted(names) or [""]


# The reason that a provider or its client gave, and the state that the analyst sees. Everything else is a failed request.
_CODE_STATES = {**dict.fromkeys(("credits", "quota"), "quota_exhausted"), **dict.fromkeys(("rate_limit", "rate_limited"), "rate_limited"), **dict.fromkeys(("denied", "access_ip"), "access_denied"),
                **dict.fromkeys(("auth", "key", "expired"), "invalid_credentials"), **dict.fromkeys(("plan", "entitlement", "restricted"), "restricted")}
_REFUSED = {"restricted", "quota_exhausted", "access_denied", "invalid_credentials", "configuration_required"}
_FAILED = _REFUSED | {"rate_limited", "error"}
_STATE_KEYS = {"status", "error", "reason", "detail", "setting", "sections", "answered"}


def _sections(result: Dict[str, Any], keys: Dict[str, str]) -> List[Dict[str, Any]]:
    """The parts of an answer that are missing, each with its reason. A 404 of a provider that does not explain it stays `unclear`."""
    rows = []
    for item in next((result[name] for name in ("provider_errors", "partial_errors", "errors") if isinstance(result.get(name), list) and result[name]), [])[:10]:
        item = item if isinstance(item, dict) else {"message": item}
        code = str(item.get("error_code") or "")
        status = "unclear" if code == "unclear" or item.get("http_status") == 404 and not code else _CODE_STATES.get(code, "error")
        rows.append({"section": str(item.get("section") or item.get("part") or item.get("endpoint") or "One part")[:60], "status": status, "error": _redact(item.get("message") or item.get("error") or "", keys)})
    return rows


def _settled(state: Dict[str, Any]) -> bool:
    """True when the same request would only bring the same answer, for example after a used-up quota."""
    if state["status"] == "partial":
        return bool(state.get("sections")) and all(row["status"] in _REFUSED | {"unclear"} for row in state["sections"])
    return state["status"] in _REFUSED | {"complete", "no_records"}


def _provider_state(result: Any, keys: Dict[str, str]) -> Dict[str, Any]:
    """What happened at a provider. The answer itself stays out of results and history."""
    if not isinstance(result, dict):
        return {"status": "error", "error": "The provider sent an unreadable answer."}
    code, text = str(result.get("error_code") or ""), str(result.get("error") or "")
    if result.get("lookup_status") == "not_applicable":
        return {"status": "not_applicable"}
    if text.strip().lower() in {"not found", "no data", "no results"} or result.get("lookup_status") == "no_records" or code in {"no_records", "not_found"}:
        return {"status": "no_records"}
    if text:
        if code == "unclear" and result.get("sections_without_records"):  # the main request worked and found nothing, only a further one stays open
            return {"status": "partial", "sections": [{"section": str(result.get("section") or "One part")[:60], "status": "unclear", "error": _redact(text, keys)}], "answered": [str(name)[:60] for name in result["sections_without_records"]]}
        status = "not_configured" if code == "missing_key" or result.get("missing_key") or text == "No API Key provided" else "configuration_required" if result.get("configuration") else \
            "rate_limited" if result.get("rate_limited") else _CODE_STATES.get(code, "error")
        detail = _redact(result.get("detail"), keys) if result.get("detail") else ""
        return {"status": status, "error": _redact(text, keys), **({"reason": code[:40]} if code else {}), **({"detail": detail} if detail and detail not in text else {}),
                **({"setting": str(result["configuration"])[:60]} if result.get("configuration") else {})}
    missing = _sections(result, keys)
    answered = [str(name)[:60] for name in result.get("sections_answered") or []]
    return {"status": "partial", "sections": missing, **({"answered": answered} if answered else {})} if missing else {"status": "complete"}


def _without_raw(result: Dict[str, Any]) -> Dict[str, Any]:
    """A saved result without provider answers. Runs saved by older versions still hold them in the database."""
    states = lambda rows: {name: row if isinstance(row, dict) and set(row) <= _STATE_KEYS and "status" in row else _provider_state({"error": "The provider reported an error."} if isinstance(row, dict) and row.get("error") else row, {})
                           for name, row in rows.items()} if isinstance(rows, dict) else {}
    out = {key: value for key, value in result.items() if key != "validation_results"}
    if "provider_results" in out:
        out["provider_results"] = states(out["provider_results"])
    if isinstance(out.get("candidates"), list):
        legacy = {} if out.get("contract") else {"score_status": "legacy_unsupported"}
        out["candidates"] = [{**{key: value for key, value in row.items() if key != "raw"}, **(legacy if "score" in row else {}),
                              **({"relationship": "seed_association"} if legacy and row.get("providers") == ["seed_enrichment"] else {})} for row in out["candidates"] if isinstance(row, dict)]
    return out


def _shared_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """What several people may read: only candidates whose every source may be passed on. Fingerprints, queries and the graph mix sources."""
    from ai_provider_normalizers import may_export
    out: Dict[str, Any] = {key: result[key] for key in ("contract", "status") if key in result}
    for name in ("candidates", "associated_hosts"):
        if name == "candidates" or name in result:
            rows = [row for row in _without_raw(result).get(name) or [] if isinstance(row, dict)]
            kept = [row for row in rows if all(may_export(source) for source in candidate_sources(row))]
            out.update({name: kept, f"withheld_{name}": len(rows) - len(kept) + int(result.get(f"withheld_{name}") or 0)})
    return out


def _shared_summary(summary: Dict[str, Any]) -> Dict[str, Any]:
    return {key: value for key, value in summary.items() if key not in {"new_candidates", "signature_matches"}}


_AOF_RECORDS = ("offensive_ai_intel", "offensive_ai_intel_history")


def _stored_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """What an investigation keeps: records whose every source may be saved. Of all others only their number stays.

    Provider answers, leads and copies of local records are never part of it. The same rule runs again when it is read, so a permission that was taken back counts."""
    may = lambda names: _permissions(names)["storage"]
    before, withheld = (result.get("persistence") or {}).get("withheld") or {}, {}

    def keep(name: str, rows: Any, sources: Any) -> List[Dict[str, Any]]:
        rows = [row for row in rows or [] if isinstance(row, dict)]
        kept = [row for row in rows if (names := sources(row)) is None or may(names)]
        withheld[name] = len(rows) - len(kept) + int(before.get(name) or 0)
        return kept
    host = lambda row: {**{key: value for key, value in row.items() if key not in {"raw", *_AOF_RECORDS}}, "permissions": _permissions(candidate_sources(row) if row.get("evidence") else row.get("sources") or row.get("providers") or [""])}
    features = result.get("features") or {}
    ranked = [{**row, "permissions": _permissions(row.get("providers") or [""])} for row in keep("observations", features.get("ranked"), lambda row: row.get("providers") or [""])]
    candidates = [host(row) for row in keep("candidates", result.get("candidates"), candidate_sources)]
    hosts = [host(row) for row in keep("associated_hosts", result.get("associated_hosts"), lambda row: row.get("providers") or [""])]
    queries = keep("queries", result.get("queries"), lambda row: [name for signal in row.get("signals") or [] for name in signal.get("sources") or [signal.get("source") or ""]] or None)  # a search without a value is a text of MANTIS
    known = result.get("intelligence") or {}
    items = [{**row, "permissions": _permissions(row.get("sources") or [""])} for row in keep("intelligence", known.get("items"), lambda row: row.get("sources") or [""])]
    if not withheld["intelligence"]:
        del withheld["intelligence"]
    seed = dict(result.get("seed_overview") or {})
    if seed:
        if seed.get("sources") and not may(seed["sources"]):
            seed.update(sources=[])
        seed.update(_seed_times(str(seed.get("value") or ""), ranked))
        shared = seed.get("shared") or {}
        if shared.get("status") == "possibly_shared" and not may(["greynoise"] if "GreyNoise" in str(shared.get("basis")) else (result.get("seed_overview") or {}).get("sources") or [""]):
            seed["shared"] = {"status": "unknown", "category": None, "basis": None}
        seed["organizations"] = [{**row, "sources": names} for row in seed.get("organizations") or [] if (names := [name for name in row["sources"] if may([name])])] or None
    out = {key: result[key] for key in ("contract", "status", "seed", "requests", "seed_sources", "preview") if key in result}
    out.update(seed_overview=seed, features={"ranked": ranked, "count": len(ranked), "omitted": int(features.get("omitted") or 0)}, candidates=candidates, associated_hosts=hosts, queries=queries,
               **({"intelligence": {"items": items, "omitted": int(known.get("omitted") or 0), "unread": [name for name in known.get("unread") or [] if may([name])]}} if known else {}),
               coverage=[row if may([row["provider"]]) else {key: value for key, value in row.items() if key not in _STATE_KEYS - {"status"}} for row in result.get("coverage") or []], persistence={"withheld": withheld})
    return out


def _open_lookup(conn: sqlite3.Connection, seed: str, owner: str, status: str, search: bool) -> sqlite3.Row | None:
    """The entry of the same analyst that a new result continues: the newest lookup of the seed whose related hosts were not searched yet.

    A finished search is never replaced. A new lookup leaves one with a title alone, and a result without any answer replaces no better one."""
    row = conn.execute("""SELECT * FROM infra_hunt_runs WHERE hunt_id IS NULL AND contract<>'' AND owner_id=? AND lower(seed)=lower(?) AND json_extract(summary_json, '$.stage')='lookup'
                          ORDER BY started_at DESC, id DESC LIMIT 1""", (owner, seed)).fetchone()
    if not row or (row["saved_at"] and not search):
        return None
    silent = {"failed", "restricted"}
    return None if status in silent and _loads(row["summary_json"], {}).get("status") not in silent else row


def _keep_investigation(conn: sqlite3.Connection, result: Dict[str, Any], summary: Dict[str, Any], seed_type: str, owner: str, started: str, run_id: int | None = None) -> Dict[str, Any]:
    """Saves what may be saved and returns it. Without the number of a run, the result continues the open lookup of the seed or gets an entry of its own."""
    search = not result.get("preview")
    earlier = None if run_id else _open_lookup(conn, result["seed"], owner, result["status"], search)
    if earlier and search and not result["requests"].get("preview"):  # the lookup was too old to be used again, but its requests belong to this investigation
        looked = _loads(earlier["result_json"], {})
        before = looked.get("requests") or {}
        _add_lookup_requests(result.get("coverage") or [], _sent_by_source(looked.get("coverage") or []))
        result["requests"]["preview"] = {"seed_max": before.get("seed_max") or 0, "actual": before.get("actual")}
    stored = _stored_result(result)
    withheld = stored["persistence"]["withheld"]
    initial_started = started
    if earlier:
        run_id = int(earlier["id"])
        earlier_summary = _loads(earlier["summary_json"], {})
        initial_started = earlier_summary.get("initial_started_at") or earlier["started_at"] or started
    elif not run_id:
        run_id = int(conn.execute("INSERT INTO infra_hunt_runs (seed, status, started_at, owner_id) VALUES (?, 'running', ?, ?)", (result["seed"], started, owner)).lastrowid)
    summary.update(run_id=run_id)
    conn.execute("UPDATE infra_hunt_runs SET status='complete', started_at=?, finished_at=?, contract=?, summary_json=?, result_json=? WHERE id=?",
                 (started, _utcnow(), CONTRACT, _json({**{key: value for key, value in summary.items() if key != "signature_matches"}, "stage": "search" if search else "lookup", "seed_type": seed_type,
                                                       "initial_started_at": initial_started, "latest_stage_at": started,
                                                       "withheld_candidates": withheld["candidates"], "withheld": sum(withheld.values())}), _json(stored), run_id))
    result["persistence"] = _persistence(run_id, *((earlier["title"], earlier["notes"], earlier["saved_at"]) if earlier else ("", "", "")), withheld)
    return stored


def _persistence(run_id: int, title: str, notes: str, saved_at: str, withheld: Dict[str, int]) -> Dict[str, Any]:
    return {"id": run_id, "title": title, "notes": notes, "saved_at": saved_at or None, "withheld": withheld}


def _utcnow() -> str:

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _json(value: Any) -> str:

    return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)


def _loads(value: Any, default: Any) -> Any:

    if not value:

        return default

    try:

        return json.loads(value)

    except (TypeError, ValueError):

        return default





@contextmanager

def _connect():

    DATA_DIR.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(DB_PATH, timeout=20)

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA journal_mode=WAL")

    conn.execute("PRAGMA foreign_keys=ON")

    try:

        yield conn

        conn.commit()

    except Exception:

        conn.rollback()

        raise

    finally:

        conn.close()


# Added in version 2 of the database. A run with a `contract` holds only what may be saved. Without one it comes from an older version.
_NEW_COLUMNS = {"infra_hunts": ("owner_id",), "infra_hunt_runs": ("owner_id", "contract", "title", "notes", "saved_at")}


def _add_owners(conn: sqlite3.Connection) -> None:
    """Adds the owner of hunts and runs, and the title and notes of an investigation. Existing rows keep an empty owner. All steps or none, and nothing on a second start."""
    columns = lambda table: {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}
    conn.execute("BEGIN IMMEDIATE")
    missing = any(name not in columns(table) for table, names in _NEW_COLUMNS.items() for name in names)  # asked inside the transaction, because another process can have been faster
    if missing and any(conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone() for table in ("infra_hunts", "infra_hunt_runs", "infra_hunt_candidates", "infra_signature_packs")):
        import data_safety
        data_safety.ensure_backup(str(DB_PATH), "before-v2")
    for table, names in _NEW_COLUMNS.items():
        for name in names:
            if name not in columns(table):
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} TEXT NOT NULL DEFAULT ''")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_infra_hunts_owner ON infra_hunts(owner_id, id DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_infra_runs_owner ON infra_hunt_runs(owner_id, id DESC)")


def init_db() -> None:

    with _DB_LOCK, _connect() as conn:

        conn.executescript(

            """

            CREATE TABLE IF NOT EXISTS infra_hunts (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                name TEXT NOT NULL,

                seed TEXT NOT NULL,

                description TEXT NOT NULL DEFAULT '',

                enabled INTEGER NOT NULL DEFAULT 1,

                interval_minutes INTEGER NOT NULL DEFAULT 1440,

                providers_json TEXT NOT NULL DEFAULT '[]',

                source_ids_json TEXT NOT NULL DEFAULT '[]',

                created_at TEXT NOT NULL,

                updated_at TEXT NOT NULL,

                last_run_at TEXT NOT NULL DEFAULT '',

                next_run_at TEXT NOT NULL DEFAULT '',

                last_status TEXT NOT NULL DEFAULT 'never',

                last_error TEXT NOT NULL DEFAULT ''

            );

            CREATE TABLE IF NOT EXISTS infra_hunt_runs (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                hunt_id INTEGER,

                seed TEXT NOT NULL,

                status TEXT NOT NULL,

                started_at TEXT NOT NULL,

                finished_at TEXT NOT NULL DEFAULT '',

                summary_json TEXT NOT NULL DEFAULT '{}',

                result_json TEXT NOT NULL DEFAULT '{}',

                error TEXT NOT NULL DEFAULT '',

                FOREIGN KEY(hunt_id) REFERENCES infra_hunts(id) ON DELETE CASCADE

            );

            CREATE TABLE IF NOT EXISTS infra_hunt_candidates (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                run_id INTEGER NOT NULL,

                value TEXT NOT NULL,

                value_type TEXT NOT NULL,

                score INTEGER NOT NULL,

                confidence TEXT NOT NULL,

                providers_json TEXT NOT NULL,

                evidence_json TEXT NOT NULL,

                first_seen TEXT NOT NULL DEFAULT '',

                last_seen TEXT NOT NULL DEFAULT '',

                raw_json TEXT NOT NULL DEFAULT '{}',

                UNIQUE(run_id, value),

                FOREIGN KEY(run_id) REFERENCES infra_hunt_runs(id) ON DELETE CASCADE

            );

            CREATE TABLE IF NOT EXISTS infra_signature_packs (

                id INTEGER PRIMARY KEY AUTOINCREMENT,

                slug TEXT NOT NULL UNIQUE,

                name TEXT NOT NULL,

                family TEXT NOT NULL DEFAULT '',

                description TEXT NOT NULL DEFAULT '',

                signals_json TEXT NOT NULL DEFAULT '{}',

                minimum_matches INTEGER NOT NULL DEFAULT 2,

                false_positive_notes TEXT NOT NULL DEFAULT '',

                enabled INTEGER NOT NULL DEFAULT 1,

                builtin INTEGER NOT NULL DEFAULT 0,

                updated_at TEXT NOT NULL

            );

            CREATE INDEX IF NOT EXISTS idx_infra_hunt_runs_hunt ON infra_hunt_runs(hunt_id, id DESC);

            CREATE INDEX IF NOT EXISTS idx_infra_candidates_run_score ON infra_hunt_candidates(run_id, score DESC);

            """

        )

        _add_owners(conn)

        for item in BUILTIN_SIGNATURES:

            conn.execute(

                """INSERT INTO infra_signature_packs

                   (slug, name, family, description, signals_json, minimum_matches,

                    false_positive_notes, enabled, builtin, updated_at)

                   VALUES (?, ?, ?, ?, ?, ?, ?, 1, 1, ?)

                   ON CONFLICT(slug) DO UPDATE SET

                     name=excluded.name, family=excluded.family,

                     description=excluded.description, signals_json=excluded.signals_json,

                     minimum_matches=excluded.minimum_matches,

                     false_positive_notes=excluded.false_positive_notes,

                     builtin=1, updated_at=excluded.updated_at""",

                (

                    item["slug"], item["name"], item["family"], item["description"],

                    _json(item["signals"]), item["minimum_matches"],

                    item["false_positive_notes"], _utcnow(),

                ),

            )





CONTRACT = "infra-search/2"
# The order says which value a search uses first. It is no measure of a relationship.
TECHNICAL_KINDS = ("certificate_sha256", "ja4x", "http_body_hash", "http_headers_hash", "favicon_hash", "favicon_md5", "favicon_sha256", "certificate_subject", "ja4", "ja4t", "banner", "jarm", "ja3s", "http_title")
CONTEXT_KINDS = ("certificate_issuer", "nameserver", "http_server", "registrar", "port", "asn")  # describe many unrelated systems
HOST_KINDS = ("domain", "ip")
KIND_ORDER = {kind: number for number, kind in enumerate(TECHNICAL_KINDS + CONTEXT_KINDS + HOST_KINDS)}
# Engines that scan the internet themselves. Values of all others are reports, for example from DNS, registries or certificate logs.
SCAN_PROVIDERS = {"shodan", "censys", "fofa", "zoomeye", "netlas", "driftnet", "silentpush"}
MAX_OBSERVATIONS, MAX_PROVENANCE = 500, 10  # for each kind, and for each observation

LIMITATIONS = {
    "shared_value": "Unrelated servers can have the same value. It proves no common owner, no malicious use and no link to a threat actor.",
    "context_only": "General information that many unrelated systems share. It is no evidence of a relationship.",
    "dns_association": "A DNS record shows that a name and an address belonged together at some time. It does not show who controls them.",
    "certificate_name": "One certificate can hold names of unrelated customers.",
    "host_record": "A provider names this host in a record about the seed. That alone is no evidence of a relationship.",
    "shared_service": "The observation comes from a service that many unrelated parties use.",
    "possibly_shared": "A provider names a content network that serves many unrelated sites. MANTIS has not confirmed it for this host.",
    "time_unknown": "The provider sent no time of observation.",
    "search_result_only": "The engine returned this host for the search, but its record does not show the value that was searched.",
    "repeated_sources": "Several providers report this. They can use the same source, so this is no independent confirmation.",
    "source_unknown": "The origin is unknown.",
}
LEGACY_NOTICE = ("This run was saved by an older version. Its scores and confidence levels were not supported by evidence: hosts from the seed lookup received 35 points for being named, "
                 "and values that a record did not show were counted as matches. Do not use them as a sign of affiliation.")

PUBLIC_RESOLVER_NAMES = {"dns.google", "one.one.one.one", "dns.quad9.net", "resolver1.opendns.com", "resolver2.opendns.com", "2001:4860:4860::8888", "2001:4860:4860::8844",
                         "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9"}
CONTENT_NETWORKS = ("cloudflare", "akamai", "fastly", "cloudfront", "google cloud cdn", "azure front door", "github pages", "vercel", "netlify")

_IP_KEYS = {"ip", "ip_str", "ip_address", "address", "ips"}
_NAME_KEYS = {"domain", "domains", "hostname", "hostnames", "host", "dns_name", "fqdn", "reverse", "reverse_dns", "rdns", "ptr"}
_CERTIFICATE_NAME_KEYS = {"san", "sans", "ssl_sans", "subject_alternative_name", "certificate_names"}
_CERTIFICATE_PARENTS = {"certificate", "certificates", "cert", "ssl", "tls", "last_https_certificate", "historical_ssl_certificates", "fingerprint"}
_NETWORK_KEYS = {"organization", "org", "isp", "as_name", "asname", "asn_name", "as_owner", "network_name", "holder"}
_FIRST_KEYS = ("first_seen", "first_seen_date", "logged_at")
_LAST_KEYS = ("last_seen", "last_seen_date", "observed_at", "last_observed", "timestamp", "observed", "update_time", "last_update", "last_updated", "scan_date", "data_date", "date", "time")
_DNS_TYPES = {"A", "AAAA", "CNAME", "NS", "MX", "PTR", "SOA", "TXT"}
# Derived copies, prose and assessments. Their values are not observations of the seed.
_NOT_OBSERVED = {"raw", "relationships", "summary", "semantics", "comments", "last_analysis_results", "last_analysis_stats", "whois", "irr_records", "provider_errors", "partial_errors", "errors", "pagination", "facets",
                 "reputation", "annotations", "facts", "flags", "scores", "vulnerabilities", "stats", "context", "osint", "references", "meta", "coverage", "software", "techniques", "html_meta", "redirects",
                 "rdap", "notices", "remarks", "crowdsourced_context", "scanning_technologies"}
# VirusTotal sends its original record with many texts and assessments. Only these fields describe what somebody observed on the seed.
_VT_OBSERVED = {"jarm", "title", "asn", "as_owner", "registrar", "last_https_certificate", "last_https_certificate_date", "last_dns_records", "last_dns_records_date", "favicon"}
_HEX = {length: re.compile(rf"(?i)[a-f0-9]{{{length}}}") for length in (32, 40, 62, 64)}
_NUMBER = re.compile(r"-?[1-9]\d{0,19}")
_JA4 = re.compile(r"(?i)[a-z0-9]{10}_[a-f0-9]{12}_[a-f0-9]{12}")


def _host(value: Any) -> Tuple[str, str]:
    """(value, type) of one address or name. A URL, a wildcard and a file name with a dot are no host."""
    text = str(value or "").strip().rstrip(".")
    try:
        return str(ipaddress.ip_address(text)), "ip"
    except ValueError:
        return (text.lower(), "domain") if DOMAIN_RE.fullmatch(text) else ("", "")


def _when(value: Any) -> str:
    """The time as the provider wrote it. Only a number of seconds is converted."""
    text = str(value if value is not None and not isinstance(value, (bool, dict, list)) else "").strip()
    if re.fullmatch(r"\d{9,10}(\.\d+)?", text):
        return datetime.fromtimestamp(int(float(text)), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return text[:40] if re.match(r"(19|20)\d\d-\d\d-\d\d", text) else ""


def _typed(parent: str, key: str, value: Any, node: Dict[str, Any]) -> Tuple[str, str, str]:
    """(kind, value, relation) of one field. The name of the field and the format of the value must both fit, else it is no observation."""
    none = ("", "", "")
    if isinstance(value, (bool, dict, list)) or value is None:
        return none
    text = str(value).strip()
    if not text or len(text) > 1000 or text.lower() in {"none", "unknown", "n/a", "null"}:
        return none
    plain = text.replace(":", "").lower()
    if parent == "nameservers" and key in {"nameservers", "host"} or key in {"nameserver", "nameservers", "name_server", "name_servers"}:
        host, kind = _host(text)
        return ("nameserver", host, "") if kind == "domain" else none
    if key in _CERTIFICATE_NAME_KEYS or key == "names" and parent in _CERTIFICATE_PARENTS:
        host, kind = _host(text)
        return (kind, host, "certificate_name") if host else none
    if key in _IP_KEYS or key in _NAME_KEYS or key == "names" and parent in {"dns", "host", "hosts"}:
        host, kind = _host(text)
        return (kind, host, "host_record") if host and (kind == "ip" or key not in _IP_KEYS) else none
    if key in {"port", "ports"}:
        return ("port", str(int(text)), "") if text.isdigit() and 0 < int(text) <= 65535 else none
    if key in {"asn", "as_number"}:
        match = re.fullmatch(r"(?i)(?:AS)?(\d{1,10})", text)
        return ("asn", f"AS{int(match[1])}", "") if match and int(match[1]) else none
    if "favicon" in parent or "favicon" in key or key == "icon_hash":
        if key in {"hash", "mmh3", "murmur3", "shodan", "icon_hash", "favicon", "favicon_hash", "favicon_mmh3", "favicon_murmur3"} and re.fullmatch(r"-?[1-9]\d{0,9}", text) and -2**31 <= int(text) < 2**32:
            return "favicon_hash", text, ""
        for kind, length in (("favicon_md5", 32), ("favicon_sha256", 64)):
            if key in {"md5", "raw_md5", "sha256", "hash", "icon_hash", "favicon", "favicon_hash", "favicon_md5", "favicon_sha256"} and _HEX[length].fullmatch(plain):
                return kind, plain, ""
        return none  # addresses, sizes, dimensions and visual hashes
    if key == "murmur3" and parent == "fingerprints":
        return ("favicon_hash", text, "") if re.fullmatch(r"-?[1-9]\d{0,9}", text) else none
    if re.fullmatch(r"jarm(_hash|_fingerprint)?", key):
        return ("jarm", plain, "") if _HEX[62].fullmatch(plain) and plain.strip("0") else none
    if re.fullmatch(r"ja3s(_hash|_fingerprint)?", key):
        return ("ja3s", plain, "") if _HEX[32].fullmatch(plain) else none
    if re.fullmatch(r"ja4x(_hash|_fingerprint)?", key):
        return ("ja4x", text.lower(), "") if HASH_PATTERNS["ja4x"].fullmatch(text) else none
    if re.fullmatch(r"ja4(_hash|_fingerprint)?", key):
        return ("ja4", text.lower(), "") if _JA4.fullmatch(text) else none
    if re.fullmatch(r"ja4ts?(_hash|_fingerprint)?", key):
        return ("ja4t", text, "") if re.fullmatch(r"\d+_[\d-]*_[\d-]+_[\d-]+", text) else none
    if key in {"fingerprint_sha256", "certificate_sha256", "cert_sha256", "leaf_fp_sha_256", "thumbprint_sha256"} or key == "sha256" and parent in _CERTIFICATE_PARENTS:
        return ("certificate_sha256", plain, "") if _HEX[64].fullmatch(plain) else none
    if key in {"html_hash", "body_hash", "body_sha256", "http_body_hash", "content_sha1"}:
        return ("http_body_hash", plain, "") if _NUMBER.fullmatch(text) or any(p.fullmatch(plain) for p in _HEX.values()) else none
    if key in {"headers_hash", "header_hash", "http_headers_hash"}:
        return ("http_headers_hash", text.lower(), "") if _NUMBER.fullmatch(text) or re.fullmatch(r"(?i)[a-f0-9]{20,64}", text) else none
    for kind, part in (("certificate_subject", "subject"), ("certificate_issuer", "issuer")):
        name = parent == part and (key in {"cn", "common_name"} or kind == "certificate_issuer" and key == "o" and not {"cn", "CN", "common_name"} & set(node))
        if name or key in {f"{part}_dn", f"{part}_cn", f"ssl_{part}", f"certificate_{part}"} or key in {part, f"{part}_name"} and parent in _CERTIFICATE_PARENTS:
            return kind, text, ""
    if key in {"title", "titles", "html_title", "http_title"}:
        return "http_title", text, ""
    if key in {"server", "http_server", "server_header"}:
        return "http_server", text[:100], ""
    if key in {"banner", "data", "service_banner"}:
        server = re.search(r"(?i)^Server:\s*([^\r\n]+)", text, re.M)
        if server:
            return "http_server", server[1].strip()[:100], ""
        return ("banner", text, "") if len(text) <= 90 and not text.startswith(("{", "<", "[")) else none
    return ("registrar", text[:200], "") if key == "registrar" else none


def _dns_hosts(node: Dict[str, Any], parent: str) -> List[Tuple[str, str]]:
    """The names and addresses of one DNS record, or nothing when the row is no DNS record."""
    kind = str(node.get("type") or node.get("record") or "").upper()
    name = next((node[key] for key in ("key", "name", "query") if node.get(key)), "")
    if not node.get("value") or not (kind in _DNS_TYPES and (name or parent == "last_dns_records") or parent == "pivots"):
        return []
    if kind == "SOA" or kind == "TXT":
        return []
    value, value_type = _host(node["value"])
    owner, owner_type = _host(name)
    if kind == "NS":
        return [item for item in ((value, "nameserver"), (owner, owner_type)) if item[0] and value_type == "domain"]
    return [item for item in ((value, value_type), (owner, owner_type)) if item[0]]


def _observe(provider: str, answer: Any, found: Dict[Tuple[str, str], Dict[str, Any]]) -> List[str]:
    """Adds every observation of one answer to `found` with its provenance. Returns the networks that the answer names."""
    networks: List[str] = []

    def add(kind: str, value: str, field: str, relation: str, here: Dict[str, Any]) -> None:
        item = found.setdefault((kind, value.lower()), {"kind": kind, "value": value, "origins": {}, "networks": set(), "subjects": set()})
        origin = item["origins"].setdefault((provider, here["subject"], field), {
            "provider": provider, "subject": here["subject"] or None, "field": field, "relation": relation or None, "first_seen": None, "last_seen": None, "records": 0})
        origin["records"] += 1
        origin["first_seen"] = min(filter(None, (origin["first_seen"], here["first"])), default=None)
        origin["last_seen"] = max(filter(None, (origin["last_seen"], here["last"])), default=None)
        item["networks"].update([here["network"]] if here["network"] else [])
        item["subjects"].update([here["subject"]] if here["subject"] else [])

    def visit(node: Any, parent: str, path: str, here: Dict[str, Any], depth: int) -> None:
        if depth > 25:
            return
        if isinstance(node, list):
            for child in node:
                visit(child, parent, path, here, depth + 1)
            return
        if not isinstance(node, dict):
            return
        owner = next((host for key in ("ip", "ip_str", "hostname", "host", "domain") if not isinstance(node.get(key), (dict, list)) and (host := _host(node.get(key))[0])), "")
        first, last = (next((when for key in keys if (when := _when(node.get(key)))), "") for keys in (_FIRST_KEYS, _LAST_KEYS))
        network = next((str(node[key]).strip()[:120] for key in _NETWORK_KEYS if isinstance(node.get(key), str) and node[key].strip()), "")
        if not network and isinstance(node.get("autonomous_system"), dict):
            network = str(node["autonomous_system"].get("name") or "")[:120]
        if network:
            networks.append(network)
        here = {"subject": owner or here["subject"], "first": first or (here["first"] if not last else ""), "last": last or here["last"], "network": network or here["network"]}
        record = _dns_hosts(node, parent)
        if record:
            for host, kind in record:
                add(kind, host, f"{path}.value", "dns_record", {**here, "subject": next((h for h, _ in record if h != host), here["subject"])})
            return
        for name, child in node.items():
            key = str(name).lower()
            if key in _NOT_OBSERVED:
                continue
            dated = _when(node.get(f"{name}_date"))
            inner = {**here, "first": "", "last": dated} if dated else here
            for value in child if isinstance(child, list) else [child]:
                if isinstance(value, (dict, list)):
                    visit(value, key, f"{path}.{key}", inner, depth + 1)
                else:
                    kind, text, relation = _typed(parent, key, value, node)
                    if kind:
                        add(kind, text, f"{path}.{key}", relation, inner)

    if isinstance(answer, dict):
        body = answer.get("normalized") if isinstance(answer.get("normalized"), dict) else answer
        if provider == "virustotal" and isinstance(body.get("data"), dict):
            data = body["data"]
            about = data["attributes"] if isinstance(data.get("attributes"), dict) else {}
            body = {"data": {"attributes": {name: value for name, value in about.items() if name in _VT_OBSERVED}, "historical_ssl_certificates": data.get("historical_ssl_certificates")}}
        visit(body, provider, provider, {"subject": "", "first": "", "last": "", "network": ""}, 0)
    return networks


def shared_context(value: str, networks: Iterable[str] = ()) -> Dict[str, Any]:
    """`confirmed_shared` only for documented services. A cloud host stays `unknown`, because MANTIS cannot tell who uses it."""
    import ai_pivot_policy as policy
    host = str(value or "").lower().rstrip(".")
    if host in policy.PUBLIC_RESOLVERS or host in PUBLIC_RESOLVER_NAMES:
        return {"status": "confirmed_shared", "category": "public_dns_resolver", "basis": "Documented public DNS resolver"}
    if host and _host(host)[1] == "domain":
        for category, known, basis in (("shared_platform", policy.SHARED_PLATFORM_DOMAINS, "Documented shared platform or content network"),
                                       ("certificate_authority", policy.CA_AND_CERT_DOMAINS, "Domain of a certificate authority"),
                                       ("security_service", policy.REPORTING_AND_SANDBOX_DOMAINS, "Domain of a security service")):
            if policy._domain_in(host, known):
                return {"status": "confirmed_shared", "category": category, "basis": basis}
    for network in networks:
        name = next((name for name in CONTENT_NETWORKS if name in str(network).lower()), "")
        if name:
            return {"status": "possibly_shared", "category": "content_network", "basis": f"A provider names the network {str(network)[:80]}"}
    return {"status": "unknown", "category": None, "basis": None}


def _permissions(sources: Iterable[str]) -> Dict[str, bool]:
    """What may happen with a record. Every source must allow it, and an unknown source allows nothing."""
    from ai_provider_normalizers import is_withheld, may_export, may_store
    names, shared = list(sources), _shared_server()
    known = bool(names) and all(names)
    export, storage = known and all(may_export(name) for name in names), known and all(may_store(name, not shared) for name in names)
    # All analysts of a Team Server read its cases, so a record there also needs the permission to pass it on.
    return {"storage": storage, "case": storage and (export or not shared), "team_storage": export, "export": export,
            "ai": known and all(name not in {"ripe", "crtsh"} and not is_withheld(name) for name in names)}


def _classify(provider: str, kind: str) -> str:
    """MANTIS contacts no host. `directly_observed` means that the provider recorded the value in its own scan of the host."""
    if not provider:
        return "unverified"
    return "directly_observed" if provider in SCAN_PROVIDERS and (kind in TECHNICAL_KINDS or kind in {"port", "http_server"}) else "provider_reported"


_ALGORITHMS = {"favicon_hash": "MurmurHash3", "favicon_md5": "MD5", "favicon_sha256": "SHA-256", "certificate_sha256": "SHA-256", "http_body_hash": "", "http_headers_hash": ""}


def _algorithm(kind: str, value: str) -> str | None:
    """How a hash was made. Two providers can hash the same content in different ways, so the values are no contradiction and never match each other."""
    return (_ALGORITHMS[kind] or infra_intelligence.hash_type(value) or "Defined by the provider") if kind in _ALGORITHMS else None


def _finish(item: Dict[str, Any]) -> Dict[str, Any]:
    """One observation of the result contract, see docs/planning/infra-search-revamp/RESULT-CONTRACT.md."""
    kind, value = item["kind"], item["value"]
    origins = sorted(item["origins"].values(), key=lambda row: (row["provider"], row["field"], row["subject"] or ""))
    providers = sorted({row["provider"] for row in origins})
    role = "technical" if kind in TECHNICAL_KINDS else "host" if kind in HOST_KINDS else "context"
    contexts = [shared_context(host, item["networks"]) for host in ([value] if role == "host" else sorted(item["subjects"]) or [""])]
    shared = next((c for status in ("confirmed_shared", "possibly_shared") for c in contexts if c["status"] == status), contexts[0])
    relations = {row["relation"] for row in origins}
    last_seen = max(filter(None, (row["last_seen"] for row in origins)), default=None)
    first_seen = min(filter(None, (row["first_seen"] for row in origins)), default=None)
    limits = ["shared_value"] if role == "technical" else ["context_only"] if role == "context" else \
        [code for relation, code in (("dns_record", "dns_association"), ("certificate_name", "certificate_name"), ("host_record", "host_record")) if relation in relations]
    limits += _common_limits(shared, first_seen or last_seen, providers)
    classes = {_classify(name, kind) for name in providers}
    return {
        "kind": kind, "value": value, **({"algorithm": algorithm} if (algorithm := _algorithm(kind, value)) else {}), "provider": origins[0]["provider"], "path": origins[0]["field"], "role": role,
        "category": "certificates" if kind.startswith("certificate_") else "hosts" if role == "host" else "network" if kind in {"asn", "port", "nameserver", "registrar"} else "web",
        "classification": next(c for c in ("directly_observed", "provider_reported", "unverified") if c in classes), "verification_status": "not_verified",
        "providers": providers, "provenance": origins[:MAX_PROVENANCE], "provenance_total": len(origins),
        "first_seen": first_seen, "last_seen": last_seen, "shared": shared, "limitations": limits, "permissions": _permissions(providers),
    }


def _common_limits(shared: Dict[str, Any], seen: Any, providers: List[str]) -> List[str]:
    return [code for code, applies in (("shared_service", shared["status"] == "confirmed_shared"), ("possibly_shared", shared["status"] == "possibly_shared"), ("time_unknown", not seen),
                                       ("repeated_sources", len(providers) > 1), ("source_unknown", "" in providers or not providers)) if applies]


def extract_features(payload: Any) -> Dict[str, Any]:
    """The observations in the answers of a seed lookup. Equal values become one observation that names every origin."""
    found: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for provider, answer in (payload.items() if isinstance(payload, dict) else ()):
        if isinstance(answer, dict) and not answer.get("error"):
            _observe(str(provider).lower(), answer, found)
    ranked, counts = [], defaultdict(int)
    for item in sorted(found.values(), key=lambda row: (KIND_ORDER[row["kind"]], int(row["value"]) if row["kind"] == "port" else 0, row["value"])):
        counts[item["kind"]] += 1
        if counts[item["kind"]] <= MAX_OBSERVATIONS:
            ranked.append(_finish(item))
    return {"ranked": ranked, "count": len(ranked), "omitted": sum(max(0, number - MAX_OBSERVATIONS) for number in counts.values())}


def seed_associated_hosts(seed: str, features: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Hosts that the answers about the seed name. They are observations of the seed, not results of a correlation."""
    own = _host(seed)[0] or str(seed).strip().lower()
    return [{**{key: value for key, value in item.items() if key not in {"kind", "role", "category", "path", "provider"}}, "value_type": item["kind"], "relationship": "seed_association", "sources": item["providers"]}
            for item in features.get("ranked", []) if item["role"] == "host" and item["value"] != own]


def _engine_search_url(provider: str, query: str) -> str:
    """Delegate external search URL construction to the unified C2 hunting catalog."""
    import c2_hunting_catalog
    return c2_hunting_catalog._get_external_url(provider, query)


def _quote(value: str) -> str:

    return '"' + str(value).replace("\\", "\\\\").replace('"', '\\"') + '"'





# Hash formats that an engine can search. Another format would cost a request and find nothing.
_SEARCH_FORMATS = {
    **{(name, "http_body_hash"): r"-?\d+" for name in ("shodan", "fofa")}, ("silentpush", "http_body_hash"): "[a-f0-9]{64}", ("driftnet", "http_body_hash"): "[a-f0-9]{40}",
    **{(name, "http_headers_hash"): r"-?\d+" for name in ("shodan", "fofa")}, ("validin", "http_headers_hash"): "[a-f0-9]{20,64}",
}


# Fields of the old Censys search v2. Nobody has checked their successors against the live platform yet, see docs/planning/infra-search-revamp/RESULT-CONTRACT.md.
_LEGACY_FIELDS = {"censys": {"http_title", "http_server"}}


def compose_queries(features: Dict[str, Any], max_signals: int = 3, seed: str = "") -> List[Dict[str, Any]]:
    """One search for each engine. General values such as a port only narrow a search for a technical value, they never start one."""
    limit = max(1, min(max_signals, 5))
    first_of_kind: Dict[str, Dict[str, Any]] = {}
    for item in features.get("ranked", []):
        if item.get("kind") in KIND_ORDER and item["kind"] not in HOST_KINDS and item.get("value"):
            first_of_kind.setdefault(item["kind"], item)
    ordered = sorted(first_of_kind.values(), key=lambda item: KIND_ORDER[item["kind"]])
    signal = lambda item: {"kind": item["kind"], "value": item["value"], "source": item.get("provider", ""), "sources": item.get("providers") or [item.get("provider", "")]}

    def choose(provider: str, kinds: Iterable[str]) -> List[Dict[str, Any]]:
        fits = lambda item: item["kind"] in kinds and re.fullmatch(_SEARCH_FORMATS.get((provider, item["kind"]), "(?s).+"), str(item["value"]))
        chosen = [item for item in ordered if fits(item)][:limit]
        return chosen if any(item["kind"] in TECHNICAL_KINDS for item in chosen) else []

    selected = [item for item in ordered][:limit]
    selected = selected if any(item["kind"] in TECHNICAL_KINDS for item in selected) else []
    own, own_type = _host(seed) if _host(seed)[1] == "ip" else (str(seed).strip().upper(), "asn") if re.fullmatch(r"(?i)AS\d{1,10}", str(seed).strip()) else ("", "")
    maps = {
        "shodan": {
            "certificate_sha256": "ssl.cert.fingerprint", "certificate_subject": "ssl.cert.subject.cn",
            "certificate_issuer": "ssl.cert.issuer.cn", "jarm": "ssl.jarm", "http_body_hash": "http.html_hash",
            "http_headers_hash": "http.headers_hash", "favicon_hash": "http.favicon.hash",
            "http_title": "http.title", "http_server": "http.server", "port": "port", "asn": "asn", "ip": "ip",
        },
        "censys": {
            "certificate_sha256": "cert.fingerprint_sha256", "certificate_subject": "cert.parsed.subject_dn",
            "certificate_issuer": "cert.parsed.issuer_dn", "jarm": "host.services.jarm.fingerprint",
            "http_title": "host.services.http.response.html_title", "http_server": "host.services.http.response.headers.server",
            "port": "host.services.port", "asn": "host.autonomous_system.asn", "ip": "host.ip",
        },
        "fofa": {
            "certificate_sha256": "cert", "certificate_subject": "cert.subject", "certificate_issuer": "cert.issuer",
            "jarm": "jarm", "ja3s": "tls.ja3s", "http_body_hash": "body_hash",
            "http_headers_hash": "header_hash", "favicon_hash": "icon_hash", "http_title": "title",
            "http_server": "server", "port": "port", "asn": "asn", "ip": "ip",
        },
        "netlas": {
            "certificate_sha256": "certificate.fingerprint_sha256", "certificate_subject": "certificate.subject_dn",
            "certificate_issuer": "certificate.issuer_dn", "jarm": "jarm", "ja3s": "ja3s",
            "favicon_sha256": "http.favicon.hash_sha256", "http_title": "http.title", "http_server": "http.headers.server",
            "port": "port", "asn": "whois.asn.number", "ip": "ip",
        },
        "silentpush": {
            "certificate_sha256": "ssl_sha256", "certificate_subject": "ssl_subject",
            "certificate_issuer": "ssl_issuer", "jarm": "jarm", "http_body_hash": "body_sha256",
            "favicon_hash": "favicon_murmur3", "http_title": "htmltitle", "http_server": "server",
            "port": "port", "asn": "asn", "ip": "ip",
        },
        "zoomeye": {
            "certificate_sha256": "ssl.cert.fingerprint", "certificate_subject": "ssl.cert.subject.cn",
            "certificate_issuer": "ssl.cert.issuer.cn", "jarm": "ssl.jarm",
            "favicon_hash": "iconhash", "http_title": "title", "http_server": "app",
            "port": "port", "asn": "asn", "ip": "ip",
        },
    }
    queries = []
    for provider, field_map in maps.items():
        clauses, signals = [], []
        old_fields = _LEGACY_FIELDS.get(provider, set())
        chosen = choose(provider, [kind for kind in field_map if kind not in old_fields])
        legacy = not chosen and bool(old_fields) and bool(chosen := choose(provider, field_map))
        only_seed = not selected and bool(own)
        for item in [{"kind": own_type, "value": own, "provider": "", "providers": []}] if only_seed else chosen:
            field = field_map.get(item["kind"])
            if not field:
                continue
            value = item["value"]
            kind = item["kind"]
            if provider == "shodan":
                if kind == "ip":
                    clauses.append(f"net:{value}")
                elif kind == "asn":
                    clean_asn = re.sub(r"(?i)^AS", "", str(value))
                    clauses.append(f"asn:AS{clean_asn}")
                elif kind == "port":
                    clauses.append(f"port:{value}")
                else:
                    clauses.append(f"{field}:{_quote(value)}")
            elif provider == "censys":
                if kind == "ip":
                    clauses.append(f"host.ip = {_quote(value)}")
                elif kind in {"port", "asn"}:
                    clean_val = re.sub(r"(?i)^AS", "", str(value)) if kind == "asn" else value
                    clauses.append(f"{field} = {clean_val}")
                else:
                    clauses.append(f"{field} : {_quote(value)}")
            elif provider == "fofa":
                clean_asn = re.sub(r"(?i)^AS", "", str(value)) if kind == "asn" else value
                clauses.append(f'{field}={_quote(clean_asn)}')
            elif provider == "netlas":
                if kind == "ip":
                    clauses.append(f"ip:{value}")
                elif kind in {"port", "asn"}:
                    clean_val = re.sub(r"(?i)^AS", "", str(value)) if kind == "asn" else value
                    clauses.append(f"{field}:{clean_val}")
                else:
                    clauses.append(f"{field}:{_quote(value)}")
            elif provider == "silentpush":
                clean_val = re.sub(r"(?i)^AS", "", str(value)) if kind == "asn" else value
                clauses.append(f"{field} = {_quote(clean_val) if not str(clean_val).isdigit() else clean_val}")
            elif provider == "zoomeye":
                if kind == "ip":
                    clauses.append(f'ip="{value}"')
                elif kind == "port":
                    clauses.append(f'port="{value}"')
                elif kind == "asn":
                    clean_asn = re.sub(r"(?i)^AS", "", str(value))
                    clauses.append(f'asn="{clean_asn}"')
                else:
                    clauses.append(f'{field}={_quote(value)}')
            else:
                clauses.append(f"{field}:{_quote(value)}")
            signals.append(signal(item))
        if clauses:
            joiner = " && " if provider in {"fofa", "zoomeye"} else " AND " if provider in {"netlas", "silentpush"} else " " if provider == "shodan" else " and "
            query = joiner.join(clauses)
            if provider == "silentpush":
                query += ' AND datasource = "webscan"'
            queries.append({
                "provider": provider,
                "query": query,
                "signals": signals,
                "mode": "seed_lookup" if only_seed else "compound_search",
                "automatic": not only_seed and not legacy,
                **({"notes": "Shows the seed itself. A run does not send it, because the seed lookup already asked for the seed."} if only_seed else {}),
                **({"compatibility": "legacy", "notes": "Uses field names of the old Censys search. The current Censys Platform does not know them, so MANTIS does not send this search."} if legacy else {}),
                "external_url": "" if legacy else _engine_search_url(provider, query),
            })
    driftnet_fields = {
        "jarm": "jarm", "ja4": "ja4", "ja4t": "ja4t", "favicon_hash": "favicon",
        "certificate_subject": "subject", "certificate_issuer": "issuer", "http_title": "title",
        "http_body_hash": "obj-sha1", "http_server": "protocol", "port": "port-tcp",
    }
    driftnet_signals = [signal(item) for item in choose("driftnet", driftnet_fields)]
    if driftnet_signals:
        clauses = [f'{driftnet_fields[item["kind"]]}:{_quote(item["value"])}' for item in driftnet_signals]
        queries.append({
            "provider": "driftnet", "query": " AND ".join(clauses), "signals": driftnet_signals,
            "mode": "passive_search", "automatic": True, "dataset": "protocols",
            "external_url": "",
        })
    validin_kinds = {
        "certificate_sha256": "cert_hash", "jarm": "jarm", "http_headers_hash": "header_hash",
        "favicon_md5": "fingerprint", "favicon_sha256": "fingerprint",
    }
    validin_signal = next((signal(item) for item in choose("validin", validin_kinds)), None)
    if validin_signal:
        pivot_kind = validin_kinds[validin_signal["kind"]]
        queries.append({
            "provider": "validin", "query": f'{pivot_kind}:{validin_signal["value"]}',
            "signals": [validin_signal], "automatic": True,
            "mode": "fingerprint_pivot", "pivot_kind": pivot_kind,
            "external_url": f"https://app.validin.com/search?q={urllib.parse.quote(validin_signal['value'])}",
        })
    # Etugen: Focus on exposed open directory (Trashpile) & leaked files
    ip_signal = {"kind": "ip", "value": own, "source": "", "sources": []} if own_type == "ip" and not selected else None
    if ip_signal:
        ip_val = str(ip_signal["value"])
        queries.append({
            "provider": "etugen",
            "query": ip_val,
            "signals": [ip_signal],
            "mode": "open_dir_host",
            "focus": "open_directory",
            "automatic": False,
            "notes": "Opens the exposed files of the seed at Etugen. A run does not send it.",
            "external_url": f"https://app.etugen.io/trashpile/host/{urllib.parse.quote(ip_val)}",
        })
    port_signal = next((item for item in selected if item["kind"] == "port" and str(item.get("value")) in {"8000", "8080", "8888"}), None)
    title_signal = next((item for item in selected if item["kind"] == "http_title"), None)
    if title_signal:
        t_val = str(title_signal["value"])
        if "phpmyadmin" in t_val.lower():
            queries.append({
                "provider": "etugen",
                "query": "title LIKE %phpMyAdmin%",
                "signals": [signal(title_signal)],
                "mode": "template_search", "automatic": False,
                "notes": "Etugen template: phpMyAdmin panels. It is not about the seed, so a run does not send it",
                "external_url": "https://app.etugen.io/search?q=" + urllib.parse.quote("title LIKE %phpMyAdmin%"),
            })
        elif "gophish" in t_val.lower():
            queries.append({
                "provider": "etugen",
                "query": "title LIKE %Gophish%",
                "signals": [signal(title_signal)],
                "mode": "template_search", "automatic": False,
                "notes": "Etugen template: Gophish phishing consoles. It is not about the seed, so a run does not send it",
                "external_url": "https://app.etugen.io/search?q=" + urllib.parse.quote("title LIKE %Gophish%"),
            })
        elif not ip_signal:
            queries.append({
                "provider": "etugen",
                "query": f'title LIKE "%{t_val}%"',
                "signals": [signal(title_signal)],
                "mode": "open_dir_search", "automatic": True,
                "focus": "open_directory",
                "notes": f"Search open directories for title '{t_val}'",
                "external_url": f"https://app.etugen.io/search?q={urllib.parse.quote(t_val)}",
            })
    if port_signal and str(port_signal["value"]) == "8000":
        queries.append({
            "provider": "etugen",
            "query": 'title LIKE "Index of%" AND port:8000',
            "signals": [signal(port_signal)],
            "mode": "template_search", "automatic": False,
            "focus": "open_directory",
            "notes": "Etugen template: Open directories on port 8000. It is not about the seed, so a run does not send it",
            "external_url": "https://app.etugen.io/search?q=" + urllib.parse.quote('title LIKE "Index of%" AND port:8000'),
        })
    if not ip_signal and not title_signal:
        etugen_signal = next((item for item in selected if item["kind"] in {
            "banner", "certificate_subject",
        }), None)
        if etugen_signal:
            sig_val = str(etugen_signal["value"])
            queries.append({
                "provider": "etugen",
                "query": sig_val,
                "signals": [signal(etugen_signal)],
                "mode": "open_dir_search", "automatic": True,
                "focus": "open_directory",
                "notes": "Search exposed open directories (Trashpile) for leaked files and paths",
                "external_url": f"https://app.etugen.io/search?q={urllib.parse.quote(sig_val)}",
            })
    return queries


def _nested_candidate_rows(value: Any, limit: int = 1000) -> List[Dict[str, Any]]:

    rows: List[Dict[str, Any]] = []



    def visit(item: Any) -> None:

        if len(rows) >= limit:

            return

        if isinstance(item, dict):

            if _candidate_identity(item)[0]:

                rows.append(item)

            for child in item.values():

                visit(child)

        elif isinstance(item, list):

            for child in item:

                visit(child)



    visit(value)

    return rows


def _candidate_rows(provider: str, result: Any) -> List[Dict[str, Any]]:

    if not isinstance(result, dict):

        return []

    normalized = result.get("normalized") if isinstance(result.get("normalized"), dict) else result

    if provider == "shodan":

        return [row for row in normalized.get("matches", []) if isinstance(row, dict)]

    if provider == "censys":

        rows = []

        for item in normalized.get("hits", []):

            if not isinstance(item, dict):

                continue

            asset = item.get("host") or item.get("web_property") or item.get("certificate") or item

            if isinstance(asset, dict):

                rows.append(asset)

        return rows

    if provider == "fofa":

        return [row for row in normalized.get("records", []) if isinstance(row, dict)]

    if provider in {"netlas", "zoomeye"} and isinstance(normalized.get("records"), list):

        return [row for row in normalized.get("records", []) if isinstance(row, dict)]

    if provider in {"silentpush", "driftnet", "validin", "etugen", "zoomeye"}:

        return _nested_candidate_rows(normalized)

    return []


def _candidate_identity(row: Dict[str, Any]) -> Tuple[str, str]:

    target_type = str(row.get("target_type") or row.get("type") or "").lower()

    paths = ["ip", "host.ip", "address", "domain", "hostname", "host"]

    if target_type in {"ip", "domain"}:

        paths.insert(0, "target")

    for path in paths:

        value: Any = row

        for part in path.split("."):

            value = value.get(part) if isinstance(value, dict) else None

        if value:

            text = str(value).strip()

            try:

                return str(ipaddress.ip_address(text)), "ip"

            except ValueError:

                if DOMAIN_RE.fullmatch(text):

                    return text.lower(), "domain"

    blob = _json(row)

    ip_match = IP_RE.search(blob)

    if ip_match:

        return ip_match.group(0), "ip"

    domain_match = DOMAIN_RE.search(blob)

    if domain_match:

        return domain_match.group(0).lower(), "domain"

    return "", "unknown"


def _candidate_host(row: Dict[str, Any]) -> Tuple[str, str]:
    """The host that a record names in a field for hosts. Addresses in titles, links or banners do not count."""
    for path in ("ip", "ip_str", "host.ip", "address", "domain", "hostname", "host"):
        value: Any = row
        for part in path.split("."):
            value = value.get(part) if isinstance(value, dict) else None
        if isinstance(value, str) and _host(value)[0]:
            return _host(value)
    return next(iter(_dns_hosts(row, "pivots" if row.get("value_type") else "")), ("", ""))


def _relationship_rows(provider: str, result: Any, limit: int = 1000) -> List[Dict[str, Any]]:
    if provider in {"shodan", "censys", "fofa", "netlas", "zoomeye"}:
        return _candidate_rows(provider, result)[:limit]
    rows: List[Dict[str, Any]] = []

    def visit(node: Any) -> None:
        if isinstance(node, list):
            for child in node:
                visit(child)
        elif isinstance(node, dict) and len(rows) < limit:
            if _candidate_host(node)[0]:
                rows.append(node)
                return
            for key, child in node.items():
                if str(key).lower() not in _NOT_OBSERVED:
                    visit(child)
    visit(result.get("normalized") if isinstance(result.get("normalized"), dict) else result)
    return rows


def correlate(seed: str, expansion_results: Dict[str, Any], query_specs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Hosts that the engines returned, and which searched values their records show. No score: the number of matches is no measure of affiliation."""
    own = _host(seed)[0] or str(seed).strip().lower()
    signals = {item["provider"]: item.get("signals", []) for item in reversed(query_specs) if item.get("automatic", True)}
    merged: Dict[str, Dict[str, Any]] = {}
    for provider, result in expansion_results.items():
        if not isinstance(result, dict) or result.get("error"):
            continue
        for row in _relationship_rows(provider, result):
            value, value_type = _candidate_host(row)
            if not value or value == own:
                continue
            shown: Dict[Tuple[str, str], Dict[str, Any]] = {}
            networks = _observe(provider, row, shown)
            origins = [origin for item in shown.values() for origin in item["origins"].values()]
            item = merged.setdefault(value, {"value": value, "value_type": value_type, "providers": [], "evidence": {}, "networks": set(), "first": set(), "last": set()})
            item["networks"].update(networks)
            item["first"].update(o["first_seen"] for o in origins if o["first_seen"])
            item["last"].update(o["last_seen"] for o in origins if o["last_seen"])
            if provider not in item["providers"]:
                item["providers"].append(provider)
            for signal in signals.get(provider, []):
                kind, text = signal["kind"], str(signal["value"])
                match = shown.get((kind, text.lower()))
                in_record = bool(match) or str(row.get("key") or "").lower() == text.lower()
                where = next(iter(match["origins"].values())) if match else {}
                evidence = {
                    "kind": kind, "value": signal["value"], "provider": provider, "source": signal.get("source", ""), "role": "technical" if kind in TECHNICAL_KINDS else "context",
                    "matched": in_record, "classification": _classify(provider, kind) if in_record else "inferred", "verification_status": "value_in_record" if in_record else "value_not_in_record",
                    "field": where.get("field"), "first_seen": where.get("first_seen"), "last_seen": where.get("last_seen"),
                }
                known = item["evidence"].get((provider, kind, text.lower()))
                if not known or in_record and (not known["matched"] or (evidence["last_seen"] or "") > (known["last_seen"] or "")):
                    item["evidence"][(provider, kind, text.lower())] = evidence
    output = []
    for item in merged.values():
        evidence = sorted(item["evidence"].values(), key=lambda e: (not e["matched"], KIND_ORDER.get(e["kind"], 99), e["provider"]))
        matched = [e for e in evidence if e["matched"]]
        technical = [e for e in matched if e["role"] == "technical"]
        shared = shared_context(item["value"], sorted(item["networks"]))
        first_seen, last_seen = min(item["first"], default=None), max(item["last"], default=None)
        relationship = "same_technical_value" if technical else "same_context_only" if matched else "search_result_only"
        limits = {"same_technical_value": ["shared_value"], "same_context_only": ["context_only"], "search_result_only": ["search_result_only"]}[relationship]
        output.append({
            "value": item["value"], "value_type": item["value_type"], "relationship": relationship,
            "classification": (technical or matched)[0]["classification"] if matched else "inferred", "verification_status": "value_in_record" if matched else "value_not_in_record",
            "providers": item["providers"], "evidence": evidence, "first_seen": first_seen, "last_seen": last_seen,
            "shared": shared, "limitations": limits + _common_limits(shared, first_seen or last_seen, item["providers"]),
        })
    order = {"same_technical_value": 0, "same_context_only": 1, "search_result_only": 2}
    return sorted(output, key=lambda row: (order[row["relationship"]], row["value"]))[:500]


def build_graph(seed: str, candidates: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Seed, searched values and hosts. A line says what a record shows, and has no weight."""
    nodes = [{"id": f"seed:{seed}", "label": seed, "type": "seed"}]
    edges, signal_nodes = [], set()
    for candidate in candidates[:200]:
        candidate_id = f"candidate:{candidate['value']}"
        nodes.append({"id": candidate_id, "label": candidate["value"], "type": candidate["value_type"], "classification": candidate["classification"]})
        for evidence in candidate.get("evidence", []):
            signal_key = hashlib.sha1(f"{evidence.get('kind')}:{evidence.get('value')}".encode()).hexdigest()[:16]
            signal_id = f"signal:{signal_key}"
            if signal_id not in signal_nodes:
                signal_nodes.add(signal_id)
                nodes.append({"id": signal_id, "label": str(evidence.get("value")), "type": evidence.get("kind")})
                edges.append({"source": f"seed:{seed}", "target": signal_id, "relation": "seed_observation", "provider": evidence.get("source", "")})
            edges.append({"source": candidate_id, "target": signal_id, "relation": "value_in_record" if evidence.get("matched") else "returned_by_search", "provider": evidence.get("provider", "")})
    return {"nodes": nodes, "edges": edges}


def match_signature_packs(features: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Packs whose values the seed shows. A hash must be equal, a text may be part of a longer one."""
    available: Dict[str, List[str]] = defaultdict(list)
    for item in features.get("ranked", []):
        available[item["kind"]].append(str(item["value"]).lower())
    exact = {"certificate_sha256", "ja4x", "ja4", "ja4t", "ja3s", "jarm", "http_body_hash", "http_headers_hash", "favicon_hash", "favicon_md5", "favicon_sha256", "port", "asn"}
    matches = []
    for pack in list_signature_packs(enabled_only=True):
        evidence = []
        for kind, values in pack["signals"].items():
            for expected in values if isinstance(values, list) else [values]:
                low = str(expected).lower()
                if any(low == seen or kind not in exact and low in seen for seen in available.get(kind, [])):
                    evidence.append({"kind": kind, "value": expected})
        if len(evidence) >= pack["minimum_matches"]:
            matches.append({**pack, "matched_evidence": evidence, "classification": "inferred", "verification_status": "not_verified", "limitations": ["shared_value"]})
    return matches


def _expansion_plan(query_specs: List[Dict[str, Any]], keys: Dict[str, str], providers: List[str] | None) -> Dict[str, Dict[str, Any]]:
    """The searches that a run sends: at most one for each engine with a key. The preview counts the same list."""
    allowed, plan = set(providers or DEFAULT_EXPANSION_PROVIDERS), {}
    for spec in query_specs:
        if spec.get("automatic", True) and spec["provider"] in allowed and spec["provider"] in EXPANSION_PROVIDERS and keys.get(f"{spec['provider']}_key"):
            plan.setdefault(spec["provider"], spec)
    return plan


def _execute_expansion(query_specs: List[Dict[str, Any]], keys: Dict[str, str], providers: List[str]) -> Dict[str, Any]:

    import intel_query





    calls = {}

    for provider, spec in _expansion_plan(query_specs, keys, providers).items():
        query = spec["query"]
        if provider == "shodan":

            calls[provider] = lambda q=query: intel_query.query_shodan_search(q, keys["shodan_key"], query_type="shodan_query")

        elif provider == "censys":

            calls[provider] = lambda q=query: intel_query.query_censys_search(q, keys["censys_key"], query_type="censys_query", page_size=100)

        elif provider == "fofa":

            calls[provider] = lambda q=query: intel_query.query_fofa(q, keys["fofa_key"], query_type="fofa_query", size=100)

        elif provider == "netlas" and hasattr(intel_query, "query_netlas_search"):

            calls[provider] = lambda q=query: intel_query.query_netlas_search(q, keys["netlas_key"], size=100)

        elif provider == "silentpush":

            calls[provider] = lambda q=query: intel_query.query_silent_push_scan_data(q, keys["silentpush_key"], limit=100, query_type="spql")

        elif provider == "driftnet":

            calls[provider] = lambda q=query, s=spec: intel_query.query_driftnet_dataset(

                s.get("dataset", "protocols"), api_key=keys["driftnet_key"], expression=q,

            )

        elif provider == "validin":

            calls[provider] = lambda s=spec: intel_query.query_validin_fingerprint(

                s["signals"][0]["value"], s.get("pivot_kind", "fingerprint"), keys["validin_key"], limit=100,

            )

        elif provider == "etugen":

            calls[provider] = lambda q=query: intel_query.query_etugen_open_dir(q, keys["etugen_key"])
        elif provider == "zoomeye":
            calls[provider] = lambda q=query: intel_query.query_zoomeye_search(q, keys.get("zoomeye_key", ""), pagesize=100)

    results = {}

    with ThreadPoolExecutor(max_workers=min(4, max(1, len(calls)))) as executor:

        futures = {executor.submit(intel_query._for_caller(call)): provider for provider, call in calls.items()}

        for future in as_completed(futures):

            provider = futures[future]

            try:

                results[provider] = future.result()

            except Exception as exc:

                results[provider] = {"error": intel_query._failure(exc, EXPANSION_PROVIDERS[provider]["label"])}

    return results


def provider_readiness(keys: Dict[str, str] | None = None, server_only: bool = False) -> Dict[str, Any]:

    active_keys = environment_keys() if server_only else (keys or {})

    providers = []

    for provider, metadata in EXPANSION_PROVIDERS.items():

        configured = bool(active_keys.get(f"{provider}_key"))

        providers.append({"id": provider, **metadata, "configured": configured, "seed_lookup": any(provider in known for known in SEED_REQUESTS.values())})

    return {"providers": providers, "server_only": server_only}





# The most requests that one seed lookup sends to a provider, by type of seed. Measured with mocked answers, see test_infra_search_evidence.py.
SEED_REQUESTS = {
    "ip": {"virustotal": 3, "silentpush": 1, "driftnet": 3, "shodan": 1, "censys": 1, "fofa": 2, "validin": 2, "etugen": 2, "urlscan": 1, "greynoise": 1, "ripe": 3, "netlas": 1},
    "domain": {"virustotal": 2, "silentpush": 1, "driftnet": 3, "shodan": 2, "censys": 1, "fofa": 2, "validin": 2, "etugen": 2, "urlscan": 1, "crtsh": 2, "netlas": 1},
    "cidr": {"driftnet": 1, "shodan": 1, "censys": 1, "fofa": 2, "validin": 2, "netlas": 1},
    "asn": {"driftnet": 1, "shodan": 1, "censys": 1, "fofa": 2, "etugen": 1, "urlscan": 1, "ripe": 3, "netlas": 1},
    "keyword": {"silentpush": 2, "driftnet": 1, "shodan": 1, "censys": 1, "fofa": 2, "validin": 1, "etugen": 1, "urlscan": 1, "netlas": 1},
}
_ENGINE_REQUESTS = {"fofa": 2}  # a second request follows when FOFA refuses optional fields. All other engines get one
_KEYLESS = {"greynoise", "ripe", "crtsh"}
_SEED_KEYS = ("silentpush", "driftnet", "shodan", "censys", "etugen", "pulsedive", "fofa", "validin", "ha", "abuseipdb", "urlscan", "dnsdumpster", "greynoise", "netlas", "vt")
_PREVIEWED: Dict[str, Any] = {}  # complete answers of a preview, for the run that follows it. Kept in memory only
_PREVIEW_SECONDS = 600


def _seed_type(seed: str) -> str:
    text = str(seed or "").strip()
    host, kind = _host(text)
    if host:
        return kind
    if re.fullmatch(r"(?i)AS\d{1,10}", text):
        return "asn"
    try:
        return "cidr" if "/" in text and ipaddress.ip_network(text, strict=False) else "keyword"
    except ValueError:
        return "keyword"


def _seed_requests(seed_type: str, sources: Iterable[str], keys: Dict[str, str]) -> int:
    known = SEED_REQUESTS.get(seed_type, {})
    return sum(known.get(name, 0) for name in set(sources) if name in _KEYLESS or keys.get("vt_key" if name == "virustotal" else f"{name}_key"))


def _engine_requests(engines: Iterable[str]) -> int:
    return sum(_ENGINE_REQUESTS.get(name, 1) for name in engines)


def _seed_lookup(seed: str, keys: Dict[str, str], sources: List[str], keep: bool) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """The answers about the seed, and what they cost. A run takes over what the preview of the same analyst with the same keys has just loaded, once."""
    import intel_query
    memory = f"{intel_query._key_owner(_json(keys))}:{seed.lower()}"
    ready = {} if keep else intel_query._store_get(_PREVIEWED, memory) or {}
    if not keep:
        _PREVIEWED.pop(memory, None)
    reused = {name: answer for name, answer in ready.get("answers", {}).items() if name in sources}
    ask = [name for name in sources if name not in reused]
    results = dict(ready.get("about", {}))
    if ask:
        results = intel_query.do_infra_intel(seed, sources=ask, compact=True, **{f"{name}_key": keys.get(f"{name}_key", "") for name in _SEED_KEYS})
    seed_type = results.get("infra_query_type") or _seed_type(seed)
    results = {**results, **reused}
    if keep:
        answers = {name: answer for name, answer in results.items() if isinstance(answer, dict) and _settled(_provider_state(answer, keys))}
        ready = {"answers": answers, "about": {key: results.get(key) for key in ("indicator", "type", "infra_query_type") if key in results}}
        intel_query._store_set(_PREVIEWED, memory, ready, _PREVIEW_SECONDS)
    return results, {"type": seed_type, "requests": _seed_requests(seed_type, ask, keys), "reused": sorted(reused), "preview": ready}


_REQUEST_HOSTS = {"virustotal.com": "virustotal", "silentpush.com": "silentpush", "driftnet.io": "driftnet", "shodan.io": "shodan", "censys.io": "censys", "fofa.info": "fofa", "zoomeye.ai": "zoomeye", "zoomeye.org": "zoomeye",
                  "validin.com": "validin", "etugen.io": "etugen", "urlscan.io": "urlscan", "greynoise.io": "greynoise", "ripe.net": "ripe", "crt.sh": "crtsh", "netlas.io": "netlas"}
_NOT_ASKED = {"not_configured", "not_applicable", "unsupported", "no_query"}


def _count_requests(rows: List[Dict[str, Any]], log: List[Dict[str, Any]] | None, reused: Iterable[str] = ()) -> None:
    """Adds to each source what was sent for it. None means that MANTIS could not measure it, never zero."""
    sent = defaultdict(list)
    for entry in log or []:
        sent[next((name for host, name in _REQUEST_HOSTS.items() if entry["host"] == host or entry["host"].endswith("." + host)), entry["host"])].append(entry)
    for row in rows:
        mine, row["from_preview"] = sent[row["provider"]], row["provider"] in set(reused)
        answered = row["status"] in {"complete", "partial", "no_records"}
        silent = answered and not mine and not row["cached"] and not row["from_preview"]  # an answer without a request and without a mark
        row["requests"] = None if log is None or row["status"] == "planned" or silent else {
            "attempted": len(mine), "succeeded": sum(e["ok"] for e in mine), "failed": sum(not e["ok"] for e in mine), "retried": len(mine) - len({e["same"] for e in mine})}


def _sent_by_source(rows: List[Dict[str, Any]]) -> Dict[str, int]:
    return {row["provider"]: row["requests"]["attempted"] for row in rows if row.get("phase") == "seed" and isinstance(row.get("requests"), dict) and row["requests"].get("attempted")}


def _add_lookup_requests(rows: List[Dict[str, Any]], sent: Dict[str, int]) -> None:
    """Requests of the earlier lookup belong to the same source, so that the sources add up to the total."""
    for row in rows:
        if row.get("phase") == "seed" and sent.get(row["provider"]):
            row["requests_lookup"] = sent[row["provider"]]


def _actual_requests(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Sum over all sources. HTTP requests say nothing about credits, so those stay unknown."""
    asked = [row for row in rows if row["status"] not in _NOT_ASKED | {"planned"} and row["provider"] != "offensive_ai_intel"]
    known = [row["requests"] for row in asked if row["requests"] is not None]
    total = lambda name: sum(item[name] for item in known) if known or not asked else None
    return {**{name: total(name) for name in ("attempted", "succeeded", "failed", "retried")}, "answers_from_cache": sum(row["cached"] is True and not row["from_preview"] for row in asked),
            "answers_from_preview": sum(row["from_preview"] for row in asked), "not_measured": sorted({row["provider"] for row in asked if row["requests"] is None}), "provider_credits": None}


def _seed_records(answer: Dict[str, Any], status: str, provider: str = "", seed_type: str = "") -> int | None:
    """Records about the seed itself. None when the answer has nothing to count. General context, such as all prefixes of an AS, is no record of an address."""
    body = answer.get("normalized") if isinstance(answer.get("normalized"), dict) else answer
    if status == "no_records":
        return 0
    if status not in {"complete", "partial"}:
        return None
    if provider == "ripe":
        about = [body.get("whois"), body.get("announced_prefixes") if seed_type == "asn" else [{}] if body.get("prefix") or body.get("asns") else []]
        return sum(len(rows) for rows in about if isinstance(rows, list))
    if provider in {"virustotal", "greynoise"} or provider == "silentpush" and isinstance(body.get("enrichment"), dict):
        return 1  # one record about the seed
    if provider == "urlscan" and isinstance(body.get("scans"), list):
        return len([row for row in body["scans"] if not _other_scan(row)])
    if provider == "etugen":
        return sum(len(body[name]) for name in ("hosts", "services", "dns", "registrations") if isinstance(body.get(name), list)) + bool(body.get("exposure"))
    lists = [value for name, value in body.items() if name not in _NOT_OBSERVED and isinstance(value, list) and any(isinstance(row, dict) for row in value)]
    return sum(len(value) for value in lists) if lists else None


def _other_scan(row: Any) -> bool:
    """A scan of another page that only loaded something from the seed."""
    return not isinstance(row, dict) or bool(row.get("restricted")) or row.get("match_kind") in {"contacted", "restricted"}


def _organizations(seed_type: str, results: Dict[str, Any], seed: str = "") -> List[Dict[str, Any]] | None:
    """Who operates the network of an address, range or AS, as the providers state it about the seed itself. None when nobody says so."""
    names: Dict[str, Dict[str, Any]] = {}
    for provider, answer in results.items() if seed_type in {"ip", "cidr", "asn"} else ():
        if not isinstance(answer, dict) or answer.get("error"):
            continue
        body = answer.get("normalized") if isinstance(answer.get("normalized"), dict) else answer
        places = [body, *(body[key] for key in ("autonomous_system", "network", "asn", "as", "asn_overview") if isinstance(body.get(key), dict))]
        stated = next((text for key in ("organization", "org", "holder", "as_name", "asname", "asn_name", "as_owner", "network_name", "isp", "name") for place in places
                       if (key != "name" or place is not body) and isinstance(place.get(key), str) and (text := place[key].strip()[:120]) and text.lower() not in {"unknown", "n/a", "none", "-"}), "")
        stated = stated or next(iter(infra_intelligence.operators(seed, str(provider).lower(), answer)), "")
        if stated:
            names.setdefault(stated.lower(), {"name": stated, "sources": []})["sources"].append(str(provider))
    return sorted(names.values(), key=lambda row: (-len(row["sources"]), row["name"])) or None


def _seed_coverage(results: Dict[str, Any], keys: Dict[str, str]) -> List[Dict[str, Any]]:
    rows = [{"provider": name, "phase": "seed", **_provider_state(answer, keys), "collected_at": answer.get("collected_at"), "cached": answer.get("cached")}
            for name, answer in results.items() if isinstance(answer, dict)]
    for row in rows:
        answer = results[row["provider"]]
        row["records"] = _seed_records(answer, row["status"], row["provider"], results.get("infra_query_type") or "")
        others = sum(map(_other_scan, answer["scans"])) if row["provider"] == "urlscan" and isinstance(answer.get("scans"), list) else 0
        if others:
            row["records_other"] = others
    rows += [{"provider": item.get("source", ""), "phase": "seed", "status": "not_configured" if item.get("reason") == "api_key_required" else "not_applicable" if any(item.get("source") in known for known in SEED_REQUESTS.values()) else "unsupported", "collected_at": None, "cached": None}
             for item in results.get("not_queried") or [] if isinstance(item, dict)]
    return sorted(rows, key=lambda row: row["provider"])


def _expansion_coverage(specs: List[Dict[str, Any]], keys: Dict[str, str], providers: List[str], answers: Dict[str, Any] | None) -> List[Dict[str, Any]]:
    plan, usable, rows = _expansion_plan(specs, keys, providers), {s["provider"] for s in specs if s.get("automatic", True)}, []
    for name in EXPANSION_PROVIDERS:
        if name not in providers:
            continue
        answer = (answers or {}).get(name)
        state = _provider_state(answer, keys) if name in (answers or {}) else {"status": "planned" if name in plan else "not_configured" if not keys.get(f"{name}_key") else "no_query" if name not in usable else "error"}
        if state["status"] == "no_query":  # says why a selected engine gets no search, so that the number of engines and of searches can be compared
            mine = [s for s in specs if s["provider"] == name]
            state["reason"] = "legacy_fields" if any(s.get("compatibility") == "legacy" for s in mine) else "manual_only" if mine else "no_value"
        row = {"provider": name, "phase": "expansion", **state, "collected_at": answer.get("collected_at") if isinstance(answer, dict) else None, "cached": answer.get("cached") if isinstance(answer, dict) else None}
        if isinstance(answer, dict) and not answer.get("error"):
            row["records"] = len(_relationship_rows(name, answer))
        rows.append(row)
    return rows


def _result_status(coverage: List[Dict[str, Any]], has_data: bool) -> str:
    """complete, partial, empty, restricted or failed. A provider without a key was never asked, so it changes nothing here."""
    asked = [row["status"] for row in coverage if row["status"] in {"complete", "partial", "no_records"} | _FAILED]
    problems = [status for status in asked if status in {"partial"} | _FAILED]
    if asked and all(status in _FAILED for status in asked):
        return "restricted" if set(asked) <= _REFUSED else "failed"
    return "partial" if problems else "complete" if has_data else "empty"


def _seed_times(own: str, ranked: List[Dict[str, Any]]) -> Dict[str, Any]:
    """The oldest and newest time that a provider states for the seed itself. Times of certificates describe the certificate and do not count."""
    origins = [origin for row in ranked if not row["kind"].startswith("certificate_") for origin in row.get("provenance") or []
               if origin.get("subject") in (None, own) and origin.get("relation") != "certificate_name" and (row["role"] != "host" or row["value"] == own)]
    return {"first_seen": min(filter(None, (origin["first_seen"] for origin in origins)), default=None), "last_seen": max(filter(None, (origin["last_seen"] for origin in origins)), default=None)}


def _seed_overview(seed: str, lookup: Dict[str, Any], results: Dict[str, Any], features: Dict[str, Any]) -> Dict[str, Any]:
    own = _host(seed)[0] or str(seed).strip()

    record = next((row for row in features["ranked"] if row["role"] == "host" and row["value"] == own), {})
    shared = shared_context(own)
    noise = results.get("greynoise") if isinstance(results.get("greynoise"), dict) else {}
    if shared["status"] == "unknown" and noise.get("riot") is True:
        shared = {"status": "possibly_shared", "category": "common_business_service", "basis": "GreyNoise lists this address as a common business service"}
    if shared["status"] == "unknown" and record:
        shared = record["shared"]
    roles = [row["role"] for row in features["ranked"]]
    return {"value": own, "type": lookup["type"], "organizations": _organizations(lookup["type"], results, own), "sources": record.get("providers") or [], "shared": shared, **_seed_times(own, features["ranked"]),
            "observations": {role: roles.count(role) for role in ("technical", "context", "host")}}


def _add_published_context(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Local AOF records for the hosts, then every source and what it allows."""
    try:
        import offensive_ai_intel
        correlation = offensive_ai_intel.bulk_lookup([row["value"] for row in rows])
        current, former = ({item["indicator"]: item.get("records", []) for item in correlation.get(name, [])} for name in ("matches", "historical_matches"))
    except Exception:
        correlation, current, former = {"provider": "Offensive AI Intelligence", "checked": 0, "matched": 0, "matches": []}, {}, {}
    for row in rows:
        row["offensive_ai_intel"], row["offensive_ai_intel_history"] = current.get(row["value"], []), former.get(row["value"], [])
        row["published_observation"] = bool(row["offensive_ai_intel"])
        row["publication_status"] = "previously-known" if row["published_observation"] else "no-longer-listed" if row["offensive_ai_intel_history"] else "not-published"
        row["sources"] = candidate_sources(row)
        row["permissions"] = _permissions(row["sources"])
    return correlation


def preview_hunt(seed: str, keys: Dict[str, str] | None = None, providers: List[str] | None = None,
                 source_ids: List[str] | None = None, max_signals: int = 3, owner: str = "") -> Dict[str, Any]:
    init_db()
    started, seed = _utcnow(), str(seed or "").strip()
    if not seed:
        raise HuntInputError("Hunt seed is required")
    keys, selected, sources = keys or {}, providers or DEFAULT_EXPANSION_PROVIDERS, source_ids or DEFAULT_SEED_SOURCES
    with http_defaults.recorded() as log:
        results, lookup = _seed_lookup(seed, keys, sources, keep=True)
    features = extract_features(results)
    specs = compose_queries(features, max_signals=max_signals, seed=seed)
    hosts = seed_associated_hosts(seed, features)
    _add_published_context(hosts)
    seed_coverage = _seed_coverage(results, keys)
    _count_requests(seed_coverage, log)
    lookup["preview"]["requests"] = {"seed_max": lookup["requests"], "actual": _actual_requests(seed_coverage)}  # a run that takes over these answers states them too
    lookup["preview"]["sent"] = _sent_by_source(seed_coverage)
    plan = _expansion_plan(specs, keys, selected)
    again = [row["provider"] for row in seed_coverage if row["status"] in _FAILED | {"partial"} and not _settled(row)]
    result = {
        "contract": CONTRACT, "preview": True, "status": _result_status(seed_coverage, bool(features["ranked"])), "seed": seed,
        "seed_overview": _seed_overview(seed, lookup, results, features), "features": features, "intelligence": infra_intelligence.build(seed, results, _permissions), "associated_hosts": hosts,
        "queries": [item for item in specs if item["provider"] in selected],
        "signature_matches": match_signature_packs(features),
        "provider_readiness": provider_readiness(keys)["providers"],
        "coverage": seed_coverage + _expansion_coverage(specs, keys, selected, None),
        "persistence": None,
        # A run asks the engines once each, and the seed sources that did not answer completely again.
        "estimated_calls": _engine_requests(plan) + _seed_requests(lookup["type"], again, keys),
        "requests": {"seed_max": lookup["requests"], "expansion_max": _engine_requests(plan), "per_candidate": 0, "reused_from_preview": [], "actual": _actual_requests(seed_coverage)},
        "seed_sources": [row["provider"] for row in seed_coverage if row["status"] not in _NOT_ASKED],
        "limitation_texts": LIMITATIONS,
    }
    if owner or not _shared_server():
        summary = {"seed": seed, "feature_count": features["count"], "query_count": len(result["queries"]), "candidate_count": None, "associated_host_count": len(hosts), "status": result["status"], "requests": result["requests"]}
        with _DB_LOCK, _connect() as conn:
            _keep_investigation(conn, result, summary, lookup["type"], owner, started)
    return result


def run_hunt(seed: str, keys: Dict[str, str] | None = None, providers: List[str] | None = None,
             source_ids: List[str] | None = None, hunt_id: int | None = None,
             max_signals: int = 3, owner: str = "") -> Dict[str, Any]:
    init_db()
    seed = str(seed or "").strip()
    if not seed:
        raise HuntInputError("Hunt seed is required")
    keys = keys or {}
    providers = providers or DEFAULT_EXPANSION_PROVIDERS
    source_ids = source_ids or DEFAULT_SEED_SOURCES
    started = _utcnow()
    # A run belongs to the analyst who asked. Without a known person, a Team Server saves only the runs of saved hunts.
    run_id, keep = None, bool(hunt_id or owner or not _shared_server())
    if hunt_id:
        with _DB_LOCK, _connect() as conn:
            run_id = int(conn.execute("INSERT INTO infra_hunt_runs (hunt_id, seed, status, started_at, owner_id) VALUES (?, ?, 'running', ?, ?)", (hunt_id, seed, started, owner)).lastrowid)

    try:
        with http_defaults.recorded() as seed_log:
            seed_results, lookup = _seed_lookup(seed, keys, source_ids, keep=False)
        features = extract_features(seed_results)
        query_specs = compose_queries(features, max_signals=max_signals, seed=seed)
        with http_defaults.recorded() as engine_log:
            expansions = _execute_expansion(query_specs, keys, providers)
        candidates = correlate(seed, expansions, query_specs)
        hosts = seed_associated_hosts(seed, features)
        correlation = _add_published_context(candidates + hosts)
        named = {row["value"] for row in hosts}
        for candidate in candidates:
            candidate["also_seed_associated"] = candidate["value"] in named
        signature_matches = match_signature_packs(features)
        graph = build_graph(seed, candidates)
        seed_coverage, engine_coverage = _seed_coverage(seed_results, keys), _expansion_coverage(query_specs, keys, providers, expansions)
        _count_requests(seed_coverage, seed_log, lookup["reused"])
        _count_requests(engine_coverage, engine_log)
        _add_lookup_requests(seed_coverage, lookup["preview"].get("sent") or {})
        coverage = seed_coverage + engine_coverage
        status = _result_status(coverage, bool(features["ranked"] or candidates))
        relationships = [row["relationship"] for row in candidates]
        requests = {"seed_max": lookup["requests"], "expansion_max": _engine_requests(expansions), "per_candidate": 0, "reused_from_preview": lookup["reused"], "actual": _actual_requests(coverage),
                    "preview": lookup["preview"].get("requests")}
        summary = {
            "run_id": run_id,
            "seed": seed,
            "feature_count": features["count"],
            "query_count": len(query_specs),
            "candidate_count": len(candidates),
            "relationships": {name: relationships.count(name) for name in ("same_technical_value", "same_context_only", "search_result_only")},
            "associated_host_count": len(hosts),
            "status": status,
            "new_candidate_count": None,
            "new_candidates": [],
            "signature_matches": [item["name"] for item in signature_matches],
            "providers_queried": sorted(expansions),
            "requests": requests,
        }
        result = {
            "contract": CONTRACT,
            "status": status,
            "seed": seed,
            "summary": summary,
            "seed_overview": _seed_overview(seed, lookup, seed_results, features),
            "features": features,
            "intelligence": infra_intelligence.build(seed, seed_results, _permissions),
            "queries": query_specs,
            "candidates": candidates,
            "associated_hosts": hosts,
            "coverage": coverage,
            "requests": requests,
            "limitation_texts": LIMITATIONS,
            "offensive_ai_intel": correlation,
            "graph": graph,
            "signature_matches": signature_matches,
            "provider_results": {name: _provider_state(answer, keys) for name, answer in expansions.items()},
            "seed_sources": [row["provider"] for row in coverage if row["phase"] == "seed" and row["status"] not in _NOT_ASKED],
        }
        finished = _utcnow()
        if not keep:
            result["persistence"] = None
            return result
        with _DB_LOCK, _connect() as conn:
            withheld = _stored_result(result)["persistence"]["withheld"] if hunt_id else {}
            if hunt_id:
                past = conn.execute("SELECT summary_json FROM infra_hunt_runs WHERE hunt_id=? AND id<>? AND status='complete'", (hunt_id, run_id)).fetchall()
                known = {row["value"] for row in conn.execute("SELECT c.value FROM infra_hunt_candidates c JOIN infra_hunt_runs r ON r.id=c.run_id WHERE r.hunt_id=? AND r.id<>?", (hunt_id, run_id))}
                # Hosts that could not be saved cannot be compared, so the number is unknown then.
                if not withheld["candidates"] and not any(_loads(row["summary_json"], {}).get("withheld_candidates") for row in past):
                    fresh = [row["value"] for row in candidates if row["value"] not in known]
                    summary.update(new_candidate_count=len(fresh), new_candidates=fresh[:100])
            stored = _keep_investigation(conn, result, summary, lookup["type"], owner, started, run_id)
            run_id, kept = summary["run_id"], {row["value"] for row in stored["candidates"]}
            conn.executemany(
                """INSERT OR REPLACE INTO infra_hunt_candidates
                   (run_id, value, value_type, score, confidence, providers_json, evidence_json, first_seen, last_seen, raw_json)
                   VALUES (?, ?, ?, 0, 'not_scored', ?, ?, ?, ?, '{}')""",
                [(run_id, row["value"], row["value_type"], _json(row["providers"]), _json(row["evidence"]), row["first_seen"] or "", row["last_seen"] or "") for row in candidates if row["value"] in kept],
            )
            if hunt_id:
                interval = conn.execute("SELECT interval_minutes FROM infra_hunts WHERE id=?", (hunt_id,)).fetchone()
                minutes = max(15, int(interval["interval_minutes"] if interval else 1440))
                next_run = (datetime.now(timezone.utc) + timedelta(minutes=minutes)).replace(microsecond=0).isoformat()
                conn.execute(
                    """UPDATE infra_hunts SET last_run_at=?, next_run_at=?, last_status='complete',
                       last_error='', updated_at=? WHERE id=?""",
                    (finished, next_run, finished, hunt_id),
                )
        return result
    except Exception:
        if not hunt_id:  # the lookup before it stays in the history as it was
            raise
        finished = _utcnow()
        with _DB_LOCK, _connect() as conn:
            conn.execute(
                "UPDATE infra_hunt_runs SET status='failed', finished_at=?, error=? WHERE id=?",
                (finished, HUNT_FAILED, run_id),
            )
            if hunt_id:
                conn.execute(
                    "UPDATE infra_hunts SET last_run_at=?, last_status='failed', last_error=?, updated_at=? WHERE id=?",
                    (finished, HUNT_FAILED, finished, hunt_id),
                )
        raise


def _hunt_row(row: sqlite3.Row) -> Dict[str, Any]:

    item = dict(row)

    item["enabled"] = bool(item["enabled"])

    item["providers"] = _loads(item.pop("providers_json"), [])

    item["source_ids"] = _loads(item.pop("source_ids_json"), [])

    item["last_error"] = HUNT_FAILED if item.get("last_error") else ""  # older versions saved the text of the exception

    return item


def _access(user: Dict[str, Any] | None) -> Tuple[str, List[Any]]:
    """SQL condition for the rows that a person may use. None stands for MANTIS itself. A workstation has one analyst.

    On a Team Server everybody gets only own rows, also administrators. Rows without an owner come from older versions,
    and rows of `workstation_user` from the time before the installation became a Team Server. Both are for administrators."""
    if user is None or not _shared_server():
        return "1=1", []
    own = str(user.get("id") or "")
    return ("owner_id=?" if own else "0", [own] if own else []) if user.get("role") != "admin" else ("owner_id IN (?, '', 'workstation_user')", [own])


def list_hunts(user: Dict[str, Any] | None = None) -> List[Dict[str, Any]]:
    init_db()
    allowed, values = _access(user)
    with _connect() as conn:
        return [_hunt_row(row) for row in conn.execute(f"SELECT * FROM infra_hunts WHERE {allowed} ORDER BY updated_at DESC, id DESC", values).fetchall()]


def get_hunt(hunt_id: int, user: Dict[str, Any] | None = None) -> Dict[str, Any] | None:

    init_db()
    allowed, values = _access(user)

    with _connect() as conn:

        row = conn.execute(f"SELECT * FROM infra_hunts WHERE id=? AND {allowed}", (int(hunt_id), *values)).fetchone()

        if not row:

            return None

        hunt = _hunt_row(row)

        runs = conn.execute(

            "SELECT id, status, started_at, finished_at, summary_json, error FROM infra_hunt_runs WHERE hunt_id=? ORDER BY id DESC LIMIT 30",

            (int(hunt_id),),

        ).fetchall()

        hunt["runs"] = [

            {**dict(run), "summary": _loads(run["summary_json"], {})}

            for run in runs

        ]

        for run in hunt["runs"]:

            run.pop("summary_json", None)

            run["error"] = HUNT_FAILED if run["error"] else ""
            if "high_confidence" in run["summary"]:
                run["legacy_notice"] = LEGACY_NOTICE

            if _shared_server():
                run["summary"] = _shared_summary(run["summary"])

        return hunt


def save_hunt(payload: Dict[str, Any], hunt_id: int | None = None, owner: str = "") -> Dict[str, Any]:

    init_db()

    seed = str(payload.get("seed") or "").strip()

    if not seed:

        raise HuntInputError("Hunt seed is required")

    now = _utcnow()

    name = str(payload.get("name") or f"Infrastructure hunt: {seed}").strip()[:160]

    description = str(payload.get("description") or "").strip()[:2000]

    enabled = 1 if payload.get("enabled", True) else 0

    interval = max(15, min(int(payload.get("interval_minutes") or 1440), 43200))

    providers = [str(value) for value in payload.get("providers", []) if str(value).strip()]

    sources = [str(value) for value in payload.get("source_ids", []) if str(value).strip()]

    with _DB_LOCK, _connect() as conn:

        if hunt_id:

            conn.execute(

                """UPDATE infra_hunts SET name=?, seed=?, description=?, enabled=?, interval_minutes=?,

                   providers_json=?, source_ids_json=?, updated_at=? WHERE id=?""",

                (name, seed, description, enabled, interval, _json(providers), _json(sources), now, int(hunt_id)),

            )

            saved_id = int(hunt_id)

        else:

            next_run = now if enabled else ""

            cursor = conn.execute(

                """INSERT INTO infra_hunts

                   (name, seed, description, enabled, interval_minutes, providers_json,

                    source_ids_json, created_at, updated_at, next_run_at, owner_id)

                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (name, seed, description, enabled, interval, _json(providers), _json(sources), now, now, next_run, owner),

            )

            saved_id = int(cursor.lastrowid)

    return get_hunt(saved_id) or {}


def delete_hunt(hunt_id: int, user: Dict[str, Any] | None = None) -> Dict[str, Any]:
    init_db()
    allowed, values = _access(user)
    with _DB_LOCK, _connect() as conn:
        cursor = conn.execute(f"DELETE FROM infra_hunts WHERE id=? AND {allowed}", (int(hunt_id), *values))
        return {"deleted": cursor.rowcount > 0, "id": int(hunt_id)}


def _restore(row: sqlite3.Row) -> Dict[str, Any]:
    result = _stored_result(_loads(row["result_json"], {}))
    summary_raw = _loads(row["summary_json"], {})
    for item in result["candidates"] + result["associated_hosts"]:
        item.update({name: [] for name in _AOF_RECORDS})
    result["persistence"] = {**_persistence(row["id"], row["title"], row["notes"], row["saved_at"], result["persistence"]["withheld"]),
                             "restored": True, "searched_at": row["started_at"],
                             "initial_started_at": summary_raw.get("initial_started_at") or None,
                             "latest_stage_at": summary_raw.get("latest_stage_at") or row["started_at"]}
    if not result.get("preview"):
        result["graph"] = build_graph(result["seed"], result["candidates"])  # from the records that may be kept
    return {**result, "summary": {key: value for key, value in _loads(row["summary_json"], {}).items() if key != "new_candidates"}, "limitation_texts": LIMITATIONS, "provider_results": {},
            "signature_matches": [], "c2_matches": []}


def get_run(run_id: int, user: Dict[str, Any] | None = None) -> Dict[str, Any] | None:
    init_db()
    allowed, values = _access(user)
    with _connect() as conn:
        row = conn.execute(f"SELECT * FROM infra_hunt_runs WHERE id=? AND {allowed}", (int(run_id), *values)).fetchone()
    if not row:
        return None
    item = {key: row[key] for key in ("id", "hunt_id", "seed", "status", "started_at", "finished_at")}
    item["error"] = HUNT_FAILED if row["error"] else ""
    if row["contract"]:
        item["result"] = _restore(row)
        item["summary"] = item["result"]["summary"]
        return item
    if row["hunt_id"] is None:
        return None  # A single search of an older version. Such a run can hold original provider answers and names no owner, so nothing reads it.
    summary, result = _loads(row["summary_json"], {}), _loads(row["result_json"], {})
    item["summary"], item["result"] = summary, _without_raw(result)
    if item["result"].get("candidates") and not item["result"].get("contract") or "high_confidence" in summary:
        item["legacy_notice"] = LEGACY_NOTICE
    if _shared_server():
        item["summary"], item["result"] = _shared_summary(summary), _shared_result(item["result"])
    return item


# ---- Investigations: the runs of an analyst in Infra History ----

def list_investigations(user: Dict[str, Any] | None, q: str = "", saved: bool = False, seed_type: str = "", limit: int = 25, offset: int = 0) -> Dict[str, Any]:
    init_db()
    allowed, values = _access(user)
    where, params = [allowed, "contract<>''"], list(values)
    if q.strip():
        text = "%" + re.sub(r"([\\%_])", r"\\\1", q.strip()[:200]) + "%"
        where.append("(seed LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR notes LIKE ? ESCAPE '\\')")
        params += [text] * 3
    if saved:
        where.append("saved_at<>''")
    if seed_type:
        where.append("json_extract(summary_json, '$.seed_type')=?")
        params.append(seed_type)
    with _connect() as conn:
        total = conn.execute(f"SELECT COUNT(*) FROM infra_hunt_runs WHERE {' AND '.join(where)}", params).fetchone()[0]
        rows = conn.execute(f"SELECT id, seed, title, notes, saved_at, started_at, status, summary_json FROM infra_hunt_runs WHERE {' AND '.join(where)} ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?",
                            (*params, max(1, min(limit, 100)), max(0, offset))).fetchall()
        everything = conn.execute(f"SELECT COUNT(*) FROM infra_hunt_runs WHERE {allowed} AND contract<>''", values).fetchone()[0]
        older = conn.execute(f"SELECT COUNT(*) FROM infra_hunt_runs WHERE {allowed} AND contract='' AND status='complete' AND hunt_id IS NULL", values).fetchone()[0]
    items = []
    for row in rows:
        summary = _loads(row["summary_json"], {})
        items.append({**{key: row[key] for key in ("id", "seed", "title", "notes", "started_at")}, "saved_at": row["saved_at"] or None,
                      "initial_started_at": summary.get("initial_started_at") or None, "latest_stage_at": summary.get("latest_stage_at") or row["started_at"] or None,
                      "seed_type": summary.get("seed_type"), "status": summary.get("status"), "run_status": row["status"], "stage": summary.get("stage") or "search",
                      "observations": summary.get("feature_count"), "related_hosts": summary.get("candidate_count"), "withheld": summary.get("withheld")})
    return {"items": items, "total": total, "all": everything, "older_runs": older}


def _investigation(conn: sqlite3.Connection, run_id: int, user: Dict[str, Any] | None) -> sqlite3.Row | None:
    allowed, values = _access(user)
    return conn.execute(f"SELECT * FROM infra_hunt_runs WHERE id=? AND contract<>'' AND {allowed}", (int(run_id), *values)).fetchone()


def get_investigation(run_id: int, user: Dict[str, Any] | None) -> Dict[str, Any] | None:
    init_db()
    with _connect() as conn:
        row = _investigation(conn, run_id, user)
    return _restore(row) if row else None


def save_investigation(run_id: int, title: str, notes: str, user: Dict[str, Any] | None) -> Dict[str, Any] | None:
    """Gives a run a title and notes and marks it as saved. The result itself never changes."""
    init_db()
    with _DB_LOCK, _connect() as conn:
        row = _investigation(conn, run_id, user)
        if not row:
            return None
        saved_at = row["saved_at"] or _utcnow()
        title = title.strip()[:160] or row["seed"][:160]
        conn.execute("UPDATE infra_hunt_runs SET title=?, notes=?, saved_at=? WHERE id=?", (title, notes.strip()[:5000], saved_at, row["id"]))
        row = _investigation(conn, run_id, user)
    return _restore(row)["persistence"]


def delete_investigation(run_id: int, user: Dict[str, Any] | None) -> bool:
    init_db()
    with _DB_LOCK, _connect() as conn:
        row = _investigation(conn, run_id, user)
        if row:
            conn.execute("DELETE FROM infra_hunt_runs WHERE id=?", (row["id"],))
    return bool(row)


_CASE_LISTS = {"observations": "Observation", "associated_hosts": "Host in records about the seed", "candidates": "Related host"}


def case_evidence(run_id: int, wanted: List[Dict[str, str]], user: Dict[str, Any] | None) -> List[Dict[str, Any]] | None:
    """Evidence for the Case Manager, built from the saved investigation and never from what a browser sends. None when the investigation is gone.

    Only technical observations and hosts have this form. Leads from local lists are not part of an investigation, so they cannot become evidence."""
    from ai_provider_normalizers import may_export
    result = get_investigation(run_id, user)
    if result is None:
        return None
    rows = {"observations": result["features"]["ranked"], "associated_hosts": result["associated_hosts"], "candidates": result["candidates"]}
    evidence = []
    for want in wanted:
        name, value = want.get("list", ""), want.get("value", "")
        row = next((row for row in rows.get(name, []) if str(row["value"]) == value and (name != "observations" or row["kind"] == want.get("kind"))), None)
        if row is None:
            raise HuntInputError("This record is not part of the saved investigation. The terms of a source can prevent that MANTIS saves it.")
        sources = candidate_sources(row) if name == "candidates" else row.get("providers") or [""]
        if not _permissions(sources)["case"]:
            raise HuntInputError("The terms of a source do not clearly allow to keep this record in a case that several analysts read.")
        kind = row["kind"] if name == "observations" else row["value_type"]
        seen = row.get("last_seen") or ""
        words = {"ip": "IP address", "asn": "ASN"}.get(kind) or (kind.upper() if re.fullmatch(r"ja(rm|3s|4\w?)", kind) else kind.replace("_", " "))
        label = f"{_CASE_LISTS[name]}: {words}"
        # Titles are part of case reports. The value stands there only when every source allows passing it on.
        title = f"{label} {str(row['value'])[:200]} (seed {result['seed']})" if all(may_export(source) for source in sources) else f"{label} of {result['seed']}"
        matches = [f"{item['kind'].replace('_', ' ')} {str(item['value'])[:160]} at {item['provider']}: {'in the record' if item['matched'] else 'not in the record'}" for item in (row.get("evidence") or [])[:15]]
        snapshot = {
            "value": str(row["value"])[:2000], "record_type": words, "seed": result["seed"], "relationship": str(row.get("relationship") or "observed_on_seed").replace("_", " "),
            "classification": row["classification"].replace("_", " "), "verification_status": row["verification_status"].replace("_", " "), "sources": sources,
            "provenance": [f"{item['provider']}: {item['field']}" for item in (row.get("provenance") or [])[:10]], "compared_values": matches,
            "first_seen": row.get("first_seen") or "Not stated", "last_seen": seen or "Not stated", "shared_infrastructure": row["shared"]["status"].replace("_", " "),
            "limitations": [LIMITATIONS[code] for code in row.get("limitations") or [] if code in LIMITATIONS],
            "investigation": f"Infra Search {run_id}, searched {result['persistence']['searched_at']}",
        }
        identity = hashlib.sha256(_json([name, result["seed"].lower(), kind, str(row["value"]), seen]).encode()).hexdigest()[:24]
        evidence.append({"kind": "intelligence", "title": title, "source": "Infra Search", "record_id": f"infra:{identity}", "collected_at": result["persistence"]["searched_at"],
                         "published_at": "", "url": "", "verified": False, "note": "", "ttps": [], "snapshot": {key: value for key, value in snapshot.items() if value != []}})
    return evidence


def list_signature_packs(enabled_only: bool = False) -> List[Dict[str, Any]]:

    init_db()

    query = "SELECT * FROM infra_signature_packs"

    if enabled_only:

        query += " WHERE enabled=1"

    query += " ORDER BY builtin DESC, family, name"

    with _connect() as conn:

        rows = conn.execute(query).fetchall()

        output = []

        for row in rows:

            item = dict(row)

            item["signals"] = _loads(item.pop("signals_json"), {})

            item["enabled"] = bool(item["enabled"])

            item["builtin"] = bool(item["builtin"])

            output.append(item)

        return output


def save_signature_pack(payload: Dict[str, Any], pack_id: int | None = None) -> Dict[str, Any]:

    init_db()

    name = str(payload.get("name") or "").strip()

    if not name:

        raise ValueError("Signature name is required")

    slug = str(payload.get("slug") or re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")).strip()[:120]

    signals = payload.get("signals") if isinstance(payload.get("signals"), dict) else {}

    if not signals:

        raise ValueError("At least one signature signal is required")

    values = (

        slug, name[:160], str(payload.get("family") or "")[:120], str(payload.get("description") or "")[:2000],

        _json(signals), max(1, int(payload.get("minimum_matches") or 2)),

        str(payload.get("false_positive_notes") or "")[:2000], 1 if payload.get("enabled", True) else 0, _utcnow(),

    )

    with _DB_LOCK, _connect() as conn:

        if pack_id:

            conn.execute(

                """UPDATE infra_signature_packs SET slug=?, name=?, family=?, description=?, signals_json=?,

                   minimum_matches=?, false_positive_notes=?, enabled=?, updated_at=? WHERE id=? AND builtin=0""",

                (*values, int(pack_id)),

            )

        else:

            conn.execute(

                """INSERT INTO infra_signature_packs

                   (slug, name, family, description, signals_json, minimum_matches,

                    false_positive_notes, enabled, builtin, updated_at)

                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?)""",

                values,

            )

    return next((item for item in list_signature_packs() if item["slug"] == slug), {})


def delete_signature_pack(pack_id: int) -> Dict[str, Any]:

    init_db()

    with _DB_LOCK, _connect() as conn:

        cursor = conn.execute("DELETE FROM infra_signature_packs WHERE id=? AND builtin=0", (int(pack_id),))

        return {"deleted": cursor.rowcount > 0, "id": int(pack_id)}


def environment_keys() -> Dict[str, str]:
    """Keys of the server that this request may use. On a Team Server that is only what an administrator shares."""
    import intel_query

    keys = {f"{name}_key": intel_query.provider_server_key(name) for name in (
        "vt", "pulsedive", "dnsdumpster", "fofa", "zoomeye", "netlas", "silentpush", "validin", "censys", "driftnet", "etugen", "urlscan")}
    keys["shodan_key"] = intel_query.shodan_server_key(("SHODAN_API_KEY", "MANTIS_SHODAN_API_KEY")) or intel_query.shodan_server_key()
    keys["greynoise_key"] = intel_query.provider_server_key("greynoise", ("GREYNOISE_API_KEY", "MANTIS_GREYNOISE_API_KEY"))
    return keys


def run_due_hunts(keys: Dict[str, str] | None = None, limit: int = 5) -> Dict[str, Any]:
    """Not connected to any route or timer until unattended runs are reviewed. See docs/planning/infra-search-revamp/."""

    init_db()

    keys = {**environment_keys(), **(keys or {})}

    now = _utcnow()

    with _connect() as conn:

        rows = conn.execute(

            """SELECT * FROM infra_hunts WHERE enabled=1 AND (next_run_at='' OR next_run_at<=?)

               ORDER BY next_run_at, id LIMIT ?""",

            (now, max(1, min(int(limit), 20))),

        ).fetchall()

    completed, failed = [], []

    for row in rows:

        hunt = _hunt_row(row)

        try:

            result = run_hunt(

                hunt["seed"], keys=keys, providers=hunt["providers"], source_ids=hunt["source_ids"], hunt_id=hunt["id"],

            )

            completed.append(result["summary"])

        except Exception:

            failed.append({"hunt_id": hunt["id"], "seed": hunt["seed"], "error": HUNT_FAILED})

    return {"checked_at": now, "due": len(rows), "completed": completed, "failed": failed}





init_db()
